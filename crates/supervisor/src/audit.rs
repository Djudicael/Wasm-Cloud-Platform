use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
struct AuditOutput {
    path: std::path::PathBuf,
    file: std::sync::Mutex<std::fs::File>,
}
static AUDIT_OUTPUT: std::sync::OnceLock<AuditOutput> = std::sync::OnceLock::new();

/// Operator-selected local audit file, distinct from application log sinks.
/// The default remains unchanged. Private development nodes need not write
/// into the host's system-wide /var/log hierarchy.
pub fn configure_output(path: &str) -> std::io::Result<()> {
    let file = private_output(path)?;
    AUDIT_OUTPUT
        .set(AuditOutput {
            path: path.into(),
            file: std::sync::Mutex::new(file),
        })
        .map_err(|_| std::io::Error::other("audit file already configured"))
}
fn private_output(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    let uid = std::fs::metadata("/proc/self")?.uid();
    if !meta.is_file() || meta.uid() != uid || meta.permissions().mode() & 0o777 != 0o600 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "audit file must be owned regular 0600 file",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod output_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn private_audit_sink_refuses_symlinks_and_public_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let target = path.to_str().unwrap();
        assert!(private_output(target).is_ok());
        assert_eq!(
            std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(private_output(link.to_str().unwrap()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_output(target).is_err());
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AuditEvent {
    pub timestamp: u64,
    pub node_id: String,
    pub event_type: AuditEventType,
    pub actor: String,
    pub app_id: String,
    pub details: serde_json::Value,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    AppDeployed,
    AppRemoved,
    InstanceSpawned,
    InstanceKilled,
    SecretRotated,
    TrapOccurred,
    BinaryHashMismatch,
    RateLimitExceeded,
    PolicyViolation,
    AdminApiCall,
    AuthFailure,
    TokenRotated,
    InternalGatewayRequest,
    ScheduleEvent,
    NatsTriggerEvent,
    CrossNamespaceDenied,
    NamespaceSecurityIncident,
}

pub fn write_audit_event(path: &str, event: &AuditEvent) {
    let configured = AUDIT_OUTPUT
        .get()
        .filter(|_| path == "/var/log/wasm-node/audit.jsonl");
    let path = configured
        .map(|p| p.path.as_path())
        .unwrap_or_else(|| std::path::Path::new(path));
    if let Ok(line) = serde_json::to_string(event) {
        let write = if let Some(output) = configured {
            output
                .file
                .lock()
                .map_err(|_| std::io::Error::other("audit writer poisoned"))
                .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()))
        } else {
            OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .and_then(|mut f| f.write_all(format!("{}\n", line).as_bytes()))
        };
        if let Err(e) = write {
            tracing::warn!(error = %e, path = %path.display(), "failed to write audit event");
            return;
        }

        // Emit the minimum correlation envelope to the dedicated collection
        // target as well as the authoritative local audit file. Details stay
        // in the protected file because callers may include sensitive values.
        // The collector routes target="audit" away from operational logs.
        tracing::warn!(
            target: "audit",
            log_type = "audit",
            event_type = ?event.event_type,
            actor = %event.actor,
            app_id = %event.app_id,
            audit_timestamp_ms = event.timestamp,
            "security audit event"
        );
    }
}

/// Log a WASI policy violation to the audit trail.
///
/// Called by the WASI host function wrappers when a policy check denies an
/// operation. Every denial is recorded for forensic analysis and triggers
/// Prometheus alerting rules.
pub fn log_policy_violation(
    app_id: &str,
    instance_id: &str,
    denial_type: &str,
    denial_reason: &str,
) {
    let event = AuditEvent {
        timestamp: jiff::Timestamp::now().as_millisecond() as u64,
        node_id: std::env::var("NODE_ID").unwrap_or_default(),
        event_type: AuditEventType::PolicyViolation,
        actor: "wasi_policy_enforcer".to_string(),
        app_id: app_id.to_string(),
        details: serde_json::json!({
            "instance_id": instance_id,
            "denial_type": denial_type,
            "denial_reason": denial_reason,
        }),
    };
    write_audit_event("/var/log/wasm-node/audit.jsonl", &event);

    tracing::warn!(
        app = app_id,
        instance = instance_id,
        denial_type = denial_type,
        reason = denial_reason,
        "WASI policy violation"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_audit_log_append() {
        let path = "test_audit.log";
        let _ = fs::remove_file(path);

        let event = AuditEvent {
            timestamp: 1698158400,
            node_id: "node-1".to_string(),
            event_type: AuditEventType::InstanceSpawned,
            actor: "system".to_string(),
            app_id: "test-app".to_string(),
            details: serde_json::json!({}),
        };

        write_audit_event(path, &event);
        write_audit_event(path, &event);

        let contents = fs::read_to_string(path).unwrap();
        assert_eq!(contents.lines().count(), 2);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_policy_violation_audit_event() {
        let path = "test_policy_violation_audit.log";
        let _ = fs::remove_file(path);

        log_policy_violation(
            "my-app:v1",
            "inst-1234",
            "ConnectionLimitExceeded",
            "outbound connection limit exceeded: current 100, limit 100",
        );

        // Verify the event was written (to the default path, which may not exist in tests)
        // Instead, construct and write manually to a test path
        let event = AuditEvent {
            timestamp: 1698158400,
            node_id: "test-node".to_string(),
            event_type: AuditEventType::PolicyViolation,
            actor: "wasi_policy_enforcer".to_string(),
            app_id: "my-app:v1".to_string(),
            details: serde_json::json!({
                "instance_id": "inst-1234",
                "denial_type": "ConnectionLimitExceeded",
                "denial_reason": "outbound connection limit exceeded: current 100, limit 100",
            }),
        };
        write_audit_event(path, &event);

        let contents = fs::read_to_string(path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(parsed["event_type"], "policy_violation");
        assert_eq!(parsed["actor"], "wasi_policy_enforcer");
        assert_eq!(parsed["details"]["denial_type"], "ConnectionLimitExceeded");

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_admin_api_call_audit_event() {
        let path = "test_admin_api_call_audit.log";
        let _ = fs::remove_file(path);

        let event = AuditEvent {
            timestamp: 1698158400,
            node_id: "node-1".to_string(),
            event_type: AuditEventType::AdminApiCall,
            actor: "admin:write_token".to_string(),
            app_id: "_platform".to_string(),
            details: serde_json::json!({
                "path": "/admin/rebuild",
                "method": "POST",
                "client_ip": "10.0.0.1",
                "status_code": 200,
            }),
        };
        write_audit_event(path, &event);

        let contents = fs::read_to_string(path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(parsed["event_type"], "admin_api_call");
        assert_eq!(parsed["actor"], "admin:write_token");
        assert_eq!(parsed["details"]["path"], "/admin/rebuild");
        assert_eq!(parsed["details"]["method"], "POST");
        assert_eq!(parsed["details"]["status_code"], 200);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_auth_failure_audit_event() {
        let path = "test_auth_failure_audit.log";
        let _ = fs::remove_file(path);

        let event = AuditEvent {
            timestamp: 1698158400,
            node_id: "node-1".to_string(),
            event_type: AuditEventType::AuthFailure,
            actor: "admin:read_token".to_string(),
            app_id: "_platform".to_string(),
            details: serde_json::json!({
                "path": "/admin/config",
                "method": "GET",
                "client_ip": "192.168.1.100",
                "status_code": 401,
            }),
        };
        write_audit_event(path, &event);

        let contents = fs::read_to_string(path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(parsed["event_type"], "auth_failure");
        assert_eq!(parsed["actor"], "admin:read_token");
        assert_eq!(parsed["details"]["status_code"], 401);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_token_rotated_audit_event() {
        let path = "test_token_rotated_audit.log";
        let _ = fs::remove_file(path);

        let event = AuditEvent {
            timestamp: 1698158400,
            node_id: "node-1".to_string(),
            event_type: AuditEventType::TokenRotated,
            actor: "admin:write_token".to_string(),
            app_id: "_platform".to_string(),
            details: serde_json::json!({
                "token_type": "write",
            }),
        };
        write_audit_event(path, &event);

        let contents = fs::read_to_string(path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(parsed["event_type"], "token_rotated");
        assert_eq!(parsed["actor"], "admin:write_token");
        assert_eq!(parsed["details"]["token_type"], "write");

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_all_audit_event_types_serialize() {
        // Verify all AuditEventType variants serialize to snake_case as expected
        let cases = vec![
            (AuditEventType::AppDeployed, "app_deployed"),
            (AuditEventType::AppRemoved, "app_removed"),
            (AuditEventType::InstanceSpawned, "instance_spawned"),
            (AuditEventType::InstanceKilled, "instance_killed"),
            (AuditEventType::SecretRotated, "secret_rotated"),
            (AuditEventType::TrapOccurred, "trap_occurred"),
            (AuditEventType::BinaryHashMismatch, "binary_hash_mismatch"),
            (AuditEventType::RateLimitExceeded, "rate_limit_exceeded"),
            (AuditEventType::PolicyViolation, "policy_violation"),
            (AuditEventType::AdminApiCall, "admin_api_call"),
            (AuditEventType::AuthFailure, "auth_failure"),
            (AuditEventType::TokenRotated, "token_rotated"),
        ];

        for (event_type, expected) in cases {
            let json = serde_json::to_string(&event_type).unwrap();
            assert_eq!(
                json.trim_matches('"'),
                expected,
                "AuditEventType::{:?} should serialize to \"{}\"",
                event_type,
                expected
            );
        }
    }
}
