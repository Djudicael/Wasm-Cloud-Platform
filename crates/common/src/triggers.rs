//! Generic, node-local periodic and event-driven invocation contracts.
//! No application workflow state.
use crate::types::AppId;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, time::Duration};

pub const TRIGGER_ROUTE_PREFIX: &str = "/_platform/triggers/";
pub const DEFAULT_NATS_TRIGGER_MAX_PAYLOAD_BYTES: usize = 65_536;
pub const MAX_NATS_TRIGGER_PAYLOAD_BYTES: usize = 256 * 1024;
pub const DEFAULT_NATS_TRIGGER_NAK_DELAY_MS: u64 = 1_000;
pub const MAX_NATS_TRIGGER_NAK_DELAY_MS: u64 = 60_000;
pub const DEFAULT_NATS_TRIGGER_MAX_DELIVER: i64 = 5;
pub const MAX_NATS_TRIGGER_MAX_DELIVER: i64 = 100;

/// Reserved first-token prefixes belonging to the platform control plane or
/// NATS system namespaces that application NATS triggers may never subscribe to.
const RESERVED_NATS_SUBJECT_PREFIXES: &[&str] = &[
    "deploy",
    "control",
    "node",
    "cluster",
    "platform",
    "secrets",
    "routes",
    "gateway",
    "billing",
    "health",
    "instance",
    "config",
    "ebpf",
    "quarantine",
    "wasm",
    "wcp",
    "audit",
    "logs",
    "metrics",
    "_inbox",
];

/// Reserved JetStream stream names owned by the platform control plane.
const RESERVED_JETSTREAM_STREAMS: &[&str] = &[
    "deploy",
    "control",
    "node",
    "health",
    "platform",
    "ebpf",
    "quarantine",
];

fn default_nats_max_payload_bytes() -> usize {
    DEFAULT_NATS_TRIGGER_MAX_PAYLOAD_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    Schedule(ScheduleTrigger),
    Nats(NatsTrigger),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScheduleTrigger {
    pub id: String,
    pub every: String,
    pub route: String,
    pub method: String,
    pub max_concurrency: u32,
    pub timeout: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NatsTrigger {
    pub id: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_group: Option<String>,
    pub route: String,
    pub method: String,
    pub max_concurrency: u32,
    pub timeout: String,
    #[serde(default = "default_nats_max_payload_bytes")]
    pub max_payload_bytes: usize,
    #[serde(default)]
    pub jetstream: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nak_delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_deliver: Option<i64>,
}

fn sanitize_queue_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

impl NatsTrigger {
    /// Deterministic, collision-free, tenant-scoped multi-node queue group /
    /// JetStream durable consumer name (`<= 128` ASCII identifier chars).
    ///
    /// Scopes every queue group / durable consumer under `wcp_app_<hash>_<hint>`
    /// using a length-prefixed SHA-256 of `(namespace, bare_app_name, logical_group)`
    /// so no application can collide with platform consumers (`node-*`,
    /// `deploy_ingress_*`) or hijack another application's consumer.
    pub fn effective_queue_group(&self, app_id: &AppId) -> String {
        use sha2::{Digest, Sha256};

        let logical_group = self.queue_group.as_deref().unwrap_or(&self.id);
        let ns = app_id.namespace();
        let app = app_id.bare_app_name();

        let mut hasher = Sha256::new();
        hasher.update((ns.len() as u64).to_be_bytes());
        hasher.update(ns.as_bytes());
        hasher.update((app.len() as u64).to_be_bytes());
        hasher.update(app.as_bytes());
        hasher.update((logical_group.len() as u64).to_be_bytes());
        hasher.update(logical_group.as_bytes());
        let digest = hex::encode(hasher.finalize());
        let short_hash = &digest[..16];

        let mut hint = sanitize_queue_token(logical_group);
        hint.truncate(48);
        if hint.is_empty() {
            format!("wcp_app_{short_hash}")
        } else {
            format!("wcp_app_{short_hash}_{hint}")
        }
    }

    pub fn effective_nak_delay(&self) -> Duration {
        Duration::from_millis(
            self.nak_delay_ms
                .unwrap_or(DEFAULT_NATS_TRIGGER_NAK_DELAY_MS),
        )
    }

    pub fn effective_max_deliver(&self) -> i64 {
        self.max_deliver.unwrap_or(DEFAULT_NATS_TRIGGER_MAX_DELIVER)
    }
}

impl Trigger {
    pub fn id(&self) -> &str {
        match self {
            Self::Schedule(s) => &s.id,
            Self::Nats(n) => &n.id,
        }
    }

    pub fn route(&self) -> &str {
        match self {
            Self::Schedule(s) => &s.route,
            Self::Nats(n) => &n.route,
        }
    }

    pub fn method(&self) -> &str {
        match self {
            Self::Schedule(s) => &s.method,
            Self::Nats(n) => &n.method,
        }
    }

    pub fn max_concurrency(&self) -> u32 {
        match self {
            Self::Schedule(s) => s.max_concurrency,
            Self::Nats(n) => n.max_concurrency,
        }
    }

    pub fn timeout(&self) -> &str {
        match self {
            Self::Schedule(s) => &s.timeout,
            Self::Nats(n) => &n.timeout,
        }
    }

    pub fn as_schedule(&self) -> Option<&ScheduleTrigger> {
        match self {
            Self::Schedule(s) => Some(s),
            Self::Nats(_) => None,
        }
    }

    pub fn as_nats(&self) -> Option<&NatsTrigger> {
        match self {
            Self::Nats(n) => Some(n),
            Self::Schedule(_) => None,
        }
    }
}

/// Validate an application NATS trigger subject:
/// - ASCII only, 1..=256 bytes, at least 2 dot-separated tokens
/// - No wildcards (`>` or `*`), no `$` system subjects, no whitespace/control chars
/// - Cannot target reserved platform control-plane prefixes (`deploy.*`, `control.*`,
///   `node.*`, `cluster.*`, `platform.*`, `secrets.*`, `routes.*`, `gateway.*`,
///   `billing.*`, `health.*`, `_INBOX.*`)
pub fn validate_nats_subject(subject: &str) -> Result<(), String> {
    if subject.is_empty() || subject.len() > 256 {
        return Err("NATS trigger subject must be 1..=256 ASCII characters".into());
    }
    if subject.contains('*') || subject.contains('>') {
        return Err("NATS trigger subject must not contain wildcards ('*' or '>')".into());
    }
    let tokens: Vec<&str> = subject.split('.').collect();
    if tokens.len() < 2 {
        return Err("NATS trigger subject must contain at least two dot-separated tokens".into());
    }
    for token in &tokens {
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "NATS trigger subject token {token:?} must be non-empty ASCII alphanumeric, '-' or '_'"
            ));
        }
    }
    let first = tokens[0].to_ascii_lowercase();
    if RESERVED_NATS_SUBJECT_PREFIXES.contains(&first.as_str()) {
        return Err(format!(
            "NATS trigger subject cannot use reserved platform prefix '{first}.*'"
        ));
    }
    Ok(())
}

/// Validate a JetStream stream name targeted by an application NATS trigger.
/// Rejects invalid identifier tokens and all reserved platform control-plane
/// streams (`DEPLOY`, `CONTROL`, `NODE`, `HEALTH`, `PLATFORM`, `EBPF`,
/// `QUARANTINE`, `KV_*`, `OBJ_*`, `$*`).
pub fn validate_jetstream_stream_name(stream: &str) -> Result<(), String> {
    validate_identifier_token("NATS trigger stream", stream, 128)?;
    let lower = stream.to_ascii_lowercase();
    if RESERVED_JETSTREAM_STREAMS.contains(&lower.as_str())
        || lower.starts_with("kv_")
        || lower.starts_with("obj_")
        || lower.starts_with('$')
    {
        return Err(format!(
            "NATS trigger cannot attach to reserved platform JetStream stream '{stream}'"
        ));
    }
    Ok(())
}

/// Canonical default NATS subject prefix owned by `app_id`:
/// `app.<namespace>.<bare_app_name>.`
///
/// Returns `None` if `namespace` or `bare_app_name` contains `.`, preventing
/// cross-namespace prefix overlap (e.g. `acme/prod` vs `acme.prod/api`).
pub fn app_nats_subject_prefix_checked(app_id: &AppId) -> Option<String> {
    let ns = app_id.namespace();
    let app = app_id.bare_app_name();
    if ns.contains('.') || app.contains('.') {
        return None;
    }
    Some(format!("app.{ns}.{app}."))
}

/// Canonical default NATS subject prefix owned by `app_id`.
pub fn app_nats_subject_prefix(app_id: &AppId) -> String {
    format!("app.{}.{}.", app_id.namespace(), app_id.bare_app_name())
}

fn validate_identifier_token(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{label} must be an ASCII identifier (1..={max_len} chars: alphanumeric, '-' or '_')"
        ));
    }
    Ok(())
}

/// Integer durations only: no implicit units, fractions, cron, or zero intervals.
pub fn duration(value: &str) -> Result<Duration, String> {
    let (number, multiplier) = if let Some(n) = value.strip_suffix("ms") {
        (n, 1_u64)
    } else if let Some(n) = value.strip_suffix('s') {
        (n, 1_000)
    } else if let Some(n) = value.strip_suffix('m') {
        (n, 60_000)
    } else {
        return Err("trigger duration requires ms, s, or m".into());
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err("trigger duration must be a positive integer".into());
    }
    let millis = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|n| *n > 0)
        .ok_or("invalid trigger duration")?;
    Ok(Duration::from_millis(millis))
}

pub fn validate(triggers: &[Trigger]) -> Result<(), String> {
    if triggers.len() > 8 {
        return Err("at most 8 triggers per application".into());
    }
    let mut ids = HashSet::new();
    let mut routes = HashSet::new();
    for trigger in triggers {
        let id = trigger.id();
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !ids.insert(id)
        {
            return Err("trigger IDs must be unique ASCII identifiers (1..64 characters)".into());
        }
        let route = trigger.route();
        if route != format!("{TRIGGER_ROUTE_PREFIX}{id}") || !routes.insert(route) {
            return Err("trigger route must be /_platform/triggers/<id>".into());
        }
        if trigger.method() != "POST" {
            return Err("triggers currently require POST".into());
        }
        if !(1..=32).contains(&trigger.max_concurrency()) {
            return Err("trigger concurrency must be 1..32".into());
        }
        if !(Duration::from_millis(10)..=Duration::from_secs(300))
            .contains(&duration(trigger.timeout())?)
        {
            return Err("trigger timeout must be 10ms..5m".into());
        }
        match trigger {
            Trigger::Schedule(s) => {
                if !(Duration::from_millis(100)..=Duration::from_secs(86_400))
                    .contains(&duration(&s.every)?)
                {
                    return Err("trigger interval must be 100ms..24h".into());
                }
            }
            Trigger::Nats(n) => {
                validate_nats_subject(&n.subject)?;
                if n.max_payload_bytes == 0 || n.max_payload_bytes > MAX_NATS_TRIGGER_PAYLOAD_BYTES
                {
                    return Err(format!(
                        "NATS trigger max_payload_bytes must be 1..={MAX_NATS_TRIGGER_PAYLOAD_BYTES}"
                    ));
                }
                if let Some(ref qg) = n.queue_group {
                    validate_identifier_token("NATS trigger queue_group", qg, 128)?;
                }
                if let Some(ref stream) = n.stream {
                    if !n.jetstream {
                        return Err("NATS trigger stream requires jetstream = true".into());
                    }
                    validate_jetstream_stream_name(stream)?;
                }
                if let Some(nak_ms) = n.nak_delay_ms {
                    if !(10..=MAX_NATS_TRIGGER_NAK_DELAY_MS).contains(&nak_ms) {
                        return Err(format!(
                            "NATS trigger nak_delay_ms must be 10..={MAX_NATS_TRIGGER_NAK_DELAY_MS}"
                        ));
                    }
                }
                if let Some(max_deliver) = n.max_deliver {
                    if !n.jetstream {
                        return Err("NATS trigger max_deliver requires jetstream = true".into());
                    }
                    if !(1..=MAX_NATS_TRIGGER_MAX_DELIVER).contains(&max_deliver) {
                        return Err(format!(
                            "NATS trigger max_deliver must be 1..={MAX_NATS_TRIGGER_MAX_DELIVER}"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validate triggers including per-application NATS subject ownership:
/// every `kind = "nats"` subject must start with `app.<namespace>.<app>.`
/// (with a non-empty suffix) or appear explicitly in `allowed_subjects`.
pub fn validate_for_app(
    app_id: &AppId,
    triggers: &[Trigger],
    allowed_subjects: &[String],
) -> Result<(), String> {
    validate(triggers)?;
    let prefix = app_nats_subject_prefix_checked(app_id);
    for trigger in triggers {
        if let Trigger::Nats(n) = trigger {
            let owned = prefix
                .as_deref()
                .is_some_and(|p| n.subject.starts_with(p) && n.subject.len() > p.len());
            let explicitly_allowed = allowed_subjects.iter().any(|s| s == &n.subject);
            if !owned && !explicitly_allowed {
                let expected = prefix
                    .as_deref()
                    .unwrap_or("an explicit policy.network.allowed_trigger_subjects entry (app ID contains '.')");
                return Err(format!(
                    "NATS trigger '{}' subject '{}' must start with '{}' or be listed in policy.network.allowed_trigger_subjects",
                    n.id, n.subject, expected
                ));
            }
        }
    }
    Ok(())
}

/// Convenience helper validating all triggers on an `AppConfig` against both
/// structural bounds and the application's subject scope / `allowed_trigger_subjects`.
pub fn validate_app_config(config: &crate::types::AppConfig) -> Result<(), String> {
    let allowed: &[String] = config
        .policy
        .as_ref()
        .and_then(|p| p.network.as_ref())
        .and_then(|n| n.allowed_trigger_subjects.as_deref())
        .unwrap_or(&[]);
    validate_for_app(&config.id, &config.triggers, allowed)
}

/// The whole platform path space is inaccessible through network requests.
/// Reject ambiguous encodings too; a framework must never decode a second route.
pub fn reserved_network_path(path: &str) -> bool {
    let mut path = path.as_bytes().to_vec();
    for _ in 0..4 {
        if !path.contains(&b'%') {
            break;
        }
        let mut decoded = Vec::with_capacity(path.len());
        let mut changed = false;
        let mut i = 0;
        while i < path.len() {
            if path[i] == b'%' {
                let byte = path
                    .get(i + 1..i + 3)
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .and_then(|s| u8::from_str_radix(s, 16).ok());
                if let Some(byte) = byte {
                    decoded.push(byte);
                    changed = true;
                    i += 3;
                } else {
                    decoded.push(path[i]);
                    i += 1;
                }
            } else {
                decoded.push(path[i]);
                i += 1;
            }
        }
        if !changed {
            break;
        }
        path = decoded;
    }
    if path
        .windows(3)
        .any(|s| s[0] == b'%' && s[1].is_ascii_hexdigit() && s[2].is_ascii_hexdigit())
    {
        return true;
    }
    let path = String::from_utf8_lossy(&path)
        .to_ascii_lowercase()
        .replace('\\', "/");
    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    format!("/{}", segments.join("/")).starts_with("/_platform/triggers")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durations_are_bounded_and_explicit() {
        assert_eq!(duration("2s").unwrap(), Duration::from_secs(2));
        for invalid in ["0s", "-1s", "1.5s", "1", "18446744073709551615m", "+2s"] {
            assert!(duration(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn declarations_bound_identifiers_capacity_and_intervals() {
        let s = ScheduleTrigger {
            id: "tick".into(),
            every: "100ms".into(),
            route: "/_platform/triggers/tick".into(),
            method: "POST".into(),
            max_concurrency: 32,
            timeout: "5m".into(),
        };
        validate(&[Trigger::Schedule(s.clone())]).unwrap();
        assert!(validate(&vec![Trigger::Schedule(s.clone()); 9]).is_err());
        assert!(validate(&vec![Trigger::Schedule(s.clone()); 2]).is_err());
        for (interval, timeout, capacity) in [
            ("99ms", "1s", 1),
            ("1441m", "1s", 1),
            ("1s", "301s", 1),
            ("1s", "9ms", 1),
            ("1s", "1s", 33),
        ] {
            let mut invalid = s.clone();
            invalid.every = interval.into();
            invalid.timeout = timeout.into();
            invalid.max_concurrency = capacity;
            assert!(validate(&[Trigger::Schedule(invalid)]).is_err());
        }
    }
    #[test]
    fn network_paths_cannot_alias_trigger_routes() {
        for path in [
            "/_platform/triggers/tick",
            "/_PLATFORM/triggers/tick",
            "/%5fplatform/triggers/tick",
            "//_platform/triggers/tick",
            "/public/../_platform/triggers/tick",
        ] {
            assert!(reserved_network_path(path));
        }
        for path in [
            "/health",
            "/public/a%20b",
            "/public/100%25",
            "/public/100%2525",
        ] {
            assert!(!reserved_network_path(path), "{path}");
        }
    }

    #[test]
    fn nats_triggers_validate_subjects_wildcards_routes_payload_and_scope() {
        let app = AppId::new_namespaced("product", "app-api", "v1");
        let valid = NatsTrigger {
            id: "background-runs".into(),
            subject: "app.product.app-api.run-ready".into(),
            queue_group: None,
            route: "/_platform/triggers/background-runs".into(),
            method: "POST".into(),
            max_concurrency: 4,
            timeout: "120s".into(),
            max_payload_bytes: 65_536,
            jetstream: false,
            stream: None,
            nak_delay_ms: None,
            max_deliver: None,
        };
        let qg = valid.effective_queue_group(&app);
        assert!(
            qg.starts_with("wcp_app_"),
            "queue_group must be scoped: {qg}"
        );
        assert!(qg.ends_with("_background-runs"), "{qg}");
        assert!(qg.len() <= 128);
        assert_eq!(
            qg,
            valid.effective_queue_group(&app),
            "effective_queue_group must be deterministic across nodes"
        );
        validate_for_app(&app, &[Trigger::Nats(valid.clone())], &[]).unwrap();

        // Cross-tenant & hyphen/dot queue_group collision isolation (NATS-C1 / NATS-C3).
        let app_a = AppId::new_namespaced("a-b", "c", "v1");
        let app_b = AppId::new_namespaced("a", "b-c", "v1");
        let mut t_a = valid.clone();
        t_a.id = "d".into();
        t_a.queue_group = Some("node-1-secrets-update-all".into());
        let mut t_b = t_a.clone();
        t_b.queue_group = Some("node-1-secrets-update-all".into());
        let qg_a = t_a.effective_queue_group(&app_a);
        let qg_b = t_b.effective_queue_group(&app_b);
        assert_ne!(
            qg_a, qg_b,
            "different apps must never share a durable consumer"
        );
        assert!(
            !qg_a.starts_with("node-"),
            "must never match platform consumer prefix"
        );

        // Dot in namespace or bare app name must not hijack another namespace's prefix.
        let dot_app = AppId::new_namespaced("acme.prod", "api", "v1");
        let mut dot_trig = valid.clone();
        dot_trig.subject = "app.acme.prod.api.events".into();
        assert!(validate_for_app(&dot_app, &[Trigger::Nats(dot_trig.clone())], &[]).is_err());
        validate_for_app(
            &dot_app,
            &[Trigger::Nats(dot_trig)],
            &["app.acme.prod.api.events".into()],
        )
        .unwrap();

        // Explicit allowed_trigger_subjects authorizes a cross-app subject.
        let mut custom = valid.clone();
        custom.subject = "events.orders.created".into();
        assert!(validate_for_app(&app, &[Trigger::Nats(custom.clone())], &[]).is_err());
        validate_for_app(
            &app,
            &[Trigger::Nats(custom)],
            &["events.orders.created".into()],
        )
        .unwrap();

        // Reject dangerous wildcards, reserved control-plane prefixes, and malformed subjects.
        for bad_subject in [
            ">",
            "*",
            "app.product.app-api.*",
            "app.product.app-api.>",
            "deploy.app",
            "control.reload",
            "secrets.default.db",
            "node.load.n1",
            "cluster.node_joined.n1",
            "platform.upgrade.v1",
            "instance.ready.app1",
            "config.update.app1",
            "ebpf.pressure.n1",
            "quarantine.deploy.1",
            "wasm.internal.evt",
            "wcp.admin.evt",
            "$SYS.account.info",
            "_INBOX.abc",
            "singlelabel",
            "app..double",
            "app.space here",
        ] {
            let mut bad = valid.clone();
            bad.subject = bad_subject.into();
            assert!(
                validate(&[Trigger::Nats(bad)]).is_err(),
                "subject {bad_subject:?} must be rejected"
            );
        }

        // Reject reserved platform JetStream streams (case-insensitive) and KV/OBJ prefixes.
        for bad_stream in [
            "CONTROL",
            "control",
            "DEPLOY",
            "NODE",
            "HEALTH",
            "PLATFORM",
            "EBPF",
            "QUARANTINE",
            "KV_rate_limits",
            "OBJ_artifacts",
        ] {
            let mut bad = valid.clone();
            bad.jetstream = true;
            bad.stream = Some(bad_stream.into());
            assert!(
                validate(&[Trigger::Nats(bad)]).is_err(),
                "reserved JetStream stream {bad_stream:?} must be rejected"
            );
        }

        // Reject route outside /_platform/triggers/<id>, non-POST method, and oversized payload.
        let mut bad_route = valid.clone();
        bad_route.route = "/api/webhook".into();
        assert!(validate(&[Trigger::Nats(bad_route)]).is_err());

        let mut bad_method = valid.clone();
        bad_method.method = "GET".into();
        assert!(validate(&[Trigger::Nats(bad_method)]).is_err());

        let mut bad_payload = valid.clone();
        bad_payload.max_payload_bytes = MAX_NATS_TRIGGER_PAYLOAD_BYTES + 1;
        assert!(validate(&[Trigger::Nats(bad_payload)]).is_err());

        let mut bad_stream = valid.clone();
        bad_stream.stream = Some("APP_EVENTS".into());
        bad_stream.jetstream = false;
        assert!(validate(&[Trigger::Nats(bad_stream)]).is_err());

        let mut bad_max_deliver = valid.clone();
        bad_max_deliver.jetstream = true;
        bad_max_deliver.max_deliver = Some(0);
        assert!(validate(&[Trigger::Nats(bad_max_deliver)]).is_err());

        let mut good_js = valid.clone();
        good_js.jetstream = true;
        good_js.stream = Some("APP_EVENTS".into());
        good_js.nak_delay_ms = Some(500);
        good_js.max_deliver = Some(8);
        validate_for_app(&app, &[Trigger::Nats(good_js)], &[]).unwrap();
    }
}
