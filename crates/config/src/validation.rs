use common::config::{DeploymentEnvironment, NodeConfig};
use common::error::PlatformError;
use std::net::IpAddr;
use url::Url;

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn bind_address_is_loopback(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    !trimmed.is_empty() && is_loopback_host(trimmed)
}

fn validate_ip_literal(label: &str, value: &str, errors: &mut Vec<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        errors.push(format!("{label} must not be empty"));
        return;
    }
    if trimmed.parse::<IpAddr>().is_err() {
        errors.push(format!("{label} must be an IP address literal"));
    }
}

fn effective_write_auth_token(config: &NodeConfig) -> Option<&str> {
    config
        .auth
        .write_token
        .as_deref()
        .or(config.admin.auth_token.as_deref())
}

fn validate_bind_address(label: &str, host: &str, errors: &mut Vec<String>) {
    let host = host.trim();
    let host_without_brackets = host.trim_start_matches('[').trim_end_matches(']');

    if host.is_empty() {
        errors.push(format!("{label} must not be empty"));
        return;
    }
    if host.contains("://") {
        errors.push(format!("{label} must be a host/IP only, not a URL"));
    }
    if host.contains('/') {
        errors.push(format!("{label} must not contain a path"));
    }
    if host.contains(':') && host_without_brackets.parse::<IpAddr>().is_err() {
        errors.push(format!("{label} must not include a port"));
    }
}

fn admin_tls_material_configured(config: &NodeConfig) -> bool {
    (config.admin.tls_cert.is_some() && config.admin.tls_key.is_some())
        || (config.proxy.tls_cert.is_some() && config.proxy.tls_key.is_some())
}

fn validate_admin_advertisement(config: &NodeConfig, errors: &mut Vec<String>) {
    if let Some(host) = config.admin.advertised_host.as_deref() {
        let host = host.trim();
        let host_without_brackets = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            errors.push("admin.advertised_host must not be empty".to_string());
        } else {
            if host.contains("://") {
                errors.push(
                    "admin.advertised_host must be a host/IP only; use admin.advertised_artifact_url for a full URL"
                        .to_string(),
                );
            }
            if host.contains('/') {
                errors.push("admin.advertised_host must not contain a path".to_string());
            }
            if host.contains(':') && host_without_brackets.parse::<IpAddr>().is_err() {
                errors.push(
                    "admin.advertised_host must not include a port; use artifact_port or admin.advertised_artifact_url"
                        .to_string(),
                );
            }
            if is_loopback_host(host) {
                errors.push(
                    "admin.advertised_host must not be loopback; leave it unset for local-only mode or set a routable host"
                        .to_string(),
                );
            }
        }
    }

    if let Some(raw_url) = config.admin.advertised_artifact_url.as_deref() {
        let raw_url = raw_url.trim();
        match Url::parse(raw_url) {
            Ok(url) => {
                if !matches!(url.scheme(), "http" | "https") {
                    errors.push("admin.advertised_artifact_url must use http or https".to_string());
                }
                if url.host_str().is_none() {
                    errors.push("admin.advertised_artifact_url must include a host".to_string());
                }
                if let Some(host) = url.host_str() {
                    if is_loopback_host(host) {
                        errors.push(
                            "admin.advertised_artifact_url must not use a loopback host; leave it unset for local-only mode or set a routable URL"
                                .to_string(),
                        );
                    }
                }
                if url.query().is_some() || url.fragment().is_some() {
                    errors.push(
                        "admin.advertised_artifact_url must not include a query string or fragment"
                            .to_string(),
                    );
                }
            }
            Err(e) => errors.push(format!(
                "admin.advertised_artifact_url is not a valid URL: {}",
                e
            )),
        }
    }
}

fn validate_production_secret_policy(config: &NodeConfig, errors: &mut Vec<String>) {
    if config.node.environment != DeploymentEnvironment::Production {
        return;
    }

    if !config.auth.enabled {
        errors.push("production requires auth.enabled = true".to_string());
    }
    if !config.auth.require_tls {
        errors.push("production requires auth.require_tls = true".to_string());
    }
    if config.admin.auth_token.is_some() {
        errors.push(
            "production rejects legacy admin.auth_token; use separate read/write tokens"
                .to_string(),
        );
    }
    for (label, token) in [
        ("auth.read_token", config.auth.read_token.as_deref()),
        ("auth.write_token", config.auth.write_token.as_deref()),
    ] {
        if let Err(error) = common::auth::validate_production_bearer_token(label, token) {
            errors.push(error);
        }
    }

    if !matches!(
        config.runtime.key_source.as_str(),
        "vault-transit" | "aws-kms-hmac"
    ) {
        errors.push(
            "production requires runtime.key_source = \"vault-transit\" or \"aws-kms-hmac\" so the root key remains non-exportable"
                .to_string(),
        );
    }
    if config.runtime.key_source == "vault-transit" {
        if config
            .runtime
            .key_vault_ca_cert
            .as_deref()
            .is_some_and(|path| path.trim().is_empty())
        {
            errors.push("runtime.key_vault_ca_cert must not be empty when configured".to_string());
        }
        if !config
            .runtime
            .key_vault_transit_key_version
            .is_some_and(|version| version > 0)
        {
            errors.push(
                "production requires a pinned runtime.key_vault_transit_key_version greater than zero"
                    .to_string(),
            );
        }
        if config.runtime.key_vault_transit_previous_key_version
            == config.runtime.key_vault_transit_key_version
            && config
                .runtime
                .key_vault_transit_previous_key_version
                .is_some()
        {
            errors.push(
                "Vault Transit previous key version must differ from the active version"
                    .to_string(),
            );
        }
        if let Some(url) = config.runtime.key_vault_url.as_deref() {
            if Url::parse(url.trim())
                .map(|url| url.scheme() != "https")
                .unwrap_or(true)
            {
                errors.push("production Vault Transit URL must use https".to_string());
            }
        }
    }
    if config.runtime.key_source == "aws-kms-hmac" {
        if config.runtime.key_aws_kms_previous_key_id == config.runtime.key_aws_kms_key_id
            && config.runtime.key_aws_kms_previous_key_id.is_some()
        {
            errors.push("AWS KMS previous key id must differ from the active key id".to_string());
        }
        if let Some(endpoint) = config.runtime.key_aws_kms_endpoint.as_deref() {
            if Url::parse(endpoint.trim())
                .map(|url| url.scheme() != "https")
                .unwrap_or(true)
            {
                errors.push("production AWS KMS endpoint override must use https".to_string());
            }
        }
    }

    if config
        .nats
        .creds_file
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .is_empty()
    {
        errors.push("production requires nats.creds_file".to_string());
    }
    if !config.nats.url.split(',').all(|entry| {
        Url::parse(entry.trim()).is_ok_and(|url| url.scheme() == "tls" && url.host_str().is_some())
    }) {
        errors.push("production requires a tls:// NATS URL".to_string());
    }
    if config.runtime.isolation_mode.as_deref() != Some("single-trust-domain") {
        errors.push(
            "production requires runtime.isolation_mode = \"single-trust-domain\"; the in-process runtime does not claim hostile multi-tenant isolation"
                .to_string(),
        );
    }
    if !config.ebpf.enabled || !config.ebpf.required {
        errors.push(
            "production requires ebpf.enabled = true and ebpf.required = true for workload identity and persistent connection accounting"
                .to_string(),
        );
    }
    if config
        .admin
        .advertised_host
        .as_deref()
        .is_some_and(|host| !host.trim().is_empty())
        && config.admin.advertised_artifact_url.is_none()
    {
        errors.push(
            "production requires admin.advertised_artifact_url with an explicit https:// URL when advertising artifacts"
                .to_string(),
        );
    }
    if config
        .admin
        .advertised_artifact_url
        .as_deref()
        .is_some_and(|url| !url.trim().starts_with("https://"))
    {
        errors.push("production advertised artifact URLs must use https://".to_string());
    }
    if config.dns.webhook_token.is_some() {
        errors.push(
            "production rejects inline dns.webhook_token; inject this credential through the external secret manager"
                .to_string(),
        );
    }
    if config
        .runtime
        .upgrade_signing_public_key
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .is_empty()
    {
        errors.push(
            "production requires runtime.upgrade_signing_public_key so binary upgrades fail closed"
                .to_string(),
        );
    }
    if config
        .nats
        .auth_hmac_key_env
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .is_empty()
    {
        errors.push(
            "production requires nats.auth_hmac_key_env to authenticate control-plane NATS envelopes"
                .to_string(),
        );
    }
}

/// Validate the final merged configuration.
pub(crate) fn validate_config(config: &NodeConfig) -> Result<(), PlatformError> {
    let mut errors = Vec::new();
    if let Err(error) = config.runtime.network_admission.validate() {
        errors.push(format!("runtime.network_admission: {error}"));
    }

    if config
        .runtime
        .isolation_mode
        .as_deref()
        .is_some_and(|mode| mode.trim() != "single-trust-domain")
    {
        errors.push(
            "runtime.isolation_mode supports only \"single-trust-domain\" in the current in-process runtime"
                .to_string(),
        );
    }

    if config.nats.client_cert.is_some() != config.nats.client_key.is_some() {
        errors.push("nats.client_cert and nats.client_key must be configured together".to_string());
    }
    for (label, value) in [
        ("nats.creds_file", config.nats.creds_file.as_deref()),
        ("nats.ca_cert", config.nats.ca_cert.as_deref()),
        ("nats.client_cert", config.nats.client_cert.as_deref()),
        ("nats.client_key", config.nats.client_key.as_deref()),
        (
            "nats.auth_hmac_key_env",
            config.nats.auth_hmac_key_env.as_deref(),
        ),
    ] {
        if value.is_some_and(|path| path.trim().is_empty()) {
            errors.push(format!("{label} must not be empty when configured"));
        }
    }

    if config.runtime.port_start >= config.runtime.port_end {
        errors.push("port_start must be less than port_end".to_string());
    } else if config.runtime.port_end - config.runtime.port_start < 100 {
        errors.push("port range must span at least 100 ports".to_string());
    }

    let valid_levels = ["trace", "debug", "info", "warn", "error"];
    if !valid_levels.contains(&config.logging.level.as_str()) {
        errors.push(format!(
            "invalid log level '{}', must be one of: {}",
            config.logging.level,
            valid_levels.join(", ")
        ));
    }

    if config.gc.disk_warning_threshold <= 0.0 || config.gc.disk_warning_threshold > 1.0 {
        errors.push("disk_warning_threshold must be between 0.0 and 1.0".to_string());
    }
    if config.gc.gc_interval_secs == 0 {
        errors.push("gc.gc_interval_secs must be greater than zero".to_string());
    }
    if config.gc.artifact_keep_versions == 0 {
        errors.push("artifact_keep_versions must be > 0".to_string());
    }

    if config.ebpf.fd_soft_limit >= config.ebpf.fd_hard_limit {
        errors.push("fd_soft_limit must be less than fd_hard_limit".to_string());
    }
    if config.ebpf.mem_low_threshold_pages <= config.ebpf.mem_critical_threshold_pages {
        errors.push(
            "mem_low_threshold_pages must be greater than mem_critical_threshold_pages".to_string(),
        );
    }

    if config.health.check_interval_secs == 0 {
        errors.push("check_interval_secs must be > 0".to_string());
    }
    if config.health.default_fuel_quota == 0 {
        errors.push("default_fuel_quota must be > 0".to_string());
    }
    if config.health.default_memory_pages == 0 {
        errors.push("default_memory_pages must be > 0".to_string());
    }
    if config.health.default_max_instances == 0 {
        errors.push("default_max_instances must be > 0".to_string());
    }
    if config.health.min_disk_free_bytes == 0 {
        errors.push("min_disk_free_bytes must be > 0".to_string());
    }
    if config.health.min_disk_free_inodes == 0 {
        errors.push("min_disk_free_inodes must be > 0".to_string());
    }
    if config.health.max_memory_bytes == 0 {
        errors.push("max_memory_bytes must be > 0".to_string());
    }
    let default_pool_bytes = u64::from(config.health.default_memory_pages)
        .checked_mul(65_536)
        .and_then(|bytes| bytes.checked_mul(config.health.default_max_instances as u64));
    if default_pool_bytes.is_none_or(|bytes| bytes > config.health.max_memory_bytes) {
        errors.push(
            "default_memory_pages * default_max_instances must fit within max_memory_bytes"
                .to_string(),
        );
    }

    if config.rate_limit.default_requests_per_second == 0 {
        errors.push("default_requests_per_second must be > 0".to_string());
    }

    if config.proxy.tls_cert.is_some() != config.proxy.tls_key.is_some() {
        errors.push("tls_cert and tls_key must both be set or both be unset".to_string());
    }
    const MAX_PROXY_TIMEOUT_SECS: u64 = 3600;
    if config.proxy.request_body_read_timeout_secs == 0
        || config.proxy.request_body_read_timeout_secs > MAX_PROXY_TIMEOUT_SECS
    {
        errors.push(format!(
            "proxy.request_body_read_timeout_secs must be in 1..={MAX_PROXY_TIMEOUT_SECS}"
        ));
    }
    if config.proxy.upstream_read_timeout_secs == 0
        || config.proxy.upstream_read_timeout_secs > MAX_PROXY_TIMEOUT_SECS
    {
        errors.push(format!(
            "proxy.upstream_read_timeout_secs must be in 1..={MAX_PROXY_TIMEOUT_SECS}"
        ));
    }
    if config.proxy.max_upstream_read_timeout_secs == 0
        || config.proxy.max_upstream_read_timeout_secs > MAX_PROXY_TIMEOUT_SECS
    {
        errors.push(format!(
            "proxy.max_upstream_read_timeout_secs must be in 1..={MAX_PROXY_TIMEOUT_SECS}"
        ));
    }
    if config.proxy.upstream_read_timeout_secs > config.proxy.max_upstream_read_timeout_secs {
        errors.push(
            "proxy.upstream_read_timeout_secs must be <= proxy.max_upstream_read_timeout_secs"
                .to_string(),
        );
    }
    if config.proxy.https_port > 0 && config.proxy.tls_cert.is_none() {
        errors.push("https_port requires tls_cert and tls_key".to_string());
    }
    if config.proxy.mtls_tls_cert.is_some() != config.proxy.mtls_tls_key.is_some() {
        errors.push(
            "proxy.mtls_tls_cert and proxy.mtls_tls_key must both be set or both be unset"
                .to_string(),
        );
    }
    for (label, value) in [
        (
            "proxy.client_ca_cert",
            config.proxy.client_ca_cert.as_deref(),
        ),
        (
            "proxy.mtls_client_ca_cert",
            config.proxy.mtls_client_ca_cert.as_deref(),
        ),
        ("proxy.mtls_tls_cert", config.proxy.mtls_tls_cert.as_deref()),
        ("proxy.mtls_tls_key", config.proxy.mtls_tls_key.as_deref()),
    ] {
        if value.is_some_and(|path| path.trim().is_empty()) {
            errors.push(format!("{label} must not be empty when configured"));
        }
    }
    for (label, name) in [
        (
            "proxy.cert_header_name",
            config.proxy.cert_header_name.as_str(),
        ),
        (
            "proxy.verify_header_name",
            config.proxy.verify_header_name.as_str(),
        ),
    ] {
        let valid_header = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid_header {
            errors.push(format!("{label} must be a valid HTTP header name"));
        }
    }
    match config.proxy.client_auth {
        common::config::ClientAuthMode::None => {}
        common::config::ClientAuthMode::Optional | common::config::ClientAuthMode::Required => {
            if config.proxy.https_port == 0 {
                errors.push("proxy.client_auth requires proxy.https_port > 0".to_string());
            }
            if config.proxy.client_ca_cert.is_none() {
                errors.push(
                    "proxy.client_auth = optional|required requires proxy.client_ca_cert"
                        .to_string(),
                );
            }
        }
        common::config::ClientAuthMode::OptionalUnverified => {
            if config.proxy.https_port == 0 {
                errors.push("proxy.client_auth requires proxy.https_port > 0".to_string());
            }
        }
    }
    if config.proxy.mtls_port > 0 {
        validate_bind_address("proxy.mtls_bind", &config.proxy.mtls_bind, &mut errors);
        if config.proxy.mtls_port == config.proxy.http_port {
            errors.push("proxy.mtls_port must differ from proxy.http_port".to_string());
        }
        if config.proxy.https_port > 0 && config.proxy.mtls_port == config.proxy.https_port {
            errors.push("proxy.mtls_port must differ from proxy.https_port".to_string());
        }
        let has_mtls_server_tls = (config.proxy.mtls_tls_cert.is_some()
            && config.proxy.mtls_tls_key.is_some())
            || (config.proxy.tls_cert.is_some() && config.proxy.tls_key.is_some());
        if !has_mtls_server_tls {
            errors.push(
                "proxy.mtls_port requires proxy.mtls_tls_cert/mtls_tls_key or proxy.tls_cert/tls_key"
                    .to_string(),
            );
        }
        let effective_ca = config
            .proxy
            .mtls_client_ca_cert
            .as_deref()
            .or(config.proxy.client_ca_cert.as_deref());
        match config.proxy.mtls_client_auth {
            common::config::ClientAuthMode::None => {
                errors.push("proxy.mtls_port requires proxy.mtls_client_auth != none".to_string());
            }
            common::config::ClientAuthMode::Optional | common::config::ClientAuthMode::Required => {
                if effective_ca.is_none() {
                    errors.push(
                        "proxy.mtls_client_auth = optional|required requires proxy.mtls_client_ca_cert or proxy.client_ca_cert"
                            .to_string(),
                    );
                }
            }
            common::config::ClientAuthMode::OptionalUnverified => {}
        }
    }

    if config.proxy.workload_trust_domain.trim().is_empty()
        || !config
            .proxy
            .workload_trust_domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        errors.push(
            "proxy.workload_trust_domain must be a non-empty valid SPIFFE trust domain".to_string(),
        );
    }
    if let Some(oidc) = config.gateway.oidc.as_ref() {
        if oidc
            .ca_cert
            .as_deref()
            .is_some_and(|path| path.trim().is_empty())
        {
            errors.push("gateway.oidc.ca_cert must not be empty when configured".to_string());
        }
    }

    if config.admin.tls_cert.is_some() != config.admin.tls_key.is_some() {
        errors
            .push("admin.tls_cert and admin.tls_key must both be set or both be unset".to_string());
    }

    validate_bind_address(
        "admin.bind_address",
        &config.admin.bind_address,
        &mut errors,
    );
    validate_bind_address(
        "admin.artifact_bind_address",
        &config.admin.artifact_bind_address,
        &mut errors,
    );
    validate_ip_literal(
        "runtime.instance_bind_address",
        &config.runtime.instance_bind_address,
        &mut errors,
    );
    match config.runtime.key_source.as_str() {
        "file" => {
            if config
                .runtime
                .key_file
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push("runtime.key_source = \"file\" requires runtime.key_file".to_string());
            }
        }
        "command" => {
            if config.runtime.key_command.is_empty()
                || config
                    .runtime
                    .key_command
                    .iter()
                    .any(|arg| arg.trim().is_empty())
            {
                errors.push(
                    "runtime.key_source = \"command\" requires runtime.key_command with non-empty argv entries"
                        .to_string(),
                );
            }
        }
        "vault-kv" => {
            if config
                .runtime
                .key_vault_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-kv\" requires runtime.key_vault_url".to_string(),
                );
            } else if let Some(url) = config.runtime.key_vault_url.as_deref() {
                match Url::parse(url.trim()) {
                    Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
                    Ok(_) => errors.push("runtime.key_vault_url must use http or https".to_string()),
                    Err(err) => errors.push(format!(
                        "runtime.key_vault_url is not a valid URL: {}",
                        err
                    )),
                }
            }
            if config
                .runtime
                .key_vault_token_env
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-kv\" requires runtime.key_vault_token_env"
                        .to_string(),
                );
            }
            if config
                .runtime
                .key_vault_path
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-kv\" requires runtime.key_vault_path".to_string(),
                );
            }
            if config.runtime.key_vault_mount.trim().is_empty() {
                errors.push("runtime.key_vault_mount must not be empty".to_string());
            }
            if config.runtime.key_vault_field.trim().is_empty() {
                errors.push("runtime.key_vault_field must not be empty".to_string());
            }
        }
        "vault-transit" => {
            if config
                .runtime
                .key_vault_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-transit\" requires runtime.key_vault_url"
                        .to_string(),
                );
            } else if let Some(url) = config.runtime.key_vault_url.as_deref() {
                match Url::parse(url.trim()) {
                    Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
                    Ok(_) => errors.push("runtime.key_vault_url must use http or https".to_string()),
                    Err(err) => errors.push(format!(
                        "runtime.key_vault_url is not a valid URL: {}",
                        err
                    )),
                }
            }
            if config
                .runtime
                .key_vault_token_env
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-transit\" requires runtime.key_vault_token_env"
                        .to_string(),
                );
            }
            if config.runtime.key_vault_transit_mount.trim().is_empty() {
                errors.push("runtime.key_vault_transit_mount must not be empty".to_string());
            }
            if config
                .runtime
                .key_vault_transit_key
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-transit\" requires runtime.key_vault_transit_key"
                        .to_string(),
                );
            }
            if config
                .runtime
                .key_vault_transit_context
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"vault-transit\" requires runtime.key_vault_transit_context"
                        .to_string(),
                );
            }
        }
        "aws-kms-hmac" => {
            if config
                .runtime
                .key_aws_kms_region
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"aws-kms-hmac\" requires runtime.key_aws_kms_region"
                        .to_string(),
                );
            }
            if let Some(endpoint) = config.runtime.key_aws_kms_endpoint.as_deref() {
                match Url::parse(endpoint.trim()) {
                    Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
                    Ok(_) => errors.push(
                        "runtime.key_aws_kms_endpoint must use http or https".to_string(),
                    ),
                    Err(err) => errors.push(format!(
                        "runtime.key_aws_kms_endpoint is not a valid URL: {}",
                        err
                    )),
                }
            }
            if config
                .runtime
                .key_aws_kms_key_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"aws-kms-hmac\" requires runtime.key_aws_kms_key_id"
                        .to_string(),
                );
            }
            if config
                .runtime
                .key_aws_kms_context
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                errors.push(
                    "runtime.key_source = \"aws-kms-hmac\" requires runtime.key_aws_kms_context"
                        .to_string(),
                );
            }
        }
        "generate" => {}
        spec if spec.starts_with("env:") || spec.starts_with("passphrase-env:") => {}
        other => errors.push(format!(
            "runtime.key_source '{}' is unsupported; expected generate, file, command, vault-kv, vault-transit, aws-kms-hmac, env:VAR_NAME, or passphrase-env:VAR_NAME",
            other
        )),
    }
    validate_admin_advertisement(config, &mut errors);
    validate_production_secret_policy(config, &mut errors);

    if config.auth.enabled && config.auth.require_tls && !admin_tls_material_configured(config) {
        errors.push(
            "auth.require_tls = true requires either admin.tls_cert/admin.tls_key or proxy.tls_cert/proxy.tls_key"
                .to_string(),
        );
    }

    if config.auth.enabled
        && !config.auth.require_tls
        && !bind_address_is_loopback(&config.admin.bind_address)
        && config.auth.trusted_proxies.is_empty()
    {
        errors.push(
            "auth.require_tls = false with a non-loopback admin.bind_address requires auth.trusted_proxies so forwarded client IP headers are only trusted from explicit peers"
                .to_string(),
        );
    }

    if !bind_address_is_loopback(&config.admin.artifact_bind_address)
        && effective_write_auth_token(config).is_none()
    {
        errors.push(
            "non-loopback admin.artifact_bind_address requires auth.write_token or legacy admin.auth_token so remote artifact uploads/authorization are not exposed without authentication"
                .to_string(),
        );
    }

    if let Some(ref key_hex) = config.runtime.upgrade_signing_public_key {
        let trimmed = key_hex.trim();
        match hex::decode(trimmed) {
            Ok(bytes) if bytes.len() == 32 => {}
            Ok(bytes) => errors.push(format!(
                "runtime.upgrade_signing_public_key must decode to 32 bytes, got {} bytes",
                bytes.len()
            )),
            Err(e) => errors.push(format!(
                "runtime.upgrade_signing_public_key is not valid hex: {}",
                e
            )),
        }
    }

    if config.runtime.pooling_total_component_instances == 0 {
        errors.push("runtime.pooling_total_component_instances must be > 0".to_string());
    }
    if config.runtime.pooling_allocator {
        if let Some(v) = config.runtime.pooling_total_core_instances {
            if v == 0 {
                errors.push("runtime.pooling_total_core_instances must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_total_memories {
            if v == 0 {
                errors.push("runtime.pooling_total_memories must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_total_tables {
            if v == 0 {
                errors.push("runtime.pooling_total_tables must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_total_stacks {
            if v == 0 {
                errors.push("runtime.pooling_total_stacks must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_max_core_instances_per_component {
            if v == 0 {
                errors.push(
                    "runtime.pooling_max_core_instances_per_component must be > 0".to_string(),
                );
            }
        }
        if let Some(v) = config.runtime.pooling_max_memories_per_component {
            if v == 0 {
                errors.push("runtime.pooling_max_memories_per_component must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_max_tables_per_component {
            if v == 0 {
                errors.push("runtime.pooling_max_tables_per_component must be > 0".to_string());
            }
        }
        if let Some(v) = config.runtime.pooling_max_memory_size_bytes {
            if v < 65_536 {
                errors.push(
                    "runtime.pooling_max_memory_size_bytes must be >= 65536 (1 Wasm page)"
                        .to_string(),
                );
            }
        }
        if let Some(v) = config.runtime.pooling_table_elements {
            if v == 0 {
                errors.push("runtime.pooling_table_elements must be > 0".to_string());
            }
        }
    }
    if config.runtime.p3_warm_instance_max_retained_memory_bytes > 0
        && config.runtime.p3_warm_instance_max_retained_memory_bytes < 65_536
    {
        errors.push(
            "runtime.p3_warm_instance_max_retained_memory_bytes must be 0 or >= 65536 (1 Wasm page)"
                .to_string(),
        );
    }

    let auth_config: common::auth::AuthConfig = config.auth.clone().into();
    if let Err(e) = auth_config.validate() {
        errors.push(e);
    }

    if config.admin.auth_token.is_some() && config.auth.enabled && config.auth.write_token.is_some()
    {
        errors.push(
            "both admin.auth_token (legacy) and auth.write_token are set — \
             remove admin.auth_token and use the [auth] section instead"
                .to_string(),
        );
    }

    if !errors.is_empty() {
        return Err(PlatformError::ConfigValidation(format!(
            "configuration validation failed:\n  - {}",
            errors.join("\n  - ")
        )));
    }

    Ok(())
}

pub(crate) fn validate_hot_config(config: &crate::hot::HotConfig) -> Result<(), PlatformError> {
    let mut errors = Vec::new();

    let valid_levels = ["trace", "debug", "info", "warn", "error"];
    if !valid_levels.contains(&config.logging.level.as_str()) {
        errors.push(format!(
            "invalid log level '{}', must be one of: {}",
            config.logging.level,
            valid_levels.join(", ")
        ));
    }

    if config.gc.disk_warning_threshold <= 0.0 || config.gc.disk_warning_threshold > 1.0 {
        errors.push("disk_warning_threshold must be between 0.0 and 1.0".to_string());
    }
    if config.gc.gc_interval_secs == 0 {
        errors.push("gc.gc_interval_secs must be greater than zero".to_string());
    }
    if config.gc.artifact_keep_versions == 0 {
        errors.push("artifact_keep_versions must be > 0".to_string());
    }

    if config.ebpf.fd_soft_limit >= config.ebpf.fd_hard_limit {
        errors.push("fd_soft_limit must be less than fd_hard_limit".to_string());
    }
    if config.ebpf.mem_low_threshold_pages <= config.ebpf.mem_critical_threshold_pages {
        errors.push(
            "mem_low_threshold_pages must be greater than mem_critical_threshold_pages".to_string(),
        );
    }

    if config.health.check_interval_secs == 0 {
        errors.push("check_interval_secs must be > 0".to_string());
    }
    if config.health.default_fuel_quota == 0 {
        errors.push("default_fuel_quota must be > 0".to_string());
    }
    if config.health.default_memory_pages == 0 {
        errors.push("default_memory_pages must be > 0".to_string());
    }
    if config.health.default_max_instances == 0 {
        errors.push("default_max_instances must be > 0".to_string());
    }
    if config.health.min_disk_free_bytes == 0 {
        errors.push("min_disk_free_bytes must be > 0".to_string());
    }
    if config.health.min_disk_free_inodes == 0 {
        errors.push("min_disk_free_inodes must be > 0".to_string());
    }
    if config.health.max_memory_bytes == 0 {
        errors.push("max_memory_bytes must be > 0".to_string());
    }
    let default_pool_bytes = u64::from(config.health.default_memory_pages)
        .checked_mul(65_536)
        .and_then(|bytes| bytes.checked_mul(config.health.default_max_instances as u64));
    if default_pool_bytes.is_none_or(|bytes| bytes > config.health.max_memory_bytes) {
        errors.push(
            "default_memory_pages * default_max_instances must fit within max_memory_bytes"
                .to_string(),
        );
    }

    if config.rate_limit.default_requests_per_second == 0 {
        errors.push("default_requests_per_second must be > 0".to_string());
    }

    if !errors.is_empty() {
        return Err(PlatformError::ConfigValidation(format!(
            "hot configuration validation failed:\n  - {}",
            errors.join("\n  - ")
        )));
    }

    Ok(())
}
