use super::*;
use std::collections::HashMap;

#[test]
fn optional_request_budget_survives_manifest_config_export_roundtrip() {
    let mut manifest: DeployManifest =
        toml::from_str("[app]\nname = \"budget-app\"\nversion = \"v1\"\n").unwrap();
    assert_eq!(manifest.fuel.request_timeout_ms, None);
    manifest.fuel.request_timeout_ms = Some(180000);
    let config = manifest.to_app_config();
    assert_eq!(config.request_timeout_ms, Some(180000));
    let restored = super::conversion::manifest_from_config(&config, None, &[]);
    let encoded = toml::to_string(&restored).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().request_timeout_ms, Some(180000));
}

#[test]
fn schedules_round_trip_and_reject_unsupported_or_unbounded_options() {
    let input = r#"
[app]
name = "sched-app"
version = "v1"
[[triggers]]
kind = "schedule"
id = "dispatch"
every = "2s"
route = "/_platform/triggers/dispatch"
method = "POST"
max_concurrency = 4
timeout = "25s"
"#;
    let manifest: DeployManifest = toml::from_str(input).unwrap();
    let config = manifest.to_app_config();
    common::triggers::validate(&config.triggers).unwrap();
    let restored = super::conversion::manifest_from_config(&config, None, &[]);
    let encoded = toml::to_string(&restored).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().triggers, config.triggers);
    for bad in [
        input.replace("schedule", "nats"),
        format!("{input}\nsubject = \"jobs\"\n"),
    ] {
        assert!(toml::from_str::<DeployManifest>(&bad).is_err());
    }
    for bad in [
        input.replace("2s", "0s"),
        input.replace("max_concurrency = 4", "max_concurrency = 0"),
        input.replace("/_platform/triggers/dispatch", "/dispatch"),
        input.replace("POST", "GET"),
    ] {
        let parsed: DeployManifest = toml::from_str(&bad).unwrap();
        assert!(common::triggers::validate(&parsed.triggers).is_err());
    }
}

#[test]
fn test_manifest_parse_minimal() {
    let toml = r#"
[app]
name = "test-app"
version = "v1"
namespace = "production"
wasm_artifact = "./test.wasm"

[fuel]
quota = 100000000
memory_pages = 512
max_instances = 5
idle_timeout_secs = 60
"#;
    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    assert_eq!(manifest.app.name, "test-app");
    assert_eq!(manifest.app.version, "v1");
    assert_eq!(manifest.app.namespace, "production");
    assert_eq!(manifest.app.wasm_artifact, "./test.wasm");
    assert_eq!(manifest.fuel.quota, 100000000);
    assert_eq!(manifest.fuel.memory_pages, 512);
    assert!(manifest.artifact.is_none());
}

#[test]
fn test_manifest_parses_node_local_dependency_placement() {
    let toml = r#"
[app]
name = "orders"
version = "v1"
namespace = "production"

[placement]
policy = "every_node"
local_dependencies = ["production/payments:v1"]
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let config = manifest.to_app_config();
    assert_eq!(config.placement, common::types::PlacementPolicy::EveryNode);
    assert_eq!(
        config.local_dependencies,
        vec![common::types::AppId::new_namespaced(
            "production",
            "payments",
            "v1"
        )]
    );
}

#[test]
fn test_manifest_parse_with_gateway() {
    let toml = r#"
[app]
name = "api-users"
version = "v2"
wasm_artifact = "./api.wasm"

[gateway]
host = "api.example.com"

[gateway.auth]
policy = "roles"
allowed_roles = ["admin", "user"]

[[gateway.endpoints]]
path = "/health"
methods = ["GET"]
auth = "none"

[[gateway.endpoints]]
path = "/api/admin"
methods = ["POST"]
auth = "roles"
allowed_roles = ["admin"]
required_scopes = ["admin:users"]
"#;
    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let gw = manifest.gateway.as_ref().unwrap();
    assert_eq!(gw.host, Some("api.example.com".to_string()));
    assert!(gw.routes.is_empty());
    let auth = gw.auth.as_ref().unwrap();
    assert_eq!(auth.policy, "roles");
    assert_eq!(auth.allowed_roles, vec!["admin", "user"]);
    assert_eq!(gw.endpoints.len(), 2);
    assert_eq!(gw.endpoints[0].path, "/health");
    assert_eq!(gw.endpoints[0].auth, "none");
    assert_eq!(gw.endpoints[1].path, "/api/admin");
    assert_eq!(gw.endpoints[1].required_scopes, vec!["admin:users"]);
}

#[test]
fn test_manifest_to_app_config() {
    let manifest = DeployManifest {
        triggers: Vec::new(),
        limits: None,
        app: AppManifestSection {
            name: "test".to_string(),
            version: "v1".to_string(),
            namespace: "staging".to_string(),
            description: String::new(),
            wasm_artifact: "./test.wasm".to_string(),
            wasm_bind_port: 8080,
        },
        fuel: FuelManifestSection {
            request_timeout_ms: None,
            quota: 1000000,
            memory_pages: 1024,
            max_instances: 3,
            idle_timeout_secs: 120,
        },
        policy: None,
        gateway: None,
        env: {
            let mut m = HashMap::new();
            m.insert("LOG_LEVEL".to_string(), "debug".to_string());
            m
        },
        secrets: HashMap::new(),
        api_keys: vec![],
        artifact: None,
        placement: PlacementManifestSection::default(),
    };

    let config = manifest.to_app_config();
    assert_eq!(config.id.0, "staging/test:v1");
    assert_eq!(config.namespace, "staging");
    assert_eq!(config.fuel_quota.0, 1000000);
    assert_eq!(config.memory_limit.0, 1024);
    assert_eq!(config.max_instances, 3);
    assert_eq!(config.env_vars.get("LOG_LEVEL"), Some(&"debug".to_string()));
}

#[test]
fn test_manifest_to_gateway_config() {
    let manifest = DeployManifest {
        triggers: Vec::new(),
        limits: None,
        app: AppManifestSection::default(),
        fuel: FuelManifestSection::default(),
        policy: None,
        gateway: Some(GatewayManifestSection {
            allowed_callers: None,
            host: Some("api.example.com".to_string()),
            routes: Vec::new(),
            auth: Some(GatewayAuthManifest {
                policy: "authenticated".to_string(),
                allowed_roles: vec![],
                client_id: None,
            }),
            cors: None,
            rate_limit: Some(common::types::RouteRateLimit {
                requests_per_second: 100,
                burst_capacity: 20,
                distributed: false,
            }),
            circuit_breaker: None,
            transform: None,
            endpoints: vec![EndpointRuleManifest {
                path: "/health".to_string(),
                methods: vec!["GET".to_string()],
                auth: "none".to_string(),
                allowed_roles: vec![],
                required_scopes: vec!["status:read".to_string()],
                client_id: None,
                rate_limit: None,
                mtls: None,
            }],
            forward_workload_mtls: false,
            mtls: common::types::MtlsRequirement::None,
        }),
        env: HashMap::new(),
        secrets: HashMap::new(),
        api_keys: vec![],
        artifact: None,
        placement: PlacementManifestSection::default(),
    };

    let gw = manifest.to_gateway_config().unwrap();
    assert_eq!(gw.auth, common::types::AuthPolicy::Authenticated);
    assert_eq!(gw.rate_limit.as_ref().unwrap().requests_per_second, 100);
    assert!(!gw.rate_limit.as_ref().unwrap().distributed);
    assert_eq!(gw.endpoints.len(), 1);
    assert_eq!(gw.endpoints[0].required_scopes, vec!["status:read"]);
}

#[test]
fn test_manifest_to_routes_supports_host_and_explicit_routes() {
    let toml = r#"
[app]
name = "api-users"
version = "v2"
namespace = "tenant-a"

[gateway]
host = "API.EXAMPLE.COM"

[[gateway.routes]]
host = "api.example.com"
path_prefix = "/v1"
strip_prefix = true
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let app_id = common::types::AppId::new_namespaced("tenant-a", "api-users", "v2");
    let routes = manifest.to_routes(&app_id).unwrap();

    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].host, "api.example.com");
    assert_eq!(routes[0].path_prefix, "/");
    assert!(!routes[0].strip_prefix);
    assert_eq!(routes[1].host, "api.example.com");
    assert_eq!(routes[1].path_prefix, "/v1");
    assert!(routes[1].strip_prefix);
}

#[test]
fn test_manifest_to_routes_rejects_duplicate_host_and_prefix() {
    let toml = r#"
[app]
name = "api-users"
version = "v2"

[gateway]
host = "api.example.com"

[[gateway.routes]]
host = "api.example.com"
path_prefix = "/"
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let app_id = common::types::AppId::new_namespaced("default", "api-users", "v2");
    let err = manifest.to_routes(&app_id).unwrap_err().to_string();
    assert!(err.contains("duplicate gateway route"));
}

#[test]
fn test_manifest_to_routes_normalizes_path_prefix() {
    let toml = r#"
[app]
name = "api-users"
version = "v2"

[[gateway.routes]]
host = "api.example.com"
path_prefix = "v1"
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let app_id = common::types::AppId::new_namespaced("default", "api-users", "v2");
    let routes = manifest.to_routes(&app_id).unwrap();
    assert_eq!(routes[0].path_prefix, "/v1");
}

#[test]
fn test_manifest_rate_limit_defaults_to_node_local_when_distributed_is_omitted() {
    let toml = r#"
[app]
name = "api-users"
version = "v1"
wasm_artifact = "./api.wasm"

[gateway.rate_limit]
requests_per_second = 100
burst_capacity = 20
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let rate_limit = manifest
        .gateway
        .as_ref()
        .and_then(|gateway| gateway.rate_limit.as_ref())
        .unwrap();
    assert!(!rate_limit.distributed);
}

#[test]
fn test_manifest_parse_remote_artifact_section() {
    let toml = r#"
[app]
name = "api-users"
version = "v1"

[artifact]
url = "https://example.com/api-users.wasm"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
credential_ref = "github-packages-reader"
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let artifact = manifest.artifact.unwrap();
    assert_eq!(artifact.url, "https://example.com/api-users.wasm");
    assert_eq!(
        artifact.sha256,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        artifact.credential_ref.as_deref(),
        Some("github-packages-reader")
    );
    assert!(artifact.reference.is_none());
}

#[test]
fn test_manifest_parse_oci_artifact_reference_section() {
    let toml = r#"
[app]
name = "api-users"
version = "v1"

[artifact]
reference = "oci://ghcr.io/example-org/api-users@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
credential_ref = "ghcr-reader"
"#;

    let manifest: DeployManifest = toml::from_str(toml).unwrap();
    let artifact = manifest.artifact.unwrap();
    assert_eq!(
        artifact.reference.as_deref(),
        Some(
            "oci://ghcr.io/example-org/api-users@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
    );
    assert_eq!(artifact.credential_ref.as_deref(), Some("ghcr-reader"));
    assert!(artifact.url.is_empty());
    assert!(artifact.sha256.is_empty());
}

#[test]
fn restrictive_policy_and_caller_list_round_trip_through_manifest() {
    let input = r#"
[app]
name = "model-gateway"
version = "v2"
namespace = "agents"
[policy.network]
profile = "egress-allowlist"
allowed_cidrs = ["203.0.113.0/24"]
allowed_http_hosts = ["models.example.com"]
max_egress_bytes = 1048576
[gateway]
allowed_callers = ["agents/broker:v1"]
"#;
    let manifest: DeployManifest = toml::from_str(input).unwrap();
    let config = manifest.to_app_config();
    let policy = config.policy.as_ref().unwrap().resolve(8080).unwrap();
    assert_eq!(
        policy.network.profile,
        Some(common::policy::NetworkProfile::EgressAllowlist)
    );
    let gateway = manifest.to_gateway_config().unwrap();
    gateway.validate_allowed_callers().unwrap();
    let restored = super::conversion::manifest_from_config(&config, Some(&gateway), &[]);
    let encoded = toml::to_string(&restored).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_gateway_config(), Some(gateway));
    assert_eq!(decoded.to_app_config().policy, config.policy);
}

#[test]
fn extended_limits_survive_manifest_config_and_export_round_trip() {
    let manifest: DeployManifest =
        toml::from_str("[app]\nname = \"limits-app\"\nversion = \"v1\"\n[limits]\nmax_table_elements=11000\nmax_open_fds=12\n").unwrap();
    let config = manifest.to_app_config();
    let limits = config.extended_limits.as_ref().unwrap();
    assert_eq!(limits.max_table_elements, Some(11000));
    assert_eq!(limits.max_open_fds, Some(12));
    assert_eq!(limits.to_limits().max_outbound_connections, 16);
    let exported = super::conversion::manifest_from_config(&config, None, &[]);
    let encoded = toml::to_string(&exported).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(
        decoded.to_app_config().extended_limits,
        config.extended_limits
    );
    let omitted: DeployManifest =
        toml::from_str("[app]\nname = \"limits-app\"\nversion = \"v1\"\n").unwrap();
    assert!(omitted.to_app_config().extended_limits.is_none());
    assert!(!toml::to_string(&omitted).unwrap().contains("[limits]"));
    assert_eq!(
        common::types::ExtendedLimits::default().max_table_elements,
        10000
    );
}

#[test]
fn egress_window_and_drain_policy_round_trip_through_manifest() {
    let window_toml = r#"
[app]
name = "worker"
version = "v1"
namespace = "agents"

[policy.network]
profile = "mesh-only"
max_egress_bytes = 67108864
max_egress_bytes_per_request = 8388608
egress_window_secs = 60
"#;
    let manifest: DeployManifest = toml::from_str(window_toml).unwrap();
    let cfg = manifest.to_app_config();
    let resolved = cfg.policy.as_ref().unwrap().resolve(8080).unwrap();
    assert_eq!(resolved.network.max_egress_bytes, 67_108_864);
    assert_eq!(resolved.network.max_egress_bytes_per_request, 8_388_608);
    assert_eq!(resolved.network.egress_window_secs, 60);
    let exported = super::conversion::manifest_from_config(&cfg, None, &[]);
    let encoded = toml::to_string(&exported).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().policy, cfg.policy);

    let drain_toml = r#"
[app]
name = "worker"
version = "v1"
namespace = "agents"

[policy.network]
profile = "mesh-only"
max_egress_bytes = 67108864
egress_drain_threshold_percent = 75
egress_drain_timeout_secs = 45
"#;
    let manifest: DeployManifest = toml::from_str(drain_toml).unwrap();
    let cfg = manifest.to_app_config();
    let resolved = cfg.policy.as_ref().unwrap().resolve(8080).unwrap();
    assert_eq!(resolved.network.egress_drain_threshold_percent, Some(75));
    assert_eq!(resolved.network.egress_drain_timeout_secs, Some(45));
    assert_eq!(
        resolved.network.egress_drain_threshold_bytes(),
        Some(50_331_648)
    );
    let exported = super::conversion::manifest_from_config(&cfg, None, &[]);
    let encoded = toml::to_string(&exported).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().policy, cfg.policy);
}

#[test]
fn allow_public_https_policy_round_trips_through_manifest_and_defaults_false() {
    let public_toml = r#"
[app]
name = "web-collector"
version = "v1"
namespace = "agents"

[policy.network]
profile = "egress-allowlist"
allow_public_https = true
max_egress_bytes = 67108864
max_outbound_connections = 16
"#;
    let manifest: DeployManifest = toml::from_str(public_toml).unwrap();
    let cfg = manifest.to_app_config();
    let resolved = cfg.policy.as_ref().unwrap().resolve(8080).unwrap();
    assert!(resolved.network.allow_public_https);
    assert!(!resolved.network.allow_dns);
    assert!(!resolved.network.allow_outbound_udp);
    assert_eq!(resolved.network.max_egress_bytes, 67_108_864);
    assert_eq!(resolved.network.max_outbound_connections, 16);

    let exported = super::conversion::manifest_from_config(&cfg, None, &[]);
    let encoded = toml::to_string(&exported).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().policy, cfg.policy);

    let default_toml = r#"
[app]
name = "strict-app"
version = "v1"

[policy.network]
profile = "egress-allowlist"
allowed_http_hosts = ["models.example.com"]
allowed_cidrs = ["203.0.113.0/24"]
"#;
    let default_manifest: DeployManifest = toml::from_str(default_toml).unwrap();
    let default_resolved = default_manifest
        .to_app_config()
        .policy
        .as_ref()
        .unwrap()
        .resolve(8080)
        .unwrap();
    assert!(!default_resolved.network.allow_public_https);
}

#[test]
fn nats_triggers_round_trip_through_manifest_and_enforce_subject_and_route_rules() {
    let manifest_toml = r#"
[app]
name = "app-api"
version = "v1"
namespace = "product"

[[triggers]]
id = "background-runs"
kind = "nats"
subject = "app.product.app-api.run-ready"
route = "/_platform/triggers/background-runs"
method = "POST"
max_concurrency = 4
timeout = "120s"
max_payload_bytes = 65536
"#;
    let manifest: DeployManifest = toml::from_str(manifest_toml).unwrap();
    let cfg = manifest.to_app_config();
    common::triggers::validate_app_config(&cfg).unwrap();
    let nats = cfg.triggers[0].as_nats().expect("nats trigger");
    let qg = nats.effective_queue_group(&cfg.id);
    assert!(qg.starts_with("wcp_app_"), "scoped queue group: {qg}");
    assert!(qg.ends_with("_background-runs"), "{qg}");
    assert!(qg.len() <= 128);
    let exported = super::conversion::manifest_from_config(&cfg, None, &[]);
    let encoded = toml::to_string(&exported).unwrap();
    let decoded: DeployManifest = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_app_config().triggers, cfg.triggers);

    // Wildcard subject is rejected.
    let bad_wildcard = manifest_toml.replace("app.product.app-api.run-ready", "app.product.>");
    let bad_manifest: DeployManifest = toml::from_str(&bad_wildcard).unwrap();
    assert!(common::triggers::validate_app_config(&bad_manifest.to_app_config()).is_err());

    // Route outside /_platform/triggers/ is rejected.
    let bad_route = manifest_toml.replace("/_platform/triggers/background-runs", "/internal/runs");
    let bad_route_manifest: DeployManifest = toml::from_str(&bad_route).unwrap();
    assert!(common::triggers::validate_app_config(&bad_route_manifest.to_app_config()).is_err());

    // Cross-namespace subject without allowed_trigger_subjects is rejected.
    let cross_ns = manifest_toml.replace(
        "app.product.app-api.run-ready",
        "app.other.secret.run-ready",
    );
    let cross_ns_manifest: DeployManifest = toml::from_str(&cross_ns).unwrap();
    assert!(common::triggers::validate_app_config(&cross_ns_manifest.to_app_config()).is_err());
}
