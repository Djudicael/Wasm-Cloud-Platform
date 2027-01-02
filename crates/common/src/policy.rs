//! WASI policy enforcement data structures.
//!
//! These types define the resource and network policies for Wasm applications,
//! which are enforced at the WASI host layer.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
mod network_profiles;
pub use network_profiles::{
    canonical_http_host, is_mesh_address, is_mesh_http_host, is_public_https_hostname,
    is_reserved_or_metadata_ip, is_strictly_public_ip, NetworkAdmissionConfig, NetworkProfile,
};

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Optional host-managed outbound mTLS client identity for external HTTPS calls.
///
/// The referenced secret keys are resolved strictly on the host by the runtime
/// from `SecretProvider`; private key bytes are never injected into the WASI
/// guest environment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct OutboundMtlsPolicy {
    /// Secret key holding the client certificate chain in PEM format.
    pub client_cert_secret: String,
    /// Secret key holding the client private key in PEM format.
    pub client_key_secret: String,
    /// Optional secret key holding a PEM CA bundle used to verify remote servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ca_secret: Option<String>,
    /// Optional canonical HTTPS hostnames allowed to receive this client identity.
    /// When non-empty, other HTTPS hosts use standard TLS without client auth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
}

impl OutboundMtlsPolicy {
    fn validate_secret_key(label: &str, key: &str) -> Result<(), String> {
        if key.is_empty()
            || key.len() > 256
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!("invalid outbound_mtls.{label} secret key"));
        }
        Ok(())
    }

    pub fn validate_and_canonicalize(&self) -> Result<Self, String> {
        Self::validate_secret_key("client_cert_secret", &self.client_cert_secret)?;
        Self::validate_secret_key("client_key_secret", &self.client_key_secret)?;
        if let Some(ca) = self.server_ca_secret.as_deref() {
            Self::validate_secret_key("server_ca_secret", ca)?;
        }
        let mut allowed_hosts = Vec::with_capacity(self.allowed_hosts.len());
        for host in &self.allowed_hosts {
            allowed_hosts.push(canonical_http_host(host)?);
        }
        Ok(Self {
            client_cert_secret: self.client_cert_secret.clone(),
            client_key_secret: self.client_key_secret.clone(),
            server_ca_secret: self.server_ca_secret.clone(),
            allowed_hosts,
        })
    }
}

/// Network policy for a single Wasm app instance.
/// Enforced at the WASI host layer before any network operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub profile: Option<NetworkProfile>,
    /// Allow outbound HTTPS (port 443 only) to strictly public DNS hostnames
    /// whose host-resolved IP addresses are globally routable (anti-SSRF /
    /// anti-DNS-rebinding). Defaults to `false` to preserve strict allowlist behavior.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_public_https: bool,
    #[serde(default)]
    pub allowed_http_hosts: Vec<String>,
    /// Explicit NATS subjects authorized for `kind = "nats"` triggers beyond
    /// the default app-scoped prefix `app.<namespace>.<app>.*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_trigger_subjects: Vec<String>,
    #[serde(default)]
    pub allowed_tcp_endpoints: Vec<std::net::SocketAddr>,
    /// Allow outbound TCP connections.
    pub allow_outbound_tcp: bool,

    /// Allow outbound UDP.
    pub allow_outbound_udp: bool,

    /// Allow raw WASI DNS resolution. Restrictive profiles disable this;
    /// egress-allowlist separately resolves only approved HTTP hostnames.
    pub allow_dns: bool,

    /// Allowed destination CIDRs for outbound connections.
    /// Empty = all destinations allowed (if allow_outbound_tcp/udp is true).
    /// Non-empty = only these CIDRs are allowed.
    pub allowed_cidrs: Vec<String>,

    /// Denied destination CIDRs (takes precedence over allowed_cidrs).
    /// Useful for blocking specific internal ranges (e.g., metadata service).
    pub denied_cidrs: Vec<String>,

    /// Maximum concurrent outbound connections.
    pub max_outbound_connections: u32,

    /// Maximum total egress bytes (0 = unlimited).
    /// When `egress_window_secs > 0`, this cap applies per rolling window;
    /// otherwise it applies to the cumulative lifetime of the instance.
    pub max_egress_bytes: u64,

    /// Maximum egress bytes per single incoming request / store execution (0 = unlimited).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_egress_bytes_per_request: u64,

    /// Sliding window duration in seconds for `max_egress_bytes` (0 = cumulative instance lifetime).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub egress_window_secs: u64,

    /// Optional soft watermark percentage (1..=99) of lifetime `max_egress_bytes`
    /// that triggers automatic graceful instance drain and hot-replacement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_drain_threshold_percent: Option<u8>,

    /// Optional maximum seconds to wait for in-flight requests to drain during
    /// automatic egress drain (requires `egress_drain_threshold_percent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_drain_timeout_secs: Option<u64>,

    /// Ports the app is allowed to bind to.
    /// Normally just one: the pre-bound port from the Supervisor.
    pub allowed_bind_ports: Vec<u16>,

    /// Allow inbound connections (for the app's HTTP server).
    /// This should always be true for apps that receive requests.
    pub allow_inbound: bool,

    /// Optional host-managed outbound mTLS client identity for HTTPS requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_mtls: Option<OutboundMtlsPolicy>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        NetworkPolicy {
            profile: None,
            allow_public_https: false,
            allowed_http_hosts: Vec::new(),
            allowed_trigger_subjects: Vec::new(),
            allowed_tcp_endpoints: Vec::new(),
            allow_outbound_tcp: true,
            allow_outbound_udp: false,
            allow_dns: true,
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            max_outbound_connections: 100,
            max_egress_bytes: 0, // unlimited by default
            max_egress_bytes_per_request: 0,
            egress_window_secs: 0,
            egress_drain_threshold_percent: None,
            egress_drain_timeout_secs: None,
            allowed_bind_ports: Vec::new(), // populated at spawn time
            allow_inbound: true,
            outbound_mtls: None,
        }
    }
}

impl NetworkPolicy {
    pub const MAX_EGRESS_WINDOW_SECS: u64 = 86_400;
    pub const MAX_EGRESS_DRAIN_TIMEOUT_SECS: u64 = 3_600;

    /// Soft byte watermark for automatic graceful drain on lifetime egress budgets.
    pub fn egress_drain_threshold_bytes(&self) -> Option<u64> {
        if self.max_egress_bytes == 0 || self.egress_window_secs > 0 {
            return None;
        }
        let pct = self.egress_drain_threshold_percent?;
        if !(1..=99).contains(&pct) {
            return None;
        }
        let threshold = ((u128::from(self.max_egress_bytes) * u128::from(pct)) / 100).max(1) as u64;
        Some(threshold)
    }

    pub(crate) fn validate_egress_policy(&self) -> Result<(), String> {
        if self.egress_window_secs > Self::MAX_EGRESS_WINDOW_SECS {
            return Err(format!(
                "egress_window_secs must be <= {}",
                Self::MAX_EGRESS_WINDOW_SECS
            ));
        }
        if self.egress_window_secs > 0 && self.max_egress_bytes == 0 {
            return Err("egress_window_secs requires a positive max_egress_bytes budget".into());
        }
        if self.max_egress_bytes_per_request > 0
            && self.max_egress_bytes > 0
            && self.max_egress_bytes_per_request > self.max_egress_bytes
        {
            return Err("max_egress_bytes_per_request cannot exceed max_egress_bytes".into());
        }
        if let Some(pct) = self.egress_drain_threshold_percent {
            if !(1..=99).contains(&pct) {
                return Err("egress_drain_threshold_percent must be between 1 and 99".into());
            }
            if self.max_egress_bytes == 0 {
                return Err(
                    "egress_drain_threshold_percent requires a positive max_egress_bytes budget"
                        .into(),
                );
            }
            if self.egress_window_secs > 0 {
                return Err(
                    "egress_drain_threshold_percent cannot be combined with egress_window_secs"
                        .into(),
                );
            }
        }
        if let Some(timeout_secs) = self.egress_drain_timeout_secs {
            if self.egress_drain_threshold_percent.is_none() {
                return Err(
                    "egress_drain_timeout_secs requires egress_drain_threshold_percent".into(),
                );
            }
            if timeout_secs == 0 || timeout_secs > Self::MAX_EGRESS_DRAIN_TIMEOUT_SECS {
                return Err(format!(
                    "egress_drain_timeout_secs must be between 1 and {}",
                    Self::MAX_EGRESS_DRAIN_TIMEOUT_SECS
                ));
            }
        }
        Ok(())
    }
}

/// Filesystem and I/O policy for a single Wasm app instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilesystemPolicy {
    /// Maximum number of simultaneously open file descriptors.
    pub max_open_fds: u32,

    /// Maximum total bytes written to the filesystem (0 = unlimited).
    pub max_fs_write_bytes: u64,

    /// Maximum total bytes read from the filesystem (0 = unlimited).
    pub max_fs_read_bytes: u64,

    /// Allow the app to create new files.
    pub allow_file_create: bool,

    /// Allow the app to delete files.
    pub allow_file_delete: bool,

    /// Allowed directories (preopen paths). Empty = no filesystem access.
    pub allowed_paths: Vec<String>,
}

impl Default for FilesystemPolicy {
    fn default() -> Self {
        FilesystemPolicy {
            max_open_fds: 64,
            max_fs_write_bytes: 0,
            max_fs_read_bytes: 0, // unlimited
            allow_file_create: false,
            allow_file_delete: false,
            allowed_paths: Vec::new(), // no filesystem by default
        }
    }
}

/// Combined policy for a Wasm instance.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstancePolicy {
    pub network: NetworkPolicy,
    pub filesystem: FilesystemPolicy,
}

/// Policy configuration stored in AppConfig (operator-facing).
/// Resolved into InstancePolicy at spawn time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PolicyConfig {
    /// Network policy overrides. None = use defaults.
    #[serde(default)]
    pub network: Option<NetworkPolicyConfig>,

    /// Filesystem policy overrides. None = use defaults.
    #[serde(default)]
    pub filesystem: Option<FilesystemPolicyConfig>,
}

/// Operator-facing network policy config (in TOML / deploy manifest).
/// All fields are optional — None means "use the platform default".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkPolicyConfig {
    #[serde(default)]
    pub profile: Option<NetworkProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_public_https: Option<bool>,
    pub allowed_http_hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_trigger_subjects: Option<Vec<String>>,
    pub allowed_tcp_endpoints: Option<Vec<String>>,
    pub allow_outbound_tcp: Option<bool>,
    pub allow_outbound_udp: Option<bool>,
    pub allow_dns: Option<bool>,
    pub allowed_cidrs: Option<Vec<String>>,
    pub denied_cidrs: Option<Vec<String>>,
    pub max_outbound_connections: Option<u32>,
    pub max_egress_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_egress_bytes_per_request: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_window_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_drain_threshold_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_drain_timeout_secs: Option<u64>,
    pub allow_inbound: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_mtls: Option<OutboundMtlsPolicy>,
}

/// Operator-facing filesystem policy config.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FilesystemPolicyConfig {
    pub max_open_fds: Option<u32>,
    pub max_fs_write_bytes: Option<u64>,
    pub max_fs_read_bytes: Option<u64>,
    pub allow_file_create: Option<bool>,
    pub allow_file_delete: Option<bool>,
    pub allowed_paths: Option<Vec<String>>,
}

impl PolicyConfig {
    /// Resolve this config into a full InstancePolicy, applying defaults
    /// for any fields not explicitly set.
    ///
    /// Validates CIDR strings and policy constraints. Returns an error if
    /// any CIDR is malformed or if required limits are zero.
    pub fn resolve(&self, assigned_port: u16) -> Result<InstancePolicy, String> {
        let mut net_default = NetworkPolicy::default();
        if let Some(profile) = self.network.as_ref().and_then(|net| net.profile) {
            net_default.profile = Some(profile);
            net_default.allow_dns = false;
            net_default.allow_outbound_tcp = profile != NetworkProfile::Isolated;
            net_default.max_egress_bytes = 16 * 1024 * 1024;
            if profile == NetworkProfile::MeshOnly {
                net_default.allowed_cidrs = vec!["127.0.0.1/32".into()];
            }
        } else if self
            .network
            .as_ref()
            .and_then(|net| net.allow_public_https)
            .unwrap_or(false)
        {
            // Host-side HTTP transport resolves DNS internally; disable raw
            // WASI DNS by default so guests cannot bypass public-HTTPS checks.
            net_default.allow_dns = false;
        }
        let fs_default = FilesystemPolicy::default();

        let mut network = match &self.network {
            Some(cfg) => {
                // Validate CIDR strings before using them
                if let Some(ref cidrs) = cfg.allowed_cidrs {
                    validate_cidrs(cidrs)?;
                }
                if let Some(ref cidrs) = cfg.denied_cidrs {
                    validate_cidrs(cidrs)?;
                }
                // Validate connection limit is positive
                if let Some(limit) = cfg.max_outbound_connections {
                    if limit == 0 {
                        return Err("max_outbound_connections must be > 0".to_string());
                    }
                }
                NetworkPolicy {
                    profile: cfg.profile,
                    allow_public_https: cfg
                        .allow_public_https
                        .unwrap_or(net_default.allow_public_https),
                    allowed_http_hosts: cfg.allowed_http_hosts.clone().unwrap_or_default(),
                    allowed_trigger_subjects: cfg
                        .allowed_trigger_subjects
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|subject| {
                            crate::triggers::validate_nats_subject(subject)?;
                            Ok(subject.clone())
                        })
                        .collect::<Result<_, String>>()?,
                    allowed_tcp_endpoints: cfg
                        .allowed_tcp_endpoints
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|endpoint| {
                            let address: std::net::SocketAddr = endpoint.parse().map_err(|_| {
                                format!("invalid TCP endpoint literal: {endpoint:?}")
                            })?;
                            if address.port() == 0 {
                                return Err("TCP endpoint port must be nonzero".into());
                            }
                            Ok(std::net::SocketAddr::new(
                                address.ip().to_canonical(),
                                address.port(),
                            ))
                        })
                        .collect::<Result<_, String>>()?,
                    allow_outbound_tcp: cfg
                        .allow_outbound_tcp
                        .unwrap_or(net_default.allow_outbound_tcp),
                    allow_outbound_udp: cfg
                        .allow_outbound_udp
                        .unwrap_or(net_default.allow_outbound_udp),
                    allow_dns: cfg.allow_dns.unwrap_or(net_default.allow_dns),
                    allowed_cidrs: cfg
                        .allowed_cidrs
                        .clone()
                        .unwrap_or(net_default.allowed_cidrs),
                    denied_cidrs: cfg.denied_cidrs.clone().unwrap_or(net_default.denied_cidrs),
                    max_outbound_connections: cfg
                        .max_outbound_connections
                        .unwrap_or(net_default.max_outbound_connections),
                    max_egress_bytes: cfg.max_egress_bytes.unwrap_or(net_default.max_egress_bytes),
                    max_egress_bytes_per_request: cfg
                        .max_egress_bytes_per_request
                        .unwrap_or(net_default.max_egress_bytes_per_request),
                    egress_window_secs: cfg
                        .egress_window_secs
                        .unwrap_or(net_default.egress_window_secs),
                    egress_drain_threshold_percent: cfg
                        .egress_drain_threshold_percent
                        .or(net_default.egress_drain_threshold_percent),
                    egress_drain_timeout_secs: cfg
                        .egress_drain_timeout_secs
                        .or(net_default.egress_drain_timeout_secs),
                    allowed_bind_ports: vec![assigned_port],
                    allow_inbound: cfg.allow_inbound.unwrap_or(net_default.allow_inbound),
                    outbound_mtls: cfg
                        .outbound_mtls
                        .as_ref()
                        .map(OutboundMtlsPolicy::validate_and_canonicalize)
                        .transpose()?,
                }
            }
            None => NetworkPolicy {
                allowed_bind_ports: vec![assigned_port],
                ..net_default
            },
        };
        network.validate_egress_policy()?;
        network.validate_profile()?;

        let filesystem = match &self.filesystem {
            Some(cfg) => {
                // Validate FD limit is positive
                if let Some(limit) = cfg.max_open_fds {
                    if limit == 0 {
                        return Err("max_open_fds must be > 0".to_string());
                    }
                }
                let filesystem = FilesystemPolicy {
                    max_open_fds: cfg.max_open_fds.unwrap_or(fs_default.max_open_fds),
                    max_fs_write_bytes: cfg
                        .max_fs_write_bytes
                        .unwrap_or(fs_default.max_fs_write_bytes),
                    max_fs_read_bytes: cfg
                        .max_fs_read_bytes
                        .unwrap_or(fs_default.max_fs_read_bytes),
                    allow_file_create: cfg
                        .allow_file_create
                        .unwrap_or(fs_default.allow_file_create),
                    allow_file_delete: cfg
                        .allow_file_delete
                        .unwrap_or(fs_default.allow_file_delete),
                    allowed_paths: cfg
                        .allowed_paths
                        .clone()
                        .unwrap_or(fs_default.allowed_paths),
                };
                validate_filesystem_policy(&filesystem)?;
                filesystem
            }
            None => {
                validate_filesystem_policy(&fs_default)?;
                fs_default
            }
        };

        Ok(InstancePolicy {
            network,
            filesystem,
        })
    }
}

const SENSITIVE_HOST_ROOTS: &[&str] = &[
    "/proc", "/sys", "/etc", "/dev", "/boot", "/root", "/run", "/var/run",
];

fn is_sensitive_host_path(path: &Path) -> bool {
    if path == Path::new("/") {
        return true;
    }
    SENSITIVE_HOST_ROOTS.iter().any(|root| {
        let root_path = Path::new(root);
        path == root_path || path.starts_with(root_path)
    })
}

/// Validate a single host directory intended for WASI preopen.
///
/// Rejects empty paths, relative paths, `..` traversal components, null bytes,
/// sensitive system roots (`/`, `/proc`, `/sys`, `/etc`, `/dev`, `/boot`, `/root`,
/// `/run`, `/var/run`), and symlinks (when the path exists on disk).
pub fn validate_preopen_path(raw_path: &str) -> Result<(), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("allowed_paths cannot contain empty entries".to_string());
    }
    if trimmed.contains('\0') {
        return Err("allowed_paths cannot contain NUL bytes".to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!(
            "allowed_paths must use absolute host paths: {:?}",
            raw_path
        ));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(format!(
                "allowed_paths must not contain '..' traversal components: {:?}",
                raw_path
            ));
        }
    }
    if is_sensitive_host_path(path) {
        return Err(format!(
            "allowed_paths prohibits sensitive host root path: {:?}",
            raw_path
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "allowed_paths must not target a symlink: {:?}",
                raw_path
            ));
        }
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if is_sensitive_host_path(&canonical) {
                return Err(format!(
                    "allowed_paths canonicalizes to a sensitive host root: {:?}",
                    raw_path
                ));
            }
        }
    }
    Ok(())
}

/// Validate a host directory intended for WASI preopen and, when the node
/// defines `allowed_roots`, require that both the requested path and its
/// canonicalized target (if present on disk) reside under one of those roots.
pub fn validate_preopen_path_under_roots(
    raw_path: &str,
    allowed_roots: &[String],
) -> Result<(), String> {
    validate_preopen_path(raw_path)?;
    if allowed_roots.is_empty() {
        return Ok(());
    }
    let path = Path::new(raw_path.trim());
    let under_any = |candidate: &Path| {
        allowed_roots.iter().any(|root| {
            let root_path = Path::new(root.trim());
            candidate == root_path || candidate.starts_with(root_path)
        })
    };
    if !under_any(path) {
        return Err(format!(
            "allowed_paths entry {:?} is outside node allowed_preopen_roots",
            raw_path
        ));
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        if !under_any(&canonical) {
            return Err(format!(
                "allowed_paths entry {:?} canonicalizes outside node allowed_preopen_roots",
                raw_path
            ));
        }
    }
    Ok(())
}

fn validate_filesystem_policy(filesystem: &FilesystemPolicy) -> Result<(), String> {
    for path in &filesystem.allowed_paths {
        validate_preopen_path(path)?;
    }

    let has_writable_preopen = !filesystem.allowed_paths.is_empty()
        && (filesystem.allow_file_create || filesystem.allow_file_delete);
    if filesystem.max_fs_write_bytes > 0 && !has_writable_preopen {
        return Err(
            "max_fs_write_bytes requires at least one writable allowed_path; host filesystem writes are opt-in only"
                .to_string(),
        );
    }

    Ok(())
}

/// Validate that all strings in a CIDR list are parseable.
/// Returns `Ok(())` if all are valid, or `Err` with the first invalid CIDR.
pub fn validate_cidrs(cidrs: &[String]) -> Result<(), String> {
    for cidr in cidrs {
        if cidr.parse::<ipnet::IpNet>().is_err() {
            return Err(format!("invalid CIDR: {:?}", cidr));
        }
    }
    Ok(())
}

/// Pre-defined policy profiles for common application types.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PolicyProfile {
    /// HTTP API: inbound allowed, outbound TCP/DNS allowed, no filesystem.
    HttpApi,
    /// Background worker: no inbound, outbound TCP/DNS allowed, no filesystem.
    BackgroundWorker,
    /// Static site: inbound allowed, no outbound, read-only filesystem.
    StaticSite,
    /// Database proxy: inbound allowed, outbound TCP to database CIDRs only.
    DatabaseProxy,
    /// Unrestricted: broad network allowed for trusted internal apps; filesystem preopens remain explicit.
    Unrestricted,
}

impl PolicyProfile {
    /// Convert a profile to a concrete PolicyConfig.
    pub fn to_config(&self) -> PolicyConfig {
        match self {
            PolicyProfile::HttpApi => PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: None,
                    allowed_http_hosts: None,
                    allowed_tcp_endpoints: None,
                    allow_outbound_tcp: Some(true),
                    allow_outbound_udp: Some(false),
                    allow_dns: Some(true),
                    allowed_cidrs: None,
                    denied_cidrs: None,
                    max_outbound_connections: Some(100),
                    max_egress_bytes: Some(0),
                    allow_inbound: Some(true),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: Some(64),
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(0),
                    allow_file_create: Some(false),
                    allow_file_delete: Some(false),
                    allowed_paths: Some(Vec::new()),
                }),
            },
            PolicyProfile::BackgroundWorker => PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: None,
                    allowed_http_hosts: None,
                    allowed_tcp_endpoints: None,
                    allow_outbound_tcp: Some(true),
                    allow_outbound_udp: Some(false),
                    allow_dns: Some(true),
                    allowed_cidrs: None,
                    denied_cidrs: None,
                    max_outbound_connections: Some(50),
                    max_egress_bytes: Some(0),
                    allow_inbound: Some(false),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: Some(32),
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(0),
                    allow_file_create: Some(false),
                    allow_file_delete: Some(false),
                    allowed_paths: Some(Vec::new()),
                }),
            },
            PolicyProfile::StaticSite => PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: None,
                    allowed_http_hosts: None,
                    allowed_tcp_endpoints: None,
                    allow_outbound_tcp: Some(false),
                    allow_outbound_udp: Some(false),
                    allow_dns: Some(false),
                    allowed_cidrs: None,
                    denied_cidrs: None,
                    max_outbound_connections: Some(1),
                    max_egress_bytes: Some(0),
                    allow_inbound: Some(true),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: Some(32),
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(100 * 1024 * 1024), // 100 MB read
                    allow_file_create: Some(false),
                    allow_file_delete: Some(false),
                    allowed_paths: Some(vec!["/static".to_string()]),
                }),
            },
            PolicyProfile::DatabaseProxy => PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: None,
                    allowed_http_hosts: None,
                    allowed_tcp_endpoints: None,
                    allow_outbound_tcp: Some(true),
                    allow_outbound_udp: Some(false),
                    allow_dns: Some(true),
                    allowed_cidrs: Some(vec![
                        "10.0.0.0/8".to_string(),
                        "172.16.0.0/12".to_string(),
                        "192.168.0.0/16".to_string(),
                    ]),
                    denied_cidrs: None,
                    max_outbound_connections: Some(200),
                    max_egress_bytes: Some(0),
                    allow_inbound: Some(true),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: Some(128),
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(0),
                    allow_file_create: Some(false),
                    allow_file_delete: Some(false),
                    allowed_paths: Some(Vec::new()),
                }),
            },
            PolicyProfile::Unrestricted => PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: None,
                    allowed_http_hosts: None,
                    allowed_tcp_endpoints: None,
                    allow_outbound_tcp: Some(true),
                    allow_outbound_udp: Some(true),
                    allow_dns: Some(true),
                    allowed_cidrs: None,
                    denied_cidrs: None,
                    max_outbound_connections: None,
                    max_egress_bytes: Some(0),
                    allow_inbound: Some(true),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: None,
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(0),
                    allow_file_create: Some(true),
                    allow_file_delete: Some(true),
                    // Never preopen host root "/" by default; operators must supply explicit paths.
                    allowed_paths: Some(Vec::new()),
                }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_cidrs_valid() {
        let cidrs = vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "169.254.169.254/32".to_string(),
            "::1/128".to_string(),
            "fd00::/8".to_string(),
        ];
        assert!(validate_cidrs(&cidrs).is_ok());
    }

    #[test]
    fn test_validate_cidrs_invalid() {
        let cidrs = vec!["not-a-cidr".to_string()];
        assert!(validate_cidrs(&cidrs).is_err());
        assert!(validate_cidrs(&cidrs).unwrap_err().contains("invalid CIDR"));
    }

    #[test]
    fn test_validate_cidrs_mixed() {
        let cidrs = vec!["10.0.0.0/8".to_string(), "garbage".to_string()];
        let result = validate_cidrs(&cidrs);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("garbage"));
    }

    #[test]
    fn test_resolve_rejects_zero_max_connections() {
        let config = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: None,
                allowed_http_hosts: None,
                allowed_tcp_endpoints: None,
                allow_outbound_tcp: Some(true),
                allow_outbound_udp: None,
                allow_dns: None,
                allowed_cidrs: None,
                denied_cidrs: None,
                max_outbound_connections: Some(0),
                max_egress_bytes: None,
                allow_inbound: None,
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        let result = config.resolve(8080);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("max_outbound_connections must be > 0"));
    }

    #[test]
    fn test_resolve_rejects_zero_max_open_fds() {
        let config = PolicyConfig {
            network: None,
            filesystem: Some(FilesystemPolicyConfig {
                max_open_fds: Some(0),
                max_fs_write_bytes: None,
                max_fs_read_bytes: None,
                allow_file_create: None,
                allow_file_delete: None,
                allowed_paths: None,
            }),
        };
        let result = config.resolve(8080);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("max_open_fds must be > 0"));
    }

    #[test]
    fn test_resolve_rejects_invalid_cidr() {
        let config = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: None,
                allowed_http_hosts: None,
                allowed_tcp_endpoints: None,
                allow_outbound_tcp: Some(true),
                allow_outbound_udp: None,
                allow_dns: None,
                allowed_cidrs: Some(vec!["not-valid".to_string()]),
                denied_cidrs: None,
                max_outbound_connections: None,
                max_egress_bytes: None,
                allow_inbound: None,
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        let result = config.resolve(8080);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid CIDR"));
    }

    #[test]
    fn test_network_policy_default() {
        let policy = NetworkPolicy::default();
        assert!(policy.allow_outbound_tcp);
        assert!(!policy.allow_outbound_udp);
        assert!(policy.allow_dns);
        assert!(policy.allowed_cidrs.is_empty());
        assert!(policy.denied_cidrs.is_empty());
        assert_eq!(policy.max_outbound_connections, 100);
        assert_eq!(policy.max_egress_bytes, 0);
        assert!(policy.allowed_bind_ports.is_empty());
        assert!(policy.allow_inbound);
    }

    #[test]
    fn test_filesystem_policy_default() {
        let policy = FilesystemPolicy::default();
        assert_eq!(policy.max_open_fds, 64);
        assert_eq!(policy.max_fs_write_bytes, 0);
        assert_eq!(policy.max_fs_read_bytes, 0);
        assert!(!policy.allow_file_create);
        assert!(!policy.allow_file_delete);
        assert!(policy.allowed_paths.is_empty());
    }

    #[test]
    fn test_policy_config_resolve_defaults() {
        let config = PolicyConfig::default();
        let instance_policy = config.resolve(8080).unwrap();
        assert_eq!(instance_policy.network.allowed_bind_ports, vec![8080]);
        assert!(instance_policy.network.allow_outbound_tcp);
        assert!(!instance_policy.network.allow_outbound_udp);
        assert!(instance_policy.network.allow_dns);
        assert!(instance_policy.network.allow_inbound);
        assert_eq!(instance_policy.filesystem.max_open_fds, 64);
    }

    #[test]
    fn test_policy_config_resolve_with_overrides() {
        let config = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: None,
                allowed_http_hosts: None,
                allowed_tcp_endpoints: None,
                allow_outbound_tcp: Some(false),
                allow_outbound_udp: Some(true),
                allow_dns: Some(false),
                allowed_cidrs: Some(vec!["10.0.0.0/8".to_string()]),
                denied_cidrs: Some(vec!["10.1.0.0/16".to_string()]),
                max_outbound_connections: Some(50),
                max_egress_bytes: Some(1024 * 1024),
                allow_inbound: Some(false),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: Some(FilesystemPolicyConfig {
                max_open_fds: Some(128),
                max_fs_write_bytes: Some(100 * 1024 * 1024),
                max_fs_read_bytes: Some(200 * 1024 * 1024),
                allow_file_create: Some(true),
                allow_file_delete: Some(false),
                allowed_paths: Some(vec!["/tmp".to_string()]),
            }),
        };
        let instance_policy = config.resolve(9090).unwrap();
        assert_eq!(instance_policy.network.allowed_bind_ports, vec![9090]);
        assert!(!instance_policy.network.allow_outbound_tcp);
        assert!(instance_policy.network.allow_outbound_udp);
        assert!(!instance_policy.network.allow_dns);
        assert!(!instance_policy.network.allow_inbound);
        assert_eq!(
            instance_policy.network.allowed_cidrs,
            vec!["10.0.0.0/8".to_string()]
        );
        assert_eq!(
            instance_policy.network.denied_cidrs,
            vec!["10.1.0.0/16".to_string()]
        );
        assert_eq!(instance_policy.network.max_outbound_connections, 50);
        assert_eq!(instance_policy.network.max_egress_bytes, 1024 * 1024);
        assert_eq!(instance_policy.filesystem.max_open_fds, 128);
        assert_eq!(
            instance_policy.filesystem.max_fs_write_bytes,
            100 * 1024 * 1024
        );
        assert_eq!(
            instance_policy.filesystem.max_fs_read_bytes,
            200 * 1024 * 1024
        );
        assert!(instance_policy.filesystem.allow_file_create);
        assert!(!instance_policy.filesystem.allow_file_delete);
        assert_eq!(
            instance_policy.filesystem.allowed_paths,
            vec!["/tmp".to_string()]
        );
    }

    #[test]
    fn test_policy_profile_http_api() {
        let config = PolicyProfile::HttpApi.to_config();
        assert!(config.network.is_some());
        let network = config.network.unwrap();
        assert_eq!(network.allow_outbound_tcp, Some(true));
        assert_eq!(network.allow_outbound_udp, Some(false));
        assert_eq!(network.allow_dns, Some(true));
        assert_eq!(network.max_outbound_connections, Some(100));
        assert_eq!(network.max_egress_bytes, Some(0));
        assert_eq!(network.allow_inbound, Some(true));
        let filesystem = config.filesystem.unwrap();
        assert_eq!(filesystem.max_open_fds, Some(64));
        assert_eq!(filesystem.max_fs_write_bytes, Some(0));
        assert_eq!(filesystem.max_fs_read_bytes, Some(0));
        assert_eq!(filesystem.allow_file_create, Some(false));
        assert_eq!(filesystem.allow_file_delete, Some(false));
        assert_eq!(filesystem.allowed_paths, Some(Vec::new()));
    }

    #[test]
    fn test_policy_profile_background_worker() {
        let config = PolicyProfile::BackgroundWorker.to_config();
        assert!(config.network.is_some());
        let network = config.network.unwrap();
        assert_eq!(network.allow_outbound_tcp, Some(true));
        assert_eq!(network.allow_outbound_udp, Some(false));
        assert_eq!(network.allow_dns, Some(true));
        assert_eq!(network.max_outbound_connections, Some(50));
        assert_eq!(network.allow_inbound, Some(false));
        let filesystem = config.filesystem.unwrap();
        assert_eq!(filesystem.max_open_fds, Some(32));
        assert_eq!(filesystem.max_fs_write_bytes, Some(0));
    }

    #[test]
    fn test_resolve_rejects_write_budget_without_writable_path() {
        let config = PolicyConfig {
            network: None,
            filesystem: Some(FilesystemPolicyConfig {
                max_open_fds: None,
                max_fs_write_bytes: Some(1024),
                max_fs_read_bytes: None,
                allow_file_create: Some(false),
                allow_file_delete: Some(false),
                allowed_paths: Some(vec!["/tmp".to_string()]),
            }),
        };

        let err = config.resolve(8080).unwrap_err();
        assert!(err.contains("max_fs_write_bytes requires at least one writable allowed_path"));
    }

    #[test]
    fn test_resolve_rejects_relative_allowed_path() {
        let config = PolicyConfig {
            network: None,
            filesystem: Some(FilesystemPolicyConfig {
                max_open_fds: None,
                max_fs_write_bytes: Some(0),
                max_fs_read_bytes: Some(0),
                allow_file_create: Some(false),
                allow_file_delete: Some(false),
                allowed_paths: Some(vec!["tmp/cache".to_string()]),
            }),
        };

        let err = config.resolve(8080).unwrap_err();
        assert!(err.contains("allowed_paths must use absolute host paths"));
    }

    #[test]
    fn test_resolve_rejects_sensitive_and_traversal_paths() {
        for forbidden in ["/", "/etc", "/etc/passwd", "/proc", "/sys", "/tmp/../etc"] {
            let config = PolicyConfig {
                network: None,
                filesystem: Some(FilesystemPolicyConfig {
                    max_open_fds: None,
                    max_fs_write_bytes: Some(0),
                    max_fs_read_bytes: Some(0),
                    allow_file_create: Some(false),
                    allow_file_delete: Some(false),
                    allowed_paths: Some(vec![forbidden.to_string()]),
                }),
            };
            assert!(
                config.resolve(8080).is_err(),
                "{forbidden} should be rejected"
            );
        }
    }

    #[test]
    fn test_resolve_accepts_explicit_writable_absolute_path() {
        let config = PolicyConfig {
            network: None,
            filesystem: Some(FilesystemPolicyConfig {
                max_open_fds: Some(8),
                max_fs_write_bytes: Some(4096),
                max_fs_read_bytes: Some(0),
                allow_file_create: Some(true),
                allow_file_delete: Some(false),
                allowed_paths: Some(vec!["/tmp/wcp-scratch".to_string()]),
            }),
        };

        let policy = config.resolve(8080).unwrap();
        assert_eq!(policy.filesystem.max_fs_write_bytes, 4096);
        assert_eq!(
            policy.filesystem.allowed_paths,
            vec!["/tmp/wcp-scratch".to_string()]
        );
        assert!(policy.filesystem.allow_file_create);
    }

    #[test]
    fn test_policy_profile_static_site() {
        let config = PolicyProfile::StaticSite.to_config();
        assert!(config.network.is_some());
        let network = config.network.unwrap();
        assert_eq!(network.allow_outbound_tcp, Some(false));
        assert_eq!(network.allow_outbound_udp, Some(false));
        assert_eq!(network.allow_dns, Some(false));
        assert_eq!(network.max_outbound_connections, Some(1));
        assert_eq!(network.allow_inbound, Some(true));
        let filesystem = config.filesystem.unwrap();
        assert_eq!(filesystem.max_fs_read_bytes, Some(100 * 1024 * 1024));
        assert_eq!(filesystem.allowed_paths, Some(vec!["/static".to_string()]));
    }

    #[test]
    fn test_policy_profile_database_proxy() {
        let config = PolicyProfile::DatabaseProxy.to_config();
        assert!(config.network.is_some());
        let network = config.network.unwrap();
        assert_eq!(network.allow_outbound_tcp, Some(true));
        assert_eq!(network.allow_outbound_udp, Some(false));
        assert_eq!(network.allow_dns, Some(true));
        assert_eq!(network.allow_inbound, Some(true));
        assert_eq!(
            network.allowed_cidrs,
            Some(vec![
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ])
        );
        assert_eq!(network.max_outbound_connections, Some(200));
    }

    #[test]
    fn test_policy_profile_unrestricted() {
        let config = PolicyProfile::Unrestricted.to_config();
        assert!(config.network.is_some());
        let network = config.network.unwrap();
        assert_eq!(network.allow_outbound_tcp, Some(true));
        assert_eq!(network.allow_outbound_udp, Some(true));
        assert_eq!(network.allow_dns, Some(true));
        assert_eq!(network.max_egress_bytes, Some(0));
        assert_eq!(network.allow_inbound, Some(true));
        let filesystem = config.filesystem.unwrap();
        assert_eq!(filesystem.max_fs_write_bytes, Some(0));
        assert_eq!(filesystem.max_fs_read_bytes, Some(0));
        assert_eq!(filesystem.allow_file_create, Some(true));
        assert_eq!(filesystem.allow_file_delete, Some(true));
        assert_eq!(filesystem.allowed_paths, Some(Vec::new()));
    }

    #[test]
    fn test_egress_policy_validation_and_backwards_compat_serialization() {
        // Unset new fields must omit themselves from JSON for strict backwards compatibility.
        let default_net = NetworkPolicy::default();
        let json = serde_json::to_value(&default_net).unwrap();
        let obj = json.as_object().unwrap();
        assert!(!obj.contains_key("max_egress_bytes_per_request"));
        assert!(!obj.contains_key("egress_window_secs"));
        assert!(!obj.contains_key("egress_drain_threshold_percent"));
        assert!(!obj.contains_key("egress_drain_timeout_secs"));

        // Sliding window + per-request cap resolves cleanly.
        let cfg = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(64 * 1024 * 1024),
                max_egress_bytes_per_request: Some(4 * 1024 * 1024),
                egress_window_secs: Some(60),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        let resolved = cfg.resolve(8080).unwrap();
        assert_eq!(resolved.network.max_egress_bytes, 64 * 1024 * 1024);
        assert_eq!(
            resolved.network.max_egress_bytes_per_request,
            4 * 1024 * 1024
        );
        assert_eq!(resolved.network.egress_window_secs, 60);
        assert_eq!(resolved.network.egress_drain_threshold_bytes(), None);

        // Lifetime budget + graceful drain threshold resolves cleanly.
        let drain_cfg = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(1000),
                max_egress_bytes_per_request: Some(250),
                egress_drain_threshold_percent: Some(75),
                egress_drain_timeout_secs: Some(45),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        let drain_resolved = drain_cfg.resolve(8080).unwrap();
        assert_eq!(
            drain_resolved.network.egress_drain_threshold_bytes(),
            Some(750)
        );
        assert_eq!(drain_resolved.network.egress_drain_timeout_secs, Some(45));

        // Reject window without positive max_egress_bytes.
        let bad_window = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(0),
                egress_window_secs: Some(60),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        assert!(bad_window.resolve(8080).is_err());

        // Reject per-request cap larger than instance/window cap.
        let bad_per_req = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(1024),
                max_egress_bytes_per_request: Some(2048),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        assert!(bad_per_req.resolve(8080).is_err());

        // Reject drain threshold out of range (0 or 100).
        for pct in [0, 100] {
            let bad_pct = PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    max_egress_bytes: Some(1024),
                    egress_drain_threshold_percent: Some(pct),
                    ..NetworkPolicyConfig::default()
                }),
                filesystem: None,
            };
            assert!(bad_pct.resolve(8080).is_err());
        }

        // Reject combining drain threshold with sliding window.
        let bad_combo = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(1024),
                egress_window_secs: Some(60),
                egress_drain_threshold_percent: Some(80),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        assert!(bad_combo.resolve(8080).is_err());

        // Reject drain timeout without drain threshold or zero timeout.
        let bad_timeout_no_pct = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(1024),
                egress_drain_timeout_secs: Some(30),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        assert!(bad_timeout_no_pct.resolve(8080).is_err());

        let bad_timeout_zero = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                max_egress_bytes: Some(1024),
                egress_drain_threshold_percent: Some(80),
                egress_drain_timeout_secs: Some(0),
                ..NetworkPolicyConfig::default()
            }),
            filesystem: None,
        };
        assert!(bad_timeout_zero.resolve(8080).is_err());
    }
}
