use super::{validate_cidrs, InstancePolicy, NetworkPolicy};
use crate::types::AppConfig;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Opt-in restrictive network profiles; absent keeps the legacy policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkProfile {
    Isolated,
    MeshOnly,
    EgressAllowlist,
}

pub fn canonical_http_host(host: &str) -> Result<String, String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.len() > 253
        || host.parse::<IpAddr>().is_ok()
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(format!("expected an exact DNS hostname, got {host:?}"));
    }
    Ok(host.to_ascii_lowercase())
}

pub fn is_mesh_http_host(host: &str) -> bool {
    canonical_http_host(host)
        .is_ok_and(|host| host.ends_with(".internal") && host.split('.').count() >= 3)
}

pub fn is_mesh_address(address: SocketAddr) -> bool {
    address.ip().to_canonical() == IpAddr::from([127, 0, 0, 1])
        && address.port() == crate::INTERNAL_GATEWAY_PORT
}

const RESERVED_PUBLIC_HTTPS_SUFFIXES: &[&str] =
    &[".local", ".localhost", ".internal", ".lan", ".home.arpa"];

/// Validate that `host` is a canonical public DNS name eligible for
/// `allow_public_https = true` (rejects IP literals, single-label hosts,
/// and local/private domains `.local`, `.localhost`, `.internal`, `.lan`,
/// and `.home.arpa`).
pub fn is_public_https_hostname(host: &str) -> Result<String, &'static str> {
    let canonical = canonical_http_host(host).map_err(|_| "invalid public HTTPS hostname")?;
    let Some((_, tld)) = canonical.rsplit_once('.') else {
        return Err("single-label hostname is prohibited for allow_public_https");
    };
    // RFC 3696 §2 / ICANN: public DNS TLDs are either alphabetic (>= 2 chars)
    // or punycode (`xn--...`). This rejects octal/hex/shorthand IPv4 literals
    // such as `0177.0.0.1`, `127.1`, `0x7f.0.0.1`, or `1.1` before DNS.
    let valid_tld =
        tld.len() >= 2 && (tld.bytes().all(|b| b.is_ascii_alphabetic()) || tld.starts_with("xn--"));
    if !valid_tld {
        return Err("numeric or non-public TLD is prohibited for allow_public_https");
    }
    if matches!(
        canonical.as_str(),
        "localhost" | "local" | "internal" | "lan" | "home.arpa"
    ) || RESERVED_PUBLIC_HTTPS_SUFFIXES
        .iter()
        .any(|suffix| canonical.ends_with(suffix))
    {
        return Err("local or internal domain is prohibited for allow_public_https");
    }
    Ok(canonical)
}

/// Returns true only if the canonicalized IP is strictly globally routable on
/// the public Internet (rejects loopback, RFC 1918, CGNAT 100.64/10,
/// link-local/metadata, ULA fc00::/7, multicast, unspecified, documentation,
/// benchmarking, 6to4/Teredo/ORCHID/NAT64, reserved ranges, and IPv4-mapped
/// IPv6 private/reserved addresses).
pub fn is_strictly_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || octets[0] == 0 // 0.0.0.0/8 "this network"
                || octets[0] >= 240 // 240.0.0.0/4 reserved
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT & 100.100.100.200
                || octets[..3] == [192, 0, 0] // 192.0.0.0/24 IETF protocol assignments
                || octets[..3] == [192, 88, 99] // 192.88.99.0/24 deprecated 6to4 relay anycast (RFC 7526)
                || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18)) // 198.18.0.0/15 benchmarking
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Only IANA global unicast 2000::/3, minus special-purpose sub-blocks.
            let in_global_unicast = (segs[0] & 0xe000) == 0x2000;
            let is_special = (segs[0] == 0x2001 && segs[1] == 0x0000) // 2001::/32 Teredo
                || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0) // 2001:2::/48 benchmarking
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010) // 2001:10::/28 ORCHID
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020) // 2001:20::/28 ORCHIDv2 (RFC 7343)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000) // 3fff::/20 documentation (RFC 9637)
                || segs[0] == 0x2002; // 2002::/16 6to4
            in_global_unicast && !is_special
        }
    }
}

/// Returns true if the canonicalized IP belongs to a reserved, loopback,
/// link-local, metadata, ULA, CGNAT, NAT64, 6to4, or unspecified range.
pub fn is_reserved_or_metadata_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] == 0 // 0.0.0.0/8
                || octets[0] >= 240 // 240.0.0.0/4 reserved
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT & 100.100.100.200
                || octets[..3] == [192, 0, 0] // 192.0.0.0/24 IETF protocol assignments
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (includes fd00::/8 AWS IMDSv6 fd00:ec2::254)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b) // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
                || segs[0] == 0x2002 // 2002::/16 6to4
                || segs[..6] == [0, 0, 0, 0, 0, 0] // ::/96 deprecated IPv4-compatible IPv6
        }
    }
}

impl NetworkPolicy {
    /// Additional profile constraints; CIDR and operator checks still apply.
    pub fn check_profile_destination(
        &self,
        address: SocketAddr,
        http: bool,
    ) -> Result<(), &'static str> {
        let ip = address.ip().to_canonical();
        // Even under the legacy (no-profile) policy, unspecified addresses (0.0.0.0 / ::)
        // route to loopback on Linux and must never bypass the loopback gate.
        if ip.is_unspecified() {
            return Err("unspecified destination address is prohibited");
        }
        let Some(profile) = self.profile else {
            if self.allow_public_https && !http {
                if self.allowed_cidrs.is_empty() {
                    return Err(
                        "allow_public_https denies direct raw socket connections without allowed_cidrs",
                    );
                }
                if !is_mesh_address(address) && is_reserved_or_metadata_ip(ip) {
                    return Err("allow_public_https prohibits reserved or metadata destination");
                }
            }
            return Ok(());
        };
        if profile == NetworkProfile::Isolated {
            return Err("isolated profile denies outbound traffic");
        }
        if is_mesh_address(address) {
            if profile == NetworkProfile::EgressAllowlist && self.allowed_cidrs.is_empty() {
                return Err(
                    "egress-allowlist requires 127.0.0.1/32 in allowed_cidrs to access local mesh",
                );
            }
            return Ok(());
        }
        if profile == NetworkProfile::MeshOnly {
            return Err("mesh-only permits only the local mesh gateway");
        }
        if !http
            && !self
                .allowed_tcp_endpoints
                .contains(&SocketAddr::new(ip, address.port()))
        {
            return Err("egress-allowlist denies direct raw socket connections");
        }
        if is_reserved_or_metadata_ip(ip) {
            return Err("profile prohibits reserved or metadata destination");
        }
        Ok(())
    }

    pub(super) fn validate_profile(&mut self) -> Result<(), String> {
        self.allowed_http_hosts = self
            .allowed_http_hosts
            .iter()
            .map(|host| canonical_http_host(host))
            .collect::<Result<_, _>>()?;
        if !self.allowed_tcp_endpoints.is_empty()
            && self.profile != Some(NetworkProfile::EgressAllowlist)
        {
            return Err("allowed_tcp_endpoints requires egress-allowlist".into());
        }
        let Some(profile) = self.profile else {
            return Ok(());
        };
        if self.allow_outbound_udp {
            return Err("restrictive profiles prohibit UDP".into());
        }
        if self.allow_dns {
            return Err("restrictive profiles prohibit raw WASI DNS; approved HTTP names resolve inside the HTTP transport".into());
        }
        match profile {
            NetworkProfile::Isolated if self.allow_public_https => {
                return Err("isolated profile cannot enable allow_public_https".into())
            }
            NetworkProfile::MeshOnly if self.allow_public_https => {
                return Err("mesh-only profile cannot enable allow_public_https".into())
            }
            NetworkProfile::Isolated if self.allow_outbound_tcp || self.allow_dns => {
                return Err("isolated profile prohibits outbound TCP and DNS".into())
            }
            NetworkProfile::MeshOnly if self.allow_dns => {
                return Err(
                    "mesh-only prohibits DNS; qualified .internal HTTP names resolve locally"
                        .into(),
                )
            }
            NetworkProfile::EgressAllowlist => {
                let has_explicit_targets =
                    !self.allowed_http_hosts.is_empty() || !self.allowed_tcp_endpoints.is_empty();
                if (!self.allow_public_https
                    && (self.allowed_cidrs.is_empty() || !has_explicit_targets))
                    || (has_explicit_targets && self.allowed_cidrs.is_empty())
                {
                    return Err(
                        "egress-allowlist requires allowed_cidrs and HTTP hosts or exact TCP endpoints (or allow_public_https = true)".into(),
                    );
                }
                if self.allowed_cidrs.iter().any(|cidr| {
                    cidr.parse::<ipnet::IpNet>().is_ok_and(|net| match net {
                        ipnet::IpNet::V4(v4) => v4.prefix_len() < 8,
                        ipnet::IpNet::V6(v6) => v6.prefix_len() < 16,
                    })
                }) {
                    return Err(
                        "egress-allowlist prohibits overly broad CIDRs (< /8 IPv4 or < /16 IPv6)"
                            .into(),
                    );
                }
            }
            _ => {}
        }
        if self.allow_outbound_tcp && self.max_egress_bytes == 0 {
            return Err("restrictive profiles require a positive max_egress_bytes budget".into());
        }
        Ok(())
    }
}

/// Operator policy, loaded before restoration and applied to every connect.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkAdmissionConfig {
    #[serde(default)]
    pub protected_namespaces: Vec<String>,
    /// Control-plane addresses/ranges and other node-wide forbidden egress.
    #[serde(default)]
    pub denied_cidrs: Vec<String>,
    /// Optional operator allow-list of host directories that applications may preopen.
    #[serde(default)]
    pub allowed_preopen_roots: Vec<String>,
}

impl NetworkAdmissionConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_cidrs(&self.denied_cidrs)?;
        if self.protected_namespaces.iter().any(|name| {
            name.is_empty() || name.contains('/') || name.bytes().any(|b| b.is_ascii_whitespace())
        }) {
            return Err("protected_namespaces requires nonempty namespace names".into());
        }
        for root in &self.allowed_preopen_roots {
            super::validate_preopen_path(root)?;
        }
        Ok(())
    }

    pub fn validate_app(&self, config: &AppConfig) -> Result<(), String> {
        let policy = config.resolve_instance_policy(config.wasm_bind_port)?;
        if config.namespace != config.id.namespace() {
            return Err("application namespace must match its qualified ID".into());
        }
        if self
            .protected_namespaces
            .iter()
            .any(|ns| ns == config.id.namespace())
        {
            if policy.network.profile.is_none() {
                return Err(
                    "protected namespace requires an explicit restrictive network profile".into(),
                );
            }
            for subject in &policy.network.allowed_trigger_subjects {
                if let Some(rest) = subject.strip_prefix("app.") {
                    if let Some((target_ns, _)) = rest.split_once('.') {
                        if target_ns != config.id.namespace() {
                            return Err(format!(
                                "protected namespace '{}' cannot subscribe to cross-namespace application trigger subject '{}'",
                                config.id.namespace(),
                                subject
                            ));
                        }
                    }
                }
            }
        }
        if !policy.filesystem.allowed_paths.is_empty() && !self.allowed_preopen_roots.is_empty() {
            for path in &policy.filesystem.allowed_paths {
                let candidate = std::path::Path::new(path);
                let allowed = self.allowed_preopen_roots.iter().any(|root| {
                    let root_path = std::path::Path::new(root);
                    candidate == root_path || candidate.starts_with(root_path)
                });
                if !allowed {
                    return Err(format!(
                        "filesystem allowed_path {:?} is outside node allowed_preopen_roots",
                        path
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn denies(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.denied_cidrs.iter().any(|cidr| {
            cidr.parse::<ipnet::IpNet>()
                .is_ok_and(|net| net.contains(&ip))
        })
    }

    pub fn effective_policy(&self, config: &AppConfig) -> Result<InstancePolicy, String> {
        self.validate_app(config)?;
        let mut policy = config.resolve_instance_policy(config.wasm_bind_port)?;
        policy
            .network
            .denied_cidrs
            .extend(self.denied_cidrs.clone());
        policy.network.denied_cidrs.sort();
        policy.network.denied_cidrs.dedup();
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{NetworkPolicyConfig, PolicyConfig};
    use crate::types::AppId;

    #[test]
    fn explicit_extended_network_limits_intersect_without_weakening_policy() {
        // Zero means unlimited bytes, but zero connections denies all connects.
        for (policy_bytes, extended_bytes, expected_bytes) in [
            (0, None, 0),
            (0, Some(0), 0),
            (0, Some(500), 500),
            (1000, None, 1000),
            (1000, Some(0), 1000),
            (1000, Some(500), 500),
            (1000, Some(2000), 1000),
        ] {
            for (extended_connections, expected_connections) in
                [(None, 5), (Some(0), 0), (Some(2), 2), (Some(10), 5)]
            {
                let mut app = AppConfig::default_for(AppId::new("limits", "v1"));
                app.policy = Some(PolicyConfig {
                    network: Some(NetworkPolicyConfig {
                        max_egress_bytes: Some(policy_bytes),
                        max_outbound_connections: Some(5),
                        ..Default::default()
                    }),
                    ..Default::default()
                });
                app.extended_limits = Some(
                    serde_json::from_value(serde_json::json!({
                        "max_net_egress_bytes": extended_bytes,
                        "max_outbound_connections": extended_connections,
                    }))
                    .unwrap(),
                );
                let policy = app.resolve_instance_policy(19000).unwrap();
                assert_eq!(policy.network.max_egress_bytes, expected_bytes);
                assert_eq!(
                    policy.network.max_outbound_connections,
                    expected_connections
                );
                assert_eq!(policy.network.allowed_bind_ports, vec![19000]);
            }
        }
        let mut app = AppConfig::default_for(AppId::new("legacy", "v1"));
        let legacy = app.resolve_instance_policy(8080).unwrap();
        app.extended_limits = Some(serde_json::from_value(serde_json::json!({})).unwrap());
        let empty = app.resolve_instance_policy(8080).unwrap();
        assert_eq!(
            empty.network.max_egress_bytes,
            legacy.network.max_egress_bytes
        );
        assert_eq!(
            empty.network.max_outbound_connections,
            legacy.network.max_outbound_connections
        );
    }

    fn config(profile: NetworkProfile) -> PolicyConfig {
        PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: Some(profile),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn restrictive_profile_defaults_and_overrides_fail_closed() {
        let isolated = config(NetworkProfile::Isolated)
            .resolve(8000)
            .unwrap()
            .network;
        assert!(
            !isolated.allow_outbound_tcp && !isolated.allow_dns && !isolated.allow_outbound_udp
        );
        let mesh = config(NetworkProfile::MeshOnly)
            .resolve(8000)
            .unwrap()
            .network;
        for address in ["127.0.0.1:9080", "[::ffff:127.0.0.1]:9080"] {
            assert!(mesh
                .check_profile_destination(address.parse().unwrap(), false)
                .is_ok());
        }
        for address in [
            "127.0.0.1:4222",
            "127.0.0.2:9080",
            "169.254.169.254:80",
            "1.1.1.1:443",
            "0.0.0.0:9080",
            "[::]:9080",
        ] {
            assert!(mesh
                .check_profile_destination(address.parse().unwrap(), true)
                .is_err());
        }
        let mut bad = config(NetworkProfile::MeshOnly);
        bad.network.as_mut().unwrap().allow_dns = Some(true);
        assert!(bad.resolve(8000).is_err());
        let mut bad = config(NetworkProfile::Isolated);
        bad.network.as_mut().unwrap().allow_outbound_tcp = Some(true);
        assert!(bad.resolve(8000).is_err());
    }

    #[test]
    fn legacy_profile_rejects_unspecified_addresses() {
        let legacy = NetworkPolicy::default();
        for address in ["0.0.0.0:8080", "[::]:8080", "[::ffff:0.0.0.0]:8080"] {
            assert!(
                legacy
                    .check_profile_destination(address.parse().unwrap(), false)
                    .is_err(),
                "{address} should be rejected"
            );
        }
        assert!(legacy
            .check_profile_destination("203.0.113.4:443".parse().unwrap(), false)
            .is_ok());
    }

    #[test]
    fn egress_profile_requires_bounded_explicit_hosts_and_cidrs() {
        let mut cfg = config(NetworkProfile::EgressAllowlist);
        assert!(cfg.resolve(8000).is_err());
        let net = cfg.network.as_mut().unwrap();
        net.allowed_cidrs = Some(vec!["203.0.113.0/24".into()]);
        net.allowed_http_hosts = Some(vec!["Models.Example.COM.".into()]);
        let policy = cfg.resolve(8000).unwrap().network;
        assert_eq!(policy.allowed_http_hosts, vec!["models.example.com"]);
        assert!(policy
            .check_profile_destination("203.0.113.4:443".parse().unwrap(), true)
            .is_ok());
        assert!(policy
            .check_profile_destination("203.0.113.4:443".parse().unwrap(), false)
            .is_err());
        for address in [
            "127.0.0.1:4222",
            "169.254.169.254:80",
            "100.100.100.200:80",
            "100.64.0.1:443",
            "192.0.0.1:443",
            "[fe80::1]:443",
            "[fd00:ec2::254]:80",
            "[64:ff9b::169.254.169.254]:80",
            "[2002:7f00:0001::1]:80",
            "[::ffff:127.0.0.1]:443",
            "0.0.0.0:80",
            "[::]:80",
        ] {
            assert!(
                policy
                    .check_profile_destination(address.parse().unwrap(), true)
                    .is_err(),
                "{address} should be prohibited"
            );
        }
        cfg.network.as_mut().unwrap().max_egress_bytes = Some(0);
        assert!(cfg.resolve(8000).is_err());
        cfg.network.as_mut().unwrap().max_egress_bytes = Some(1024);
        for broad in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "::/0",
            "::/1",
            "2000::/8",
        ] {
            cfg.network.as_mut().unwrap().allowed_cidrs = Some(vec![broad.into()]);
            assert!(cfg.resolve(8000).is_err(), "{broad} should be rejected");
        }
        for host in [
            "*.example.com",
            "http://example.com",
            "example.com:443",
            "127.0.0.1",
            "example..com",
            "bad-.example",
        ] {
            assert!(canonical_http_host(host).is_err(), "{host}");
        }
    }

    #[test]
    fn protected_admission_and_operator_denies_survive_effective_policy_resolution() {
        let admission = NetworkAdmissionConfig {
            protected_namespaces: vec!["agents".into()],
            denied_cidrs: vec!["172.20.0.10/32".into()],
            allowed_preopen_roots: Vec::new(),
        };
        let mut app = AppConfig::default_for(AppId::new_namespaced("agents", "harness", "v1"));
        assert!(admission.validate_app(&app).is_err());
        app.policy = Some(config(NetworkProfile::MeshOnly));
        admission.validate_app(&app).unwrap();
        assert!(admission
            .effective_policy(&app)
            .unwrap()
            .network
            .denied_cidrs
            .contains(&"172.20.0.10/32".into()));
        assert!(admission.denies("::ffff:172.20.0.10".parse().unwrap()));
        app.namespace = "default".into();
        assert!(admission.validate_app(&app).is_err());
    }

    #[test]
    fn caller_lists_distinguish_legacy_empty_and_exact_versioned_identities() {
        let mut route = crate::types::GatewayRouteConfig::default();
        assert!(route.caller_allowed(None));
        route.allowed_callers = Some(vec![]);
        assert!(!route.caller_allowed(None));
        assert!(!route.caller_allowed(Some("agents/researcher:v1")));
        route.allowed_callers = Some(vec!["agents/researcher:v1".into()]);
        assert!(route.caller_allowed(Some("agents/researcher:v1")));
        for caller in [
            None,
            Some("agents/researcher:v2"),
            Some("other/researcher:v1"),
        ] {
            assert!(!route.caller_allowed(caller));
        }
        for caller in [
            "researcher:v1",
            "agents/:v1",
            "agents:researcher/v1",
            "agents/*:v1",
            "agents/a:v1:v2",
        ] {
            route.allowed_callers = Some(vec![caller.into()]);
            assert!(route.validate_allowed_callers().is_err(), "{caller}");
            assert!(!route.caller_allowed(Some(caller)));
        }
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use crate::policy::{NetworkPolicyConfig, PolicyConfig};

    #[test]
    fn database_tcp_exception_is_exact_and_does_not_grant_http_or_dns() {
        let policy = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: Some(NetworkProfile::EgressAllowlist),
                allowed_cidrs: Some(vec!["172.20.0.20/32".into()]),
                allowed_tcp_endpoints: Some(vec!["172.20.0.20:5432".into()]),
                ..Default::default()
            }),
            ..Default::default()
        }
        .resolve(8080)
        .unwrap()
        .network;
        assert!(!policy.allow_dns);
        assert!(policy.allowed_http_hosts.is_empty());
        assert!(policy
            .check_profile_destination("172.20.0.20:5432".parse().unwrap(), false)
            .is_ok());
        for address in ["172.20.0.20:4222", "172.20.0.21:5432"] {
            assert!(policy
                .check_profile_destination(address.parse().unwrap(), false)
                .is_err());
        }
    }

    #[test]
    fn allow_public_https_hostname_and_ip_classifiers_reject_private_and_local_targets() {
        for valid in [
            "example.com",
            "Sub.Example.ORG.",
            "api-v2.news.co.uk",
            "xn--bcher-kva.xn--p1ai",
        ] {
            assert!(
                is_public_https_hostname(valid).is_ok(),
                "expected valid public hostname: {valid}"
            );
        }
        for invalid in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "::1",
            "1.1.1.1",
            "93.184.216.34",
            "0177.0.0.1",
            "127.1",
            "10.1",
            "1.1",
            "0x7f.0.0.1",
            "0x01.0x01.0x01.0x01",
            "169.254.43518",
            "localhost",
            "localhost.",
            "sub.localhost",
            "printer.local",
            "svc.agents.internal",
            "foo.internal",
            "box.lan",
            "router.home.arpa",
            "home.arpa",
            "metadata",
            "*.example.com",
        ] {
            assert!(
                is_public_https_hostname(invalid).is_err(),
                "expected rejected hostname: {invalid}"
            );
        }

        for public_ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "::ffff:93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            assert!(
                is_strictly_public_ip(public_ip.parse().unwrap()),
                "expected strictly public IP: {public_ip}"
            );
        }
        for non_public_ip in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "169.254.169.254",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "224.0.0.1",
            "ff02::1",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
            "2001:20::1",
            "3fff::1",
            "64:ff9b::10.0.0.1",
            "2002:7f00:1::1",
            "2001::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
        ] {
            assert!(
                !is_strictly_public_ip(non_public_ip.parse().unwrap()),
                "expected non-public IP to be rejected: {non_public_ip}"
            );
        }
    }

    #[test]
    fn allow_public_https_profile_validation_and_defaults() {
        // Default is false.
        let default_net = PolicyConfig::default().resolve(8080).unwrap().network;
        assert!(!default_net.allow_public_https);

        // EgressAllowlist + allow_public_https works without explicit CIDRs/hosts,
        // keeps DNS/UDP disabled, requires positive egress cap, and blocks raw TCP + mesh.
        let public_only = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: Some(NetworkProfile::EgressAllowlist),
                allow_public_https: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
        .resolve(8080)
        .unwrap()
        .network;
        assert!(public_only.allow_public_https);
        assert!(!public_only.allow_dns);
        assert!(!public_only.allow_outbound_udp);
        assert!(public_only.max_egress_bytes > 0);
        assert!(public_only
            .check_profile_destination("127.0.0.1:9080".parse().unwrap(), true)
            .is_err());
        assert!(public_only
            .check_profile_destination("93.184.216.34:443".parse().unwrap(), false)
            .is_err());

        // Combining explicit allowed_http_hosts with allow_public_https still requires allowed_cidrs.
        let missing_cidrs = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                profile: Some(NetworkProfile::EgressAllowlist),
                allow_public_https: Some(true),
                allowed_http_hosts: Some(vec!["internal.corp.test".into()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(missing_cidrs.resolve(8080).is_err());

        // Isolated and MeshOnly profiles reject allow_public_https.
        for forbidden_profile in [NetworkProfile::Isolated, NetworkProfile::MeshOnly] {
            let bad = PolicyConfig {
                network: Some(NetworkPolicyConfig {
                    profile: Some(forbidden_profile),
                    allow_public_https: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(
                bad.resolve(8080).is_err(),
                "{forbidden_profile:?} must reject allow_public_https"
            );
        }

        // Standalone allow_public_https without profile disables raw DNS and raw TCP by default.
        let standalone = PolicyConfig {
            network: Some(NetworkPolicyConfig {
                allow_public_https: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
        .resolve(8080)
        .unwrap()
        .network;
        assert!(standalone.allow_public_https);
        assert!(!standalone.allow_dns);
        assert!(standalone
            .check_profile_destination("93.184.216.34:443".parse().unwrap(), false)
            .is_err());
    }
}
