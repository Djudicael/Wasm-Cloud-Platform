// crates/proxy/src/config.rs
use std::time::Duration;

/// Timeouts configured at the Pingora HttpProxy level.
/// These apply to all connections before routing.
#[derive(Debug, Clone)]
pub struct ProxyTimeouts {
    /// Maximum time to receive the full HTTP request headers.
    /// Defends against slowloris: if a client sends headers slower than this,
    /// the connection is dropped.
    pub request_header_read_timeout: Duration,

    /// Maximum time to receive the full HTTP request body from the client.
    /// Enforced on both HTTP/1.1 downstream reads (`set_read_timeout`) and
    /// total streaming upload duration (`request_body_filter`, returning 408).
    pub request_body_read_timeout: Duration,

    /// Default maximum time to wait for response headers/data from an upstream
    /// WASI application before Pingora times out the read (default: 60s).
    /// Separate from `request_body_read_timeout` so slow LLM/AI upstreams are
    /// not cut off at the 30s client upload timeout.
    pub upstream_read_timeout: Duration,

    /// Hard operator ceiling on `peer.options.read_timeout` even when a target
    /// application declares a longer `request_timeout_ms` (default: 320s,
    /// covering the max valid `request_timeout_ms = 300s` plus the 5s local
    /// safety margin and 10s remote-steering hop margin).
    pub max_upstream_read_timeout: Duration,

    /// Maximum time a keep-alive or HTTP/2 connection can stand idle between requests.
    pub keepalive_idle_timeout: Duration,

    /// Maximum size of HTTP request headers (bytes).
    /// Prevents memory exhaustion from oversized header attacks.
    pub max_header_size: usize,

    /// Maximum number of concurrent connections per source IP.
    /// Prevents a single source from monopolizing connection slots.
    pub max_connections_per_ip: u32,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        ProxyTimeouts {
            request_header_read_timeout: Duration::from_secs(10),
            request_body_read_timeout: Duration::from_secs(30),
            upstream_read_timeout: Duration::from_secs(60),
            max_upstream_read_timeout: Duration::from_secs(320),
            keepalive_idle_timeout: Duration::from_secs(60),
            max_header_size: 8 * 1024, // 8 KB
            max_connections_per_ip: 256,
        }
    }
}

impl ProxyTimeouts {
    /// Safety margin added above an application's declared `request_timeout_ms`
    /// so the WASI runtime deadline fires cleanly before Pingora emits a 502/504.
    pub const APP_TIMEOUT_MARGIN: Duration = Duration::from_secs(5);

    /// Additional hop/cold-start margin when forwarding a request to a sibling
    /// node via remote steering (`steered_remote == true`), preventing Node A
    /// from timing out before Node B's cold start and inner WASI deadline complete.
    pub const REMOTE_STEER_HOP_MARGIN: Duration = Duration::from_secs(10);

    /// Compute the effective Pingora upstream read timeout for a local upstream
    /// targeting an application with optional `app_timeout` (`request_timeout_ms`).
    ///
    /// Uses `min(max(upstream_read_timeout, app_timeout + 5s), max_upstream_read_timeout)`
    /// when `app_timeout` is set, and `min(upstream_read_timeout, max_upstream_read_timeout)`
    /// otherwise.
    pub fn effective_upstream_read_timeout(&self, app_timeout: Option<Duration>) -> Duration {
        self.effective_upstream_read_timeout_for_peer(app_timeout, false)
    }

    /// Compute the effective Pingora upstream read timeout for either a local
    /// WASI upstream (`steered_remote = false`) or a remote-steered sibling node
    /// (`steered_remote = true`), adding `REMOTE_STEER_HOP_MARGIN` for peer hops
    /// while still honoring the operator `max_upstream_read_timeout` ceiling.
    pub fn effective_upstream_read_timeout_for_peer(
        &self,
        app_timeout: Option<Duration>,
        steered_remote: bool,
    ) -> Duration {
        let cap = self.max_upstream_read_timeout.max(Duration::from_secs(1));
        let base = self.upstream_read_timeout.max(Duration::from_secs(1));
        let local_target = match app_timeout {
            Some(app) => base.max(app.saturating_add(Self::APP_TIMEOUT_MARGIN)),
            None => base,
        };
        let target = if steered_remote {
            local_target.saturating_add(Self::REMOTE_STEER_HOP_MARGIN)
        } else {
            local_target
        };
        target.min(cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_timeouts() {
        let timeouts = ProxyTimeouts::default();
        assert_eq!(
            timeouts.request_header_read_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(timeouts.request_body_read_timeout, Duration::from_secs(30));
        assert_eq!(timeouts.upstream_read_timeout, Duration::from_secs(60));
        assert_eq!(timeouts.max_upstream_read_timeout, Duration::from_secs(320));
        assert_eq!(timeouts.keepalive_idle_timeout, Duration::from_secs(60));
        assert_eq!(timeouts.max_header_size, 8192);
        assert_eq!(timeouts.max_connections_per_ip, 256);
    }

    #[test]
    fn test_effective_upstream_read_timeout_alignment_and_ceiling() {
        let timeouts = ProxyTimeouts::default();
        // Default without explicit app timeout uses upstream_read_timeout (60s).
        assert_eq!(
            timeouts.effective_upstream_read_timeout(None),
            Duration::from_secs(60)
        );
        // Short app timeout does not shrink below base upstream_read_timeout.
        assert_eq!(
            timeouts.effective_upstream_read_timeout(Some(Duration::from_secs(15))),
            Duration::from_secs(60)
        );
        // 90s app timeout aligns to 90s + 5s = 95s.
        assert_eq!(
            timeouts.effective_upstream_read_timeout(Some(Duration::from_secs(90))),
            Duration::from_secs(95)
        );
        // Max valid 300s app timeout retains its full 5s safety margin (305s <= 320s).
        assert_eq!(
            timeouts.effective_upstream_read_timeout(Some(Duration::from_secs(300))),
            Duration::from_secs(305)
        );
        // Remote steering adds REMOTE_STEER_HOP_MARGIN (10s), still capped at ceiling.
        assert_eq!(
            timeouts.effective_upstream_read_timeout_for_peer(Some(Duration::from_secs(90)), true),
            Duration::from_secs(105)
        );
        assert_eq!(
            timeouts.effective_upstream_read_timeout_for_peer(Some(Duration::from_secs(300)), true),
            Duration::from_secs(315)
        );
        // Operator ceiling caps even larger configured values.
        let custom = ProxyTimeouts {
            request_body_read_timeout: Duration::from_secs(1),
            upstream_read_timeout: Duration::from_secs(4),
            max_upstream_read_timeout: Duration::from_secs(12),
            ..Default::default()
        };
        assert_eq!(
            custom.effective_upstream_read_timeout(None),
            Duration::from_secs(4)
        );
        assert_eq!(
            custom.effective_upstream_read_timeout(Some(Duration::from_secs(5))),
            Duration::from_secs(10)
        );
        assert_eq!(
            custom.effective_upstream_read_timeout_for_peer(Some(Duration::from_secs(5)), true),
            Duration::from_secs(12)
        );
        assert_eq!(
            custom.effective_upstream_read_timeout(Some(Duration::from_secs(20))),
            Duration::from_secs(12)
        );
    }
}
