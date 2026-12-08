use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum number of tracked client rate-limit buckets before stale/oldest eviction.
const MAX_BUCKETS: usize = 10_000;
/// Stale bucket age threshold used during opportunistic eviction when full.
const EVICT_STALE_AGE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateLimitKey {
    /// IPv4 address (exact /32).
    V4(std::net::Ipv4Addr),
    /// IPv6 /64 prefix (high 64 bits) to prevent trivial /64 address-rotation bypasses.
    V6Prefix(u64),
    /// Shared sentinel bucket for requests whose peer IP could not be determined.
    UnknownPeer,
}

impl RateLimitKey {
    fn from_ip(ip: Option<IpAddr>) -> Self {
        match ip {
            Some(IpAddr::V4(v4)) => Self::V4(v4),
            Some(IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::V4(v4)
                } else {
                    Self::V6Prefix(ipv6_prefix_64(v6))
                }
            }
            None => Self::UnknownPeer,
        }
    }
}

fn ipv6_prefix_64(addr: Ipv6Addr) -> u64 {
    let segs = addr.segments();
    ((segs[0] as u64) << 48)
        | ((segs[1] as u64) << 32)
        | ((segs[2] as u64) << 16)
        | (segs[3] as u64)
}

/// Per-IP rate limiter for the admin API.
///
/// Uses a simple token bucket algorithm. Each IPv4 address (or IPv6 `/64`
/// prefix, or the shared unknown-peer sentinel) gets its own bucket with a
/// configurable refill rate and burst capacity.
///
/// Default: 10 requests/second per IP, burst of 20.
/// This makes brute-force token guessing infeasible (16^64 possible values
/// at 10 guesses/second ~= 10^57 years).
pub struct AdminRateLimiter {
    /// Per-client token buckets (bounded to `MAX_BUCKETS`).
    buckets: Mutex<HashMap<RateLimitKey, TokenBucket>>,

    /// Tokens added per second.
    refill_rate: f64,

    /// Maximum tokens (burst capacity).
    max_tokens: f64,
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl AdminRateLimiter {
    /// Create a new rate limiter with the given rate and burst.
    pub fn new(rate_per_second: u32, burst: u32) -> Self {
        AdminRateLimiter {
            buckets: Mutex::new(HashMap::new()),
            refill_rate: rate_per_second as f64,
            max_tokens: burst as f64,
        }
    }

    /// Create a rate limiter that always allows requests (disabled).
    pub fn disabled() -> Self {
        AdminRateLimiter {
            buckets: Mutex::new(HashMap::new()),
            refill_rate: 1_000_000.0,
            max_tokens: 1_000_000.0,
        }
    }

    /// Check if a request from the given IP is allowed.
    ///
    /// Returns `true` if allowed, `false` if rate-limited.
    /// Requests with no IP information are rate-limited under a shared
    /// unknown-peer bucket rather than bypassing the limiter.
    pub fn allow(&self, ip: Option<IpAddr>) -> bool {
        if self.max_tokens >= 1_000_000.0 {
            return true;
        }

        let key = RateLimitKey::from_ip(ip);
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();

        if !buckets.contains_key(&key) && buckets.len() >= MAX_BUCKETS {
            buckets.retain(|_, b| now.duration_since(b.last_refill) < EVICT_STALE_AGE);
            if buckets.len() >= MAX_BUCKETS {
                if let Some(oldest_key) = buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
                {
                    buckets.remove(&oldest_key);
                }
            }
        }

        let bucket = buckets.entry(key).or_insert_with(|| TokenBucket {
            tokens: self.max_tokens,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.last_refill = now;
        bucket.tokens = (bucket.tokens + elapsed * self.refill_rate).min(self.max_tokens);

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Prune stale IP buckets that haven't been used recently.
    ///
    /// Call this periodically (e.g., every 60 seconds) to prevent
    /// memory leaks from long-running nodes with many unique IPs.
    pub fn prune_stale(&self, max_age: Duration) {
        let mut buckets = self.buckets.lock().unwrap();
        let now = Instant::now();
        let before = buckets.len();
        buckets.retain(|_, bucket| now.duration_since(bucket.last_refill) < max_age);
        let after = buckets.len();
        if before != after {
            tracing::debug!(
                pruned = before - after,
                remaining = after,
                "pruned stale rate limit buckets"
            );
        }
    }
}
