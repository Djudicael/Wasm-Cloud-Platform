use std::net::IpAddr;
use std::sync::atomic::Ordering;

use super::{PolicyDenied, PolicyEnforcer};

impl PolicyEnforcer {
    /// Check if an outbound TCP connection is allowed and atomically reserve a slot.
    pub fn check_outbound_tcp_connect(
        &self,
        dest_ip: IpAddr,
        _dest_port: u16,
    ) -> Result<(), PolicyDenied> {
        self.check_outbound_connect(dest_ip, _dest_port, false)
    }

    pub(crate) fn check_outbound_http_connect(
        &self,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PolicyDenied> {
        self.check_outbound_connect(ip, port, true)
    }

    /// Check an outbound connection authorized via `allow_public_https = true`.
    /// Enforces strictly public IPs on port 443, `allow_outbound_tcp`,
    /// `denied_cidrs`, and the shared `max_outbound_connections` ceiling
    /// without requiring the public IP to belong to explicit `allowed_cidrs`.
    pub(crate) fn check_outbound_public_https_connect(
        &self,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PolicyDenied> {
        let dest_ip = ip.to_canonical();
        if !self.policy.network.allow_public_https {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "allow_public_https is disabled".into(),
            });
        }
        if port != 443 {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "allow_public_https permits port 443 only".into(),
            });
        }
        if !common::policy::is_strictly_public_ip(dest_ip) {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "destination IP is not strictly public".into(),
            });
        }
        if !self.policy.network.allow_outbound_tcp {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::NetworkDisabled { protocol: "tcp" });
        }
        if Self::ip_in_cidrs(dest_ip, &self.denied_cidrs_parsed) {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "destination in denied_cidrs".to_string(),
            });
        }
        self.reserve_outbound_connection_slot()
    }

    fn reserve_outbound_connection_slot(&self) -> Result<(), PolicyDenied> {
        let limit = self.policy.network.max_outbound_connections;
        loop {
            let current = self
                .counters
                .outbound_connections_active
                .load(Ordering::Acquire);
            if current >= limit {
                self.counters
                    .connection_denied_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PolicyDenied::ConnectionLimitExceeded { current, limit });
            }
            if self
                .counters
                .outbound_connections_active
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.local_outbound_connections_active
                    .fetch_add(1, Ordering::AcqRel);
                return Ok(());
            }
        }
    }

    fn check_outbound_connect(
        &self,
        dest_ip: IpAddr,
        port: u16,
        http: bool,
    ) -> Result<(), PolicyDenied> {
        let dest_ip = dest_ip.to_canonical();
        if let Err(reason) = self
            .policy
            .network
            .check_profile_destination(std::net::SocketAddr::new(dest_ip, port), http)
        {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: reason.into(),
            });
        }
        if !self.policy.network.allow_outbound_tcp {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::NetworkDisabled { protocol: "tcp" });
        }

        if Self::ip_in_cidrs(dest_ip, &self.denied_cidrs_parsed) {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "destination in denied_cidrs".to_string(),
            });
        }

        if !self.allowed_cidrs_parsed.is_empty()
            && !Self::ip_in_cidrs(dest_ip, &self.allowed_cidrs_parsed)
        {
            self.counters
                .connection_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DestinationDenied {
                ip: dest_ip.to_string(),
                reason: "destination not in allowed_cidrs".to_string(),
            });
        }

        self.reserve_outbound_connection_slot()
    }

    /// Record that an outbound connection was established.
    pub fn record_outbound_connect(&self) {
        self.counters
            .outbound_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record that an outbound connection was closed.
    pub fn record_outbound_disconnect(&self) {
        // Do not publish a transient u32::MAX when a duplicate close races
        // another release or store teardown.
        let released = self.local_outbound_connections_active.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |current| current.checked_sub(1),
        );
        if released.is_err() {
            return;
        }

        let _ = self.counters.outbound_connections_active.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |current| current.checked_sub(1),
        );
    }

    /// Check if egress data is allowed (before sending).
    #[deprecated(
        since = "0.2.0",
        note = "Use check_and_record_egress instead to avoid TOCTOU races"
    )]
    pub fn check_egress(&self, additional_bytes: u64) -> Result<(), PolicyDenied> {
        if self.policy.network.max_egress_bytes == 0 {
            return Ok(());
        }

        let current = self.counters.egress_bytes.load(Ordering::Relaxed);
        if current + additional_bytes > self.policy.network.max_egress_bytes {
            self.counters
                .egress_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::EgressLimitExceeded {
                current,
                requested: additional_bytes,
                limit: self.policy.network.max_egress_bytes,
            });
        }

        Ok(())
    }

    /// Record egress bytes after a successful send.
    #[deprecated(
        since = "0.2.0",
        note = "Use check_and_record_egress instead to avoid TOCTOU races"
    )]
    pub fn record_egress(&self, bytes: u64) {
        self.counters
            .egress_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    fn reserve_local_egress(
        &self,
        requested: u64,
        allow_partial: bool,
    ) -> Result<u64, PolicyDenied> {
        let per_request_limit = self.policy.network.max_egress_bytes_per_request;
        if per_request_limit == 0 {
            return Ok(requested);
        }
        loop {
            let current = self.local_egress_bytes.load(Ordering::Acquire);
            let remaining = per_request_limit.saturating_sub(current);
            let grant = if allow_partial {
                if remaining == 0 {
                    self.counters
                        .egress_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(PolicyDenied::EgressLimitExceeded {
                        current,
                        requested,
                        limit: per_request_limit,
                    });
                }
                requested.min(remaining)
            } else {
                if requested > remaining {
                    self.counters
                        .egress_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(PolicyDenied::EgressLimitExceeded {
                        current,
                        requested,
                        limit: per_request_limit,
                    });
                }
                requested
            };
            if self
                .local_egress_bytes
                .compare_exchange(
                    current,
                    current + grant,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Ok(grant);
            }
        }
    }

    fn release_local_egress(&self, bytes: u64) {
        if bytes > 0 && self.policy.network.max_egress_bytes_per_request > 0 {
            self.local_egress_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }

    fn reserve_instance_egress(
        &self,
        requested: u64,
        allow_partial: bool,
    ) -> Result<u64, PolicyDenied> {
        let limit = self.policy.network.max_egress_bytes;
        if limit == 0 {
            let new_val = self
                .counters
                .egress_bytes
                .fetch_add(requested, Ordering::AcqRel)
                + requested;
            self.counters.maybe_trigger_egress_drain(new_val);
            return Ok(requested);
        }

        let window_secs = self.policy.network.egress_window_secs;
        if window_secs > 0 {
            return self
                .counters
                .reserve_window_egress(window_secs, limit, requested, allow_partial)
                .map_err(|current| {
                    self.counters
                        .egress_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    PolicyDenied::EgressLimitExceeded {
                        current,
                        requested,
                        limit,
                    }
                });
        }

        loop {
            let current = self.counters.egress_bytes.load(Ordering::Acquire);
            let remaining = limit.saturating_sub(current);
            let grant = if allow_partial {
                if remaining == 0 {
                    self.counters
                        .egress_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(PolicyDenied::EgressLimitExceeded {
                        current,
                        requested,
                        limit,
                    });
                }
                requested.min(remaining)
            } else {
                if requested > remaining {
                    self.counters
                        .egress_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(PolicyDenied::EgressLimitExceeded {
                        current,
                        requested,
                        limit,
                    });
                }
                requested
            };
            let new_val = current + grant;
            if self
                .counters
                .egress_bytes
                .compare_exchange(current, new_val, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.counters.maybe_trigger_egress_drain(new_val);
                return Ok(grant);
            }
        }
    }

    /// Atomically check if egress data is allowed and record the bytes.
    pub fn check_and_record_egress(&self, bytes: u64) -> Result<(), PolicyDenied> {
        if bytes == 0 {
            return Ok(());
        }
        self.reserve_local_egress(bytes, false)?;
        if let Err(denied) = self.reserve_instance_egress(bytes, false) {
            self.release_local_egress(bytes);
            return Err(denied);
        }
        Ok(())
    }

    pub fn try_reserve_egress_up_to(&self, requested: u64) -> Result<u64, PolicyDenied> {
        if requested == 0 {
            return Ok(0);
        }
        let local_grant = self.reserve_local_egress(requested, true)?;
        match self.reserve_instance_egress(local_grant, true) {
            Ok(instance_grant) => {
                if instance_grant < local_grant {
                    self.release_local_egress(local_grant - instance_grant);
                }
                Ok(instance_grant)
            }
            Err(denied) => {
                self.release_local_egress(local_grant);
                Err(denied)
            }
        }
    }

    /// Refund bytes that were reserved via `check_and_record_egress` or
    /// `try_reserve_egress_up_to` but not written to the socket (partial write
    /// or `WouldBlock`/`Pending`).
    pub fn refund_unwritten_egress(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.release_local_egress(bytes);
        self.counters
            .refund_window_egress(self.policy.network.egress_window_secs, bytes);
    }

    /// Check if a DNS lookup is allowed.
    pub fn check_dns_lookup(&self) -> Result<(), PolicyDenied> {
        if !self.policy.network.allow_dns {
            self.counters
                .dns_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::DnsDisabled);
        }
        self.counters
            .dns_lookups_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn check_tcp_bind(&self, port: u16) -> Result<(), PolicyDenied> {
        if !self.policy.network.allow_inbound {
            self.counters
                .bind_denied_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(PolicyDenied::NetworkDisabled {
                protocol: "tcp_bind",
            });
        }
        self.check_bind(port)
    }

    /// Check if binding to a specific port is allowed.
    pub fn check_bind(&self, port: u16) -> Result<(), PolicyDenied> {
        if self.policy.network.allowed_bind_ports.contains(&port) {
            return Ok(());
        }
        self.counters
            .bind_denied_total
            .fetch_add(1, Ordering::Relaxed);
        Err(PolicyDenied::BindDenied {
            port,
            allowed: self.policy.network.allowed_bind_ports.clone(),
        })
    }
}
