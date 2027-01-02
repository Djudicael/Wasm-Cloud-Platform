// crates/metrics/src/exporter.rs
use axum::{response::IntoResponse, routing::get, Router};
use prometheus::process_collector::ProcessCollector;
use prometheus::{
    CounterVec, GaugeVec, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct Metrics {
    pub registry: Arc<Registry>,
    scrape_lock: Arc<tokio::sync::Mutex<()>>,
    pub requests_total: IntCounterVec,
    pub fuel_consumed_total: CounterVec,
    pub ram_usage_bytes: GaugeVec,
    pub request_duration_seconds: HistogramVec,
    pub active_instances: GaugeVec,
    pub trap_total: IntCounterVec,
    pub platform_info: IntGaugeVec,
    pub policy: PolicyMetrics,
    pub schedule_events_total: IntCounterVec,
    pub nats_trigger_events_total: IntCounterVec,
    pub prepared_modules_loaded: IntGauge,
    pub p3_warm_slots_retained: IntGauge,
    pub p3_warm_slots_memory_bytes: IntGauge,
    pub process_vm_rss_bytes: IntGauge,
    pub process_rss_anon_bytes: IntGauge,
    pub process_rss_file_bytes: IntGauge,
}

impl Metrics {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let registry = Registry::new();
        registry
            .register(Box::new(ProcessCollector::for_self()))
            .expect("process metrics must register");
        let policy = PolicyMetrics::new(&registry);

        let requests_total = IntCounterVec::new(
            Opts::new("wasm_requests_total", "Total HTTP requests handled"),
            &["app", "status"],
        )
        .unwrap();
        registry.register(Box::new(requests_total.clone())).unwrap();

        let fuel_consumed_total = CounterVec::new(
            Opts::new("wasm_fuel_consumed_total", "Total fuel units consumed"),
            &["app"],
        )
        .unwrap();
        registry
            .register(Box::new(fuel_consumed_total.clone()))
            .unwrap();

        let ram_usage_bytes = GaugeVec::new(
            Opts::new(
                "wasm_ram_usage_bytes",
                "Linear memory bytes of the last measured execution",
            ),
            &["app"],
        )
        .unwrap();
        registry
            .register(Box::new(ram_usage_bytes.clone()))
            .unwrap();

        let request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "wasm_request_duration_seconds",
                "Request wall-clock duration in seconds",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
            ]),
            &["app"],
        )
        .unwrap();
        registry
            .register(Box::new(request_duration_seconds.clone()))
            .unwrap();

        let active_instances = GaugeVec::new(
            Opts::new("wasm_active_instances", "Number of running Wasm instances"),
            &["app"],
        )
        .unwrap();
        registry
            .register(Box::new(active_instances.clone()))
            .unwrap();

        let trap_total = IntCounterVec::new(
            Opts::new(
                "wasm_trap_total",
                "Total Wasm trap events (OOM, out-of-fuel)",
            ),
            &["app", "reason"],
        )
        .unwrap();
        registry.register(Box::new(trap_total.clone())).unwrap();

        let platform_info = IntGaugeVec::new(
            Opts::new(
                "wasm_platform_info",
                "Platform version information (value is always 1)",
            ),
            &["node_id", "binary_version", "protocol_version"],
        )
        .unwrap();
        registry.register(Box::new(platform_info.clone())).unwrap();

        let schedule_events_total = IntCounterVec::new(
            Opts::new(
                "wasm_schedule_events_total",
                "Node-local schedule outcomes and skipped ticks",
            ),
            &["outcome"],
        )
        .unwrap();
        registry
            .register(Box::new(schedule_events_total.clone()))
            .unwrap();

        let nats_trigger_events_total = IntCounterVec::new(
            Opts::new(
                "wasm_nats_trigger_events_total",
                "Event-driven NATS trigger delivery outcomes and drops",
            ),
            &["outcome"],
        )
        .unwrap();
        registry
            .register(Box::new(nats_trigger_events_total.clone()))
            .unwrap();

        let prepared_modules_loaded = IntGauge::new(
            "wasm_prepared_modules_loaded",
            "Number of AOT-compiled PreparedModule instances currently resident",
        )
        .unwrap();
        registry
            .register(Box::new(prepared_modules_loaded.clone()))
            .unwrap();

        let p3_warm_slots_retained = IntGauge::new(
            "wasm_p3_warm_slots_retained",
            "Number of idle WASI P3 warm Store slots currently retained in memory",
        )
        .unwrap();
        registry
            .register(Box::new(p3_warm_slots_retained.clone()))
            .unwrap();

        let p3_warm_slots_memory_bytes = IntGauge::new(
            "wasm_p3_warm_slots_memory_bytes",
            "Sum of linear memory bytes held by retained WASI P3 warm Store slots",
        )
        .unwrap();
        registry
            .register(Box::new(p3_warm_slots_memory_bytes.clone()))
            .unwrap();

        let process_vm_rss_bytes = IntGauge::new(
            "wasm_process_vm_rss_bytes",
            "Total resident set size (VmRSS) of wasm-node in bytes",
        )
        .unwrap();
        registry
            .register(Box::new(process_vm_rss_bytes.clone()))
            .unwrap();

        let process_rss_anon_bytes = IntGauge::new(
            "wasm_process_rss_anon_bytes",
            "Anonymous resident memory (RssAnon) of wasm-node in bytes",
        )
        .unwrap();
        registry
            .register(Box::new(process_rss_anon_bytes.clone()))
            .unwrap();

        let process_rss_file_bytes = IntGauge::new(
            "wasm_process_rss_file_bytes",
            "File-backed resident memory (RssFile) of wasm-node in bytes",
        )
        .unwrap();
        registry
            .register(Box::new(process_rss_file_bytes.clone()))
            .unwrap();

        Metrics {
            schedule_events_total,
            nats_trigger_events_total,
            registry: Arc::new(registry),
            scrape_lock: Arc::default(),
            requests_total,
            fuel_consumed_total,
            ram_usage_bytes,
            request_duration_seconds,
            active_instances,
            trap_total,
            platform_info,
            policy,
            prepared_modules_loaded,
            p3_warm_slots_retained,
            p3_warm_slots_memory_bytes,
            process_vm_rss_bytes,
            process_rss_anon_bytes,
            process_rss_file_bytes,
        }
    }

    /// Set the platform version info metric. This should be called once at startup.
    pub fn set_platform_info(&self, node_id: &str, binary_version: &str, protocol_version: u32) {
        self.platform_info
            .with_label_values(&[node_id, binary_version, &protocol_version.to_string()])
            .set(1);
    }

    pub fn record_execution(&self, sample: &super::ExecutionSample) {
        let app = &sample.app_id;
        let status = sample.status_code.to_string();

        self.requests_total.with_label_values(&[app, &status]).inc();
        self.fuel_consumed_total
            .with_label_values(&[app])
            .inc_by(sample.fuel_consumed as f64);
        self.ram_usage_bytes
            .with_label_values(&[app])
            .set(sample.ram_bytes as f64);
        self.request_duration_seconds
            .with_label_values(&[app])
            .observe(sample.wall_clock_ms as f64 / 1000.0);

        if sample.is_trap {
            let reason = sample.trap_reason.as_deref().unwrap_or("unknown");
            self.trap_total.with_label_values(&[app, reason]).inc();
        }
    }
}

/// Axum handler: returns all metrics in Prometheus text format.
pub async fn metrics_handler(
    axum::extract::State(metrics): axum::extract::State<Arc<Metrics>>,
) -> impl IntoResponse {
    use prometheus::Encoder;
    let guard = metrics.scrape_lock.clone().lock_owned().await;
    let result = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let mut buf = Vec::new();
        prometheus::TextEncoder::new().encode(&metrics.registry.gather(), &mut buf)?;
        Ok::<_, prometheus::Error>(buf)
    })
    .await;
    match result {
        Ok(Ok(buf)) => {
            return ([("content-type", "text/plain; version=0.0.4")], buf).into_response()
        }
        Err(e) => tracing::error!(error = %e, "metrics scrape worker failed"),
        Ok(Err(e)) => tracing::error!(error = %e, "metrics encoding failed"),
    }
    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

pub fn metrics_router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(metrics)
}

/// Prometheus metrics for WASI policy enforcement violations.
///
/// Tracks how many times each policy type was denied across all instances,
/// plus gauges for current active outbound connections, open FDs,
/// linear memory usage, and table elements.
/// These feed the alerting rules in `deploy/prometheus/wasi_policy_alerts.yml`.
#[derive(Clone)]
pub struct PolicyMetrics {
    pub io_timeouts_total: IntCounterVec,
    pub instance_egress_bytes: IntGaugeVec,
    pub instance_outbound_connections: IntGaugeVec,
    pub instance_network_denials: IntGaugeVec,
    pub instance_io_timeouts: IntGaugeVec,
    /// Total outbound connections denied by policy.
    pub connection_denied_total: IntCounter,

    /// Total egress operations denied by policy.
    pub egress_denied_total: IntCounter,

    /// Total FD open operations denied by policy.
    pub fd_denied_total: IntCounter,

    /// Total filesystem write operations denied by policy.
    pub fs_write_denied_total: IntCounter,

    /// Total bind operations denied by policy.
    pub bind_denied_total: IntCounter,

    /// Total DNS lookups denied by policy.
    pub dns_denied_total: IntCounter,

    /// Total denied memory growth requests.
    pub memory_growth_denied_total: IntCounter,

    /// Total denied table growth requests.
    pub table_growth_denied_total: IntCounter,

    /// Current active outbound connections across all instances.
    pub active_outbound_connections: IntGauge,

    /// Current open FDs across all instances.
    pub open_fds: IntGauge,

    /// Current guest linear memory bytes across all instances.
    pub current_memory_bytes: IntGauge,

    /// Current guest table elements across all instances.
    pub current_table_elements: IntGauge,
}

impl PolicyMetrics {
    pub fn new(registry: &Registry) -> Self {
        let io_timeouts_total = IntCounterVec::new(
            Opts::new(
                "wasm_policy_io_timeouts_total",
                "Host network I/O deadlines exceeded",
            ),
            &["operation"],
        )
        .unwrap();
        registry
            .register(Box::new(io_timeouts_total.clone()))
            .unwrap();
        let instance_egress_bytes = IntGaugeVec::new(Opts::new("wasm_policy_instance_egress_bytes", "Cumulative guest socket payload commitments and outgoing HTTP wire bytes for live instances"), &["app_id", "instance_id"]).unwrap();
        registry
            .register(Box::new(instance_egress_bytes.clone()))
            .unwrap();
        let instance_outbound_connections = IntGaugeVec::new(
            Opts::new(
                "wasm_policy_instance_outbound_connections",
                "Active outbound TCP and HTTP reservations for live instances",
            ),
            &["app_id", "instance_id"],
        )
        .unwrap();
        registry
            .register(Box::new(instance_outbound_connections.clone()))
            .unwrap();
        let instance_network_denials = IntGaugeVec::new(
            Opts::new(
                "wasm_policy_instance_network_denials",
                "Cumulative network policy denials for live instances",
            ),
            &["app_id", "instance_id", "resource"],
        )
        .unwrap();
        registry
            .register(Box::new(instance_network_denials.clone()))
            .unwrap();
        let instance_io_timeouts = IntGaugeVec::new(
            Opts::new(
                "wasm_policy_instance_io_timeouts",
                "Cumulative host network I/O deadline expirations for live instances",
            ),
            &["app_id", "instance_id", "operation"],
        )
        .unwrap();
        registry
            .register(Box::new(instance_io_timeouts.clone()))
            .unwrap();
        let connection_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_connection_denied_total",
            "Outbound connections denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(connection_denied_total.clone()))
            .unwrap();

        let egress_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_egress_denied_total",
            "Egress operations denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(egress_denied_total.clone()))
            .unwrap();

        let fd_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_fd_denied_total",
            "FD open operations denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(fd_denied_total.clone()))
            .unwrap();

        let fs_write_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_fs_write_denied_total",
            "Filesystem write operations denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(fs_write_denied_total.clone()))
            .unwrap();

        let bind_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_bind_denied_total",
            "Bind operations denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(bind_denied_total.clone()))
            .unwrap();

        let dns_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_dns_denied_total",
            "DNS lookups denied by WASI policy",
        ))
        .unwrap();
        registry
            .register(Box::new(dns_denied_total.clone()))
            .unwrap();

        let memory_growth_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_memory_growth_denied_total",
            "Linear memory growth requests denied by the Wasmtime resource limiter",
        ))
        .unwrap();
        registry
            .register(Box::new(memory_growth_denied_total.clone()))
            .unwrap();

        let table_growth_denied_total = IntCounter::with_opts(Opts::new(
            "wasm_policy_table_growth_denied_total",
            "Table growth requests denied by the Wasmtime resource limiter",
        ))
        .unwrap();
        registry
            .register(Box::new(table_growth_denied_total.clone()))
            .unwrap();

        let active_outbound_connections = IntGauge::with_opts(Opts::new(
            "wasm_policy_active_outbound_connections",
            "Current active outbound connections across all instances",
        ))
        .unwrap();
        registry
            .register(Box::new(active_outbound_connections.clone()))
            .unwrap();

        let open_fds = IntGauge::with_opts(Opts::new(
            "wasm_policy_open_fds",
            "Current open file descriptors across all instances",
        ))
        .unwrap();
        registry.register(Box::new(open_fds.clone())).unwrap();

        let current_memory_bytes = IntGauge::with_opts(Opts::new(
            "wasm_policy_current_memory_bytes",
            "Current guest linear memory bytes across all instances",
        ))
        .unwrap();
        registry
            .register(Box::new(current_memory_bytes.clone()))
            .unwrap();

        let current_table_elements = IntGauge::with_opts(Opts::new(
            "wasm_policy_current_table_elements",
            "Current guest table elements across all instances",
        ))
        .unwrap();
        registry
            .register(Box::new(current_table_elements.clone()))
            .unwrap();

        PolicyMetrics {
            io_timeouts_total,
            instance_egress_bytes,
            instance_outbound_connections,
            instance_network_denials,
            instance_io_timeouts,
            connection_denied_total,
            egress_denied_total,
            fd_denied_total,
            fs_write_denied_total,
            bind_denied_total,
            dns_denied_total,
            memory_growth_denied_total,
            table_growth_denied_total,
            active_outbound_connections,
            open_fds,
            current_memory_bytes,
            current_table_elements,
        }
    }

    /// Remove live-instance series on exit; aggregate counters retain history.
    pub fn remove_instance_network(&self, app: &str, instance: &str) {
        let _ = self
            .instance_egress_bytes
            .remove_label_values(&[app, instance]);
        let _ = self
            .instance_outbound_connections
            .remove_label_values(&[app, instance]);
        for resource in ["egress", "connections"] {
            let _ = self
                .instance_network_denials
                .remove_label_values(&[app, instance, resource]);
        }
        for operation in ["connect", "read", "write", "http"] {
            let _ = self
                .instance_io_timeouts
                .remove_label_values(&[app, instance, operation]);
        }
    }
}
