# Observability & Monitoring

This guide covers the platform's observability interfaces and the optional local validation stack: metrics, structured logging, distributed tracing, eBPF-based kernel monitoring, health checks, and alerting. Production storage, dashboards, receivers, retention, and on-call integrations remain operator-managed services.

For the dedicated eBPF kernel monitoring and security guide, see [`docs/ebpf.md`](ebpf.md).

## Table of Contents

1. [Overview](#overview)
2. [Metrics (Prometheus)](#metrics-prometheus)
3. [Logging](#logging)
4. [Distributed Tracing](#distributed-tracing)
5. [eBPF Kernel Monitoring](#ebpf-kernel-monitoring)
6. [Health Checks](#health-checks)
7. [Alerting](#alerting)
8. [Grafana Dashboards](#grafana-dashboards)
9. [SRE Playbooks](#sre-playbooks)
10. [Troubleshooting Guide](#troubleshooting-guide)

---

## Overview

The platform produces observability data at every layer:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Observability Stack                                │
│                                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐   │
│  │   Metrics    │  │    Logs      │  │    Traces    │  │   eBPF       │   │
│  │  Prometheus  │  │  JSON/Text   │  │  OpenTelemetry│  │  Kernel      │   │
│  │              │  │              │  │              │  │  Events      │   │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘   │
│         │                 │                 │                 │           │
│         ▼                 ▼                 ▼                 ▼           │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    Grafana (Visualization)                           │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│         ▲                 ▲                 ▲                 ▲           │
│         │                 │                 │                 │           │
│  ┌──────┴───────┐  ┌──────┴───────┐  ┌──────┴───────┐  ┌──────┴───────┐   │
│  │ Alertmanager │  │  Loki/ES     │  │   Tempo/     │  │  eBPF        │   │
│  │              │  │              │  │   Jaeger     │  │  Alerts      │   │
│  └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
```

### What is observed

| Layer | What | How |
|-------|------|-----|
| **Proxy (Pingora)** | Request rates, latencies, 4xx/5xx, rate limit rejections, circuit breaker state | Prometheus counters/gauges |
| **Gateway** | Auth success/failure, CORS preflights, JWT validation errors | Prometheus counters |
| **Supervisor** | Instance count, spawn/kill events, fuel consumption, memory usage | Prometheus + logs |
| **Wasm Runtime** | Fuel consumed per request, memory growth, trap rates | Prometheus + logs |
| **Storage (redb)** | Read/write latency, backup events, migration status | Prometheus + logs |
| **NATS** | Connection status, message throughput, JetStream lag | Prometheus + logs |
| **eBPF** | Syscall anomalies, memory pressure, FD exhaustion, TCP retransmits | Kernel events + metrics |
| **Host** | CPU, memory, disk I/O, network I/O | Node exporter |

---

## Metrics (Prometheus)

The platform exposes a Prometheus scrape endpoint on every node.

### Scrape endpoint

```
GET http://<node>:9090/metrics
```

### Key metrics

#### Network policy and host I/O metrics

The supervisor publishes runtime counters for live instances with qualified
`app_id` and `instance_id` labels:

| Metric | Extra label | Meaning |
| --- | --- | --- |
| `wasm_policy_instance_egress_bytes` | — | Cumulative raw payload commitments and outgoing HTTP/TLS wire bytes |
| `wasm_policy_instance_outbound_connections` | — | Active raw TCP resource and HTTP transport reservations |
| `wasm_policy_instance_network_denials` | `resource="egress"` or `"connections"` | Cumulative byte/connection quota or destination-policy denials |
| `wasm_policy_instance_io_timeouts` | `operation="connect"`, `"read"`, `"write"`, `"http"` | Cumulative host deadline expirations; connect includes raw name resolution |

These are gauges containing instance-lifetime values, removed when the instance
exits so the exporter does not accumulate labels for dead instances. Restarting
an application creates a new instance identity and starts fresh counters.
Signed integer gauges saturate at `i64::MAX`. Prometheus can retain previously
scraped history according to its own retention policy.

`wasm_policy_io_timeouts_total{operation=...}` is the cumulative node counter
for deadline expirations. Existing `wasm_policy_egress_denied_total` and
`wasm_policy_connection_denied_total` retain node-level denial totals. The
supervisor exports only new deltas and flushes them before removing a stopped
instance's live series. HTTP response-body and transport expiration count at
most once per outbound HTTP request.

TCP byte accounting is conservative, while HTTP counts successful transport
writes. Read the [network accounting and deadline contract](deploying-applications.md#socket-host-deadlines)
before interpreting these as bandwidth or end-user request deadlines.

```promql
sum by (operation) (rate(wasm_policy_io_timeouts_total[5m]))
```

#### Request metrics (proxy)

| Metric | Type | Description |
|--------|------|-------------|
| `wasm_requests_total` | Counter | Completed executions by app and status |
| `wasm_request_duration_seconds` | Histogram | Request wall-clock duration by app |
| `wasm_fuel_consumed_total` | Counter | Fuel consumed by app |
| `wasm_ram_usage_bytes` | Gauge | Linear-memory bytes of the last measured request Store by app |
| `wasm_active_instances` | Gauge | Running instances by app |
| `wasm_trap_total` | Counter | Wasm traps by app and reason |

The node also exports `wasm_platform_info` as a gauge with value 1 for its
node ID, binary version, and protocol version. Concurrent scrapes of the same
registry serialize collection and text encoding to limit peak memory.

#### Rate limiting metrics

| Metric | Type | Description |
|--------|------|-------------|
| `proxy_rate_limit_rejected_total` | Counter | Local limiter rejections by app and reason |
| `wasm_gateway_rate_limit_denied_total` | Counter | Gateway route-policy rate-limit denials |

#### Gateway metrics

| Metric | Type | Description |
|--------|------|-------------|
| `wasm_gateway_auth_success_total` | Counter | Successful authentications |
| `wasm_gateway_auth_failure_total` | Counter | Failed authentications |
| `wasm_gateway_authz_denied_total` | Counter | Authorization denials (403) |
| `wasm_gateway_rate_limit_denied_total` | Counter | Rate limit rejections |
| `wasm_gateway_circuit_breaker_rejected_total` | Counter | Circuit breaker rejections |
| `wasm_gateway_cors_preflight_total` | Counter | CORS preflight requests handled |
| `wasm_gateway_circuits_open` | Gauge | Number of open circuits |

#### HTTP execution measurements

The native node connects the P2/P3 HTTP runtime's execution observer to the
Prometheus exporter. Each guest request Store produces one measurement using
its actual remaining fuel, linear-memory limiter and monotonic elapsed time.
P2 native schedule invocations use the same measurement path. Traps before a
guest response use `status="0"` (no HTTP response), rather than inventing a
500 response. Host cancellations/timeouts retain measured fuel and memory;
they are not classified as Wasmtime traps. Trap reason labels are bounded
classifications, never arbitrary guest error strings.

Proxy rejections, reserved-trigger network denials and retirement admission
failures never enter a guest Store and do not increment `wasm_requests_total`.
Use the proxy/gateway counters for those events. `wasm_ram_usage_bytes` is the
last measured request's linear memory, not process RSS or aggregate concurrent
memory. The runtime also accumulates measured HTTP fuel for the instance's
existing shutdown billing record; it does not create additional per-request
billing records. These counters remain local process telemetry, not durable
billing evidence.

The non-ignored real-component regression suite requires explicit fixtures:

```bash
cargo build --locked --target wasm32-wasip2 -p http-hello-component -p http-p3-probe
cargo test --locked -p runtime --test http_observations -- --test-threads=1
```

Set `CARGO_TARGET_DIR` to the same Linux target directory for both commands.
The suite fails when a required fixture is missing; it does not silently skip.

#### Node health metrics

| Metric | Type | Description |
|--------|------|-------------|
| `wasm_node_health_status` | Gauge | Encoded aggregate node health state |
| `wasm_node_active_instances` | Gauge | Active instance count reported by the node |
| `wasm_node_deployed_apps` | Gauge | Deployed application count |
| `wasm_node_nats_connected` | Gauge | NATS dependency connectivity |
| `wasm_node_accepting_requests` | Gauge | Whether the node accepts new requests |
| `wasm_node_memory_usage_percent` | Gauge | Node-process memory usage against its configured limit |

#### Billing records

Billing is persisted as tamper-evident records and queried with `wasm-ctl
billing`; there are no separate `wasm_billing_*` Prometheus series. The
`wasm_fuel_consumed_total` metric is useful for operations but does not replace
the billing chain.

The billing exporter and CLI advance a checkpoint for each node after delivering a batch. A crash between delivery and acknowledgement can deliver the same record again. Consumers can deduplicate by node ID and sequence number. Existing stores carry their legacy export watermark forward on the first export.

#### eBPF metrics

| Metric | Type | Description |
|--------|------|-------------|
| `wasm_ebpf_oom_kills_total` | Counter | OOM kill events |
| `wasm_ebpf_process_exits_total` | Counter | Process exit events |
| `wasm_ebpf_tcp_retransmits_total` | Counter | TCP retransmit events |
| `wasm_ebpf_security_violations_total` | Counter | Syscall anomaly events |
| `wasm_ebpf_fd_usage_ratio` | Gauge | FD usage as ratio |
| `wasm_ebpf_memory_pressure_level` | Gauge | Correlated memory pressure: 0 healthy, 1 medium, 2 critical |
| `wasm_ebpf_memory_reclaim_hints_total` | Counter | Raw reclaim hints; a hint alone does not reject traffic |
| `wasm_ebpf_memory_sample_available` | Gauge | 1 when fresh memory evidence is available, 0 otherwise; missing samples cannot clear pressure |

### Prometheus configuration

```yaml
# /etc/prometheus/prometheus.yml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  # Platform nodes
  - job_name: 'wasm-nodes'
    static_configs:
      - targets:
        - 'node-1:9090'
        - 'node-2:9090'
        - 'node-3:9090'
    metrics_path: /metrics

  # NATS servers
  - job_name: 'nats'
    static_configs:
      - targets:
        - 'nats-1:8222'
        - 'nats-2:8222'
        - 'nats-3:8222'

  # Host metrics (node_exporter)
  - job_name: 'node'
    static_configs:
      - targets:
        - 'node-1:9100'
        - 'node-2:9100'
        - 'node-3:9100'
```

### Query examples

```promql
# Request rate by app
sum(rate(wasm_requests_total[5m])) by (app)

# 95th percentile latency
histogram_quantile(0.95, 
  sum(rate(wasm_request_duration_seconds_bucket[5m])) by (le, app)
)

# Error rate
sum(rate(wasm_requests_total{status=~"5.."}[5m])) by (app)

# Open circuit breakers
wasm_gateway_circuits_open

# Instances per app on the scraped node
sum(wasm_active_instances) by (app)

# Fuel consumption rate
sum(rate(wasm_fuel_consumed_total[5m])) by (app)

# eBPF security violations
rate(wasm_ebpf_security_violations_total[5m])
```

### Operational Monitoring Queries

```promql
# Node processes that started within the last five minutes
time() - process_start_time_seconds < 300

# Apps with zero healthy instances
sum(wasm_active_instances) by (app) == 0

# NATS control-plane lag per node
sum(nats_consumer_pending_messages) by (node_id)

# Disk usage trend (predict full in 24h)
predict_linear(node_filesystem_avail_bytes{mountpoint="/var/lib/wasm-node"}[1h], 86400) < 0

# Node-process resident-memory growth over one hour
deriv(process_resident_memory_bytes[1h]) > 1000000
```

### Metric Retention

The platform does not set production retention for Prometheus, Loki, Tempo, or
other external backends. Configure retention, downsampling, replication, and
backup in those services according to capacity and compliance requirements.
The node's redb GC settings cover platform-local metric buckets; they do not
control external telemetry stores or establish audit-log retention.

---

## Logging

The platform uses structured logging with `tracing`.

### Log formats

```bash
# JSON (default for production)
wasm-node --log-format json

# Text (human-readable for development)
wasm-node --log-format text

# Output to file
wasm-node --log-output /var/log/wasm-node/app.log
```

### JSON log format

```json
{
  "timestamp": "2026-04-25T10:30:00.123Z",
  "level": "INFO",
  "fields": {
    "message": "instance ready",
    "app_id": "api-users:v2",
    "addr": "127.0.0.1:10101",
    "instance_id": "550e8400-e29b-41d4-a716-446655440000"
  },
  "target": "supervisor",
  "span": {
    "name": "spawn_instance",
    "app_id": "api-users:v2"
  },
  "spans": [
    { "name": "spawn_instance" }
  ]
}
```

### Log levels

| Level | What gets logged |
|-------|-----------------|
| `ERROR` | Traps, failed spawns, storage errors, auth failures |
| `WARN` | Rate limit hits, circuit breaker opens, eBPF pressure |
| `INFO` | Deployments, instance lifecycle, route changes, health status |
| `DEBUG` | Request routing decisions, policy checks, JWKS refresh |
| `TRACE` | Per-request details, WASI syscall traces |

### Changing log levels at runtime

```bash
# View current levels
wasm-ctl node config

# Set new levels (hot-reload)
wasm-ctl node config --set logging_level=debug

# Or via the admin API
curl -X PATCH http://node:9090/admin/config \
  -H "Content-Type: application/json" \
  -d '{"logging_level": "debug"}'
```

### Log forwarding

The platform can forward logs to external systems:

```toml
[logging.forward]
buffer_capacity = 8192
batch_size = 200
flush_interval_ms = 1000

[[logging.forward.sinks]]
type = "elasticsearch"
endpoint = "https://logs.example.com:9200"
index_prefix = "wasm-logs"

[[logging.forward.sinks]]
type = "loki"
endpoint = "https://loki.example.com:3100"

[[logging.forward.sinks]]
type = "nats"
subject = "logs.platform.>"
```

---

## Distributed Tracing

The platform propagates trace contexts across services using OpenTelemetry (W3C traceparent).

### Trace propagation

**Incoming request:**
```
GET /api/orders HTTP/1.1
Host: shop.example.com
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
```

**Forwarded to upstream:**
```
GET /api/orders HTTP/1.1
Host: 127.0.0.1:10101
X-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
```

### Span structure

```
Trace: 4bf92f3577b34da6a3ce929d0e0e4736
└── [proxy] http.server.request
    service.name=wasm-node
    service.instance.id=<node-id>
    application.id=<exact-deployment-id>
    http.request.method=GET
    url.path=/api/orders
    http.response.status_code=200
    http.server.request.duration_ms=45
```

The platform currently emits one server span around proxy routing and WASI
execution. Application logs created while handling that request inherit the
same trace context. Child spans for database queries or internal calls exist
only when the application or its client library explicitly instruments them;
the platform does not invent those spans.

The proxy exports `http.response.status_code` as an OTLP integer, including
responses rejected before WASI execution (for example 429). Numeric TraceQL
filters must compare it with an integer, not a quoted string. When no response
was written the span attribute remains unset; the existing request log event
continues to use status zero for that absence. This differs from the runtime
execution counter's documented `status="0"` label.

### OTLP export

```bash
# Configure the node's local OTLP agent endpoint
# config.toml
[logging]
otlp_endpoint = "http://127.0.0.1:4317"
```

Each host should run a supervised local Collector with a bounded disk-backed
export queue. The node's Rust batch exporter is bounded in memory, but it is
not a write-ahead log: a span can be lost if the immediate Collector is down.
Use authenticated TLS outside the isolated local test network. Trace resources
include `service.name`, `service.version`, and `service.instance.id`; the local
validation Collector adds `deployment.environment`.

The complete production contract and interruption tests are in
[`INFRA_IMPL/process/PRODUCTION_TELEMETRY_VALIDATION.md`](../INFRA_IMPL/process/PRODUCTION_TELEMETRY_VALIDATION.md).

### Trace IDs in logs

Every log line includes the trace ID when available:

```json
{
  "timestamp": "2026-04-25T10:30:00.123Z",
  "level": "INFO",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "fields": {
    "message": "request completed",
    "latency_ms": 45,
    "status": 200
  }
}
```

---

## eBPF Kernel Monitoring

On Linux with kernel 5.8+ and BTF, the platform uses eBPF programs for kernel-level observability.

### What eBPF monitors

| Subsystem | Event | Action |
|-----------|-------|--------|
| **Memory** | OOM kill | Log + activate backpressure |
| **Process** | Process exit | Log + notify supervisor |
| **TCP** | Retransmit spike | Log + mark NATS degraded |
| **Syscall** | Privileged syscall | Log security incident + alert |
| **FD** | FD exhaustion | Prune idle instances |
| **Disk** | Slow I/O (>50ms) | Log + alert |

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Linux Kernel                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │  eBPF Prog   │  │  eBPF Prog   │  │  eBPF Prog   │      │
│  │  (OOM)       │  │  (TCP)       │  │  (Syscall)   │      │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘      │
│         │                 │                 │              │
│         └─────────────────┴─────────────────┘              │
│                           │                                │
│                           ▼                                │
│                    ┌─────────────┐                         │
│                    │   perfbuf   │                         │
│                    │   / ring    │                         │
│                    └──────┬──────┘                         │
└───────────────────────────┼─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│              Platform Node (userspace)                       │
│                                                              │
│  ┌─────────────────┐    ┌─────────────────┐                │
│  │  eBPF Loader    │───►│  Event Parser   │                │
│  │  (aya-rs)       │    │                 │                │
│  └─────────────────┘    └────────┬────────┘                │
│                                   │                         │
│                    ┌──────────────┼──────────────┐         │
│                    ▼              ▼              ▼         │
│             ┌──────────┐  ┌──────────┐  ┌──────────┐     │
│             │ Metrics  │  │  Logs    │  │ Actions  │     │
│             │ Registry │  │          │  │          │     │
│             └──────────┘  └──────────┘  └──────────┘     │
│                                              │            │
│                                              ▼            │
│                                    ┌───────────────────┐  │
│                                    │ ActionDispatcher  │  │
│                                    │                   │  │
│                                    │ • Backpressure    │  │
│                                    │ • Kill instance   │  │
│                                    │ • Prune idle      │  │
│                                    │ • Mark NATS down  │  │
│                                    └───────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### Activation

```bash
# Check if eBPF is active
wasm-ctl node ebpf-status

# Example output:
# Mode:              eBPF (kernel)
# Backpressure:      normal
# Degraded Mode:     no
# Pressure Level:    none
# OOM Kills:         0
# Process Exits:     12
# TCP Retransmits:   3
# Security Violations: 0
# Events Processed:  1048576
# Parse Errors:      0
```

### Fallback mode

If the kernel does not support eBPF (older kernel, missing BTF, or non-Linux), the monitor falls back to **userspace polling** with a 5-second interval.

### Sending commands to eBPF

```bash
# Prune idle instances to free FDs
wasm-ctl node ebpf-config --prune-idle --idle-threshold-secs 60

# Kill the largest instance (memory pressure recovery)
wasm-ctl node ebpf-config --kill-largest --kill-largest-reason "memory pressure"
```

### eBPF configuration

```toml
[ebpf]
enabled = true
fd_soft_limit = 8192
fd_hard_limit = 9728
mem_low_threshold_pages = 65536
mem_critical_threshold_pages = 16384
disk_slow_threshold_ns = 50000000
tcp_conn_limit_per_pid = 10000
syscall_rate_limit = 100000
sampling_period_secs = 10
```

### Security incident handling

When eBPF detects a suspicious syscall:

```
1. Kernel eBPF probe fires on syscall entry
2. Check if syscall is in allowlist
3. If not, record: pid, syscall_nr, app_id (if known)
4. Send event to userspace via perf buffer
5. Platform publishes SecurityIncident NATS event
6. Log: "eBPF: security incident detected"
7. Metrics: wasm_ebpf_security_violations_total +1
```

---

## Health Checks

The platform exposes multiple health endpoints for orchestrators and load balancers.

### Endpoints

| Endpoint | Listener | Purpose | Checks |
|----------|----------|---------|--------|
| `GET /livez` | Admin (`9090`) | Startup probe | Node startup has completed |
| `GET /readyz` | Admin (`9090`) | Readiness probe | All dependencies healthy |
| `GET /healthz` | Admin (`9090`) | Liveness probe | Node process is running |
| `GET /status` | Admin (`9090`) | Full status | Detailed health report with dependencies |
| `GET /_platform/health` | Proxy (`8080`/`8443`) | Data-plane LB probe | Returns `200` when accepting traffic, `503` when draining or under backpressure |

When backpressure is active, `/readyz` and its `/health` alias return 503 with
the backpressure dependency without first probing disk/database dependencies.
This avoids delaying an already established rejection with synchronous I/O.
Full dependency checks resume once accepting traffic; `/status` retains the
detailed checks, so a rejection report is not a complete dependency inventory.

### Response format

```bash
curl http://node:9090/readyz
```

```json
{
  "status": "healthy",
  "node_id": "node-1",
  "timestamp": "2026-04-25T10:30:00Z",
  "uptime_secs": 86400,
  "startup_complete": true,
  "accepting_requests": true,
  "active_instances": 42,
  "deployed_apps": 8,
  "dependencies": [
    {
      "name": "nats",
      "status": "healthy",
      "message": "connected",
      "latency_ms": 2,
      "last_check": "2026-04-25T10:29:55Z"
    },
    {
      "name": "redb",
      "status": "healthy",
      "message": "writable",
      "latency_ms": 1,
      "last_check": "2026-04-25T10:29:55Z"
    },
    {
      "name": "disk",
      "status": "healthy",
      "message": "1.2TB free",
      "latency_ms": 0,
      "last_check": "2026-04-25T10:29:55Z"
    },
    {
      "name": "memory",
      "status": "healthy",
      "message": "4.2GB used / 32GB total",
      "latency_ms": 0,
      "last_check": "2026-04-25T10:29:55Z"
    },
    {
      "name": "backpressure",
      "status": "healthy",
      "message": "accepting requests",
      "latency_ms": 0,
      "last_check": "2026-04-25T10:29:55Z"
    }
  ],
  "apps": [
    {
      "app_id": "api-users:v2",
      "instances": 5,
      "healthy_instances": 5,
      "serving": true
    }
  ]
}
```

### Kubernetes probes

```yaml
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: wasm-node
      image: wasm-node:latest
      livenessProbe:
        httpGet:
          path: /livez
          port: 9090
        initialDelaySeconds: 30
        periodSeconds: 10
      readinessProbe:
        httpGet:
          path: /readyz
          port: 9090
        initialDelaySeconds: 5
        periodSeconds: 5
```

### Health state transitions

```
STARTING → HEALTHY → DEGRADED → UNHEALTHY
    │          │          │           │
    │          │          │           └── Node should be removed from LB
    │          │          └── One or more dependencies failing
    │          └── All dependencies healthy, accepting requests
    └── Node has not finished startup sequence yet
```

---

## Alerting

### Prometheus and Alertmanager rules

The deployed rule definitions are the five alert-rule YAML files under
`deploy/prometheus/`. Do not copy alert names or metric names from an
illustrative dashboard: the tracked files are the contract.

The current set contains 36 rules covering admin authentication, platform
resources and availability, HAProxy HTTP errors, telemetry, eBPF degraded/loss
modes, PostgreSQL clock offset/metric loss, and WASI policy enforcement. All
expressions have representative threshold inputs in
`deploy/prometheus/tests/alert_rules.test.yml`.

```bash
podman run --rm --entrypoint /bin/promtool \
  -v "$PWD/deploy/prometheus:/rules:ro" -w /rules \
  docker.io/prom/prometheus:v3.5.0 \
  test rules tests/alert_rules.test.yml

bash scripts/vm/validate-alerting.sh \
  --state-file .prod-validation-single-host-state.json
```

The live validator checks both configurations, inventories all 36 rules,
executes every expression against Prometheus, verifies always-present source
metrics, and proves Alertmanager firing, resolution, and deduplication through
the state-scoped test receiver. See the
[production alerting validation runbook](../INFRA_IMPL/process/PRODUCTION_ALERTING_VALIDATION.md).

The local PostgreSQL exporter obtains `pg_clock_epoch_seconds` through its
deprecated extended-query compatibility option because that is what the pinned
disposable fixture supports. Do not copy that mechanism into a new production
monitoring design. Export the equivalent `clock_timestamp()` value through a
maintained SQL exporter, a managed-database integration, or an independently
supervised custom collector, and retain the same skew and missing-metric alerts.

### Notification channels

The local validation receiver writes protected JSONL evidence and is never a
production destination. Production must configure an authenticated operator
receiver such as PagerDuty, Opsgenie, a ticketing system, or an internal webhook.
Keep credentials outside the configuration file, use TLS, assign each alert an
owner and reachable runbook, and test grouping, inhibition, repetition, firing,
resolution, and receiver failure in staging.

---

## Grafana Dashboards

### Dashboard: Platform Overview

**Row 1: Request Traffic**
- Request rate (req/s) by app
- Error rate (%) by app
- P50/P95/P99 latency by app

**Row 2: Instance Health**
- Running instances by app
- Instance spawn/kill rate
- Cold start count

**Row 3: Gateway**
- Auth success/failure rate
- Rate limit rejections
- Open circuit breakers
- CORS preflight rate

**Row 4: Resources**
- Fuel consumption rate
- Memory usage per instance
- Fuel vs wall-clock ratio

**Row 5: eBPF / Kernel**
- OOM kills
- Security violations
- Memory pressure level
- FD usage ratio

**Row 6: Dependencies**
- NATS connection status
- redb latency
- Disk free space
- Node memory

### Dashboard: Per-App Detail

- Request volume and errors
- Instance scaling (min/max/current)
- Gateway config state (auth, rate limit, circuit)
- Fuel consumption per request
- Upstream health

---

## SRE Playbooks

### Playbook: Node Joins Cluster but Never Receives Deploys

**Symptoms**: Node shows healthy, `/readyz` passes, but no apps are deployed.

**Diagnosis**:
```bash
# Check NATS consumer lag
wasm-ctl node health | jq '.dependencies[] | select(.name == "nats")'

# Check JetStream consumer info
nats consumer info DEPLOY_EVENTS wasm-node-<node_id>

# Verify node is in routing table
wasm-ctl status
```

**Resolution**:
1. If NATS consumer lag > 1000: Restart node to recreate consumer
2. If node not in routing table: Check `node_id` uniqueness, restart with new ID
3. If NATS shows connected but no messages: Check subject filters match deployment events

### Playbook: Rolling Upgrade Stuck at 50%

**Symptoms**: `wasm-ctl platform status` shows an upgrade that has not completed within the operator's rollout window.

**Diagnosis**:
```bash
# Inspect the upgrade record exposed by the node API
wasm-ctl platform status

# Check each recorded platform node through its operator-managed admin address
curl -s https://node-admin.example/readyz | jq '.status'
```

**Resolution**:
1. If node is UNHEALTHY: Remove from LB, investigate separately
2. If a node is DEGRADED: wait for recovery or remove it from the load balancer and follow the rollback gate.
3. If a healthy node does not progress: inspect the `platform.upgrade.>` and `platform.upgrade_complete.>` streams and the node logs. The CLI has no force-ack command.

### Playbook: Fuel Billing Discrepancy

**Symptoms**: Billing metrics show 2x expected fuel for an app.

**Diagnosis**:
```bash
# Compare fuel metrics from multiple sources
curl http://node:9090/metrics | grep 'wasm_fuel_consumed_total'

# Check for duplicate instances
wasm-ctl instances | grep -F 'api-users:v2'

# Verify no metric double-counting from restarts
wasm-ctl billing records --app api-users:v2 --last 20
```

**Resolution**:
1. If duplicate instances: Kill stale instances, check supervisor health loop
2. If metric sources diverge: The billing counter is authoritative (tamper-evident chain)
3. If node restarted: Expected behavior — counters reset, billing uses chain-verified values

### Playbook: Intermittent 502 Errors After Deploy

**Symptoms**: App deployed successfully, but ~1% of requests return 502.

**Diagnosis**:
```bash
# Check if upstream table has stale instances
curl http://node:9090/upstreams | jq '.[] | select(.app_id == "api-users:v2")'

# Check instance health
wasm-ctl instances | grep -F 'api-users:v2'
wasm-ctl node health

# Look for pre-emptive removals in logs
journalctl -u wasm-node --since '-15 minutes' | grep -E 'upstream removed|instance (killed|not responding)'
```

**Resolution**:
1. If stale instances in table: eBPF detected exits faster than health loop — this is expected, gaps close in <5s
2. If instances are crashing: check `wasm_trap_total` and the eBPF process/OOM counters.
3. If consistent 502s: Verify app binds to correct port, check WASI config

### Playbook: Platform-Wide Latency Spike

**Symptoms**: All apps show p99 latency >1s simultaneously.

**Diagnosis**:
```bash
# Check node-level resources
for node in node-{1,2,3}; do
  echo "=== $node ==="
  curl -s http://$node:9090/metrics | grep -E "memory_pressure|backpressure|disk_slow"
done

# Check NATS cluster health
nats server report connections
nats server report accounts

# Check for network partition
nats server report gateways
```

**Resolution**:
1. If memory pressure on all nodes: Global traffic spike — add nodes, enable backpressure
2. If disk slow on all nodes: Shared storage degraded — switch to local disk mode
3. If NATS partition: Restart NATS cluster, check network switches
4. If no obvious cause: Check for platform-wide rate limiting or circuit breaker misconfiguration

---

## Troubleshooting Guide

### Symptom: High latency on all requests

**Check:**
```bash
# Is the node overloaded?
wasm-ctl node health

# Are instances being killed frequently?
curl http://node:9090/metrics | grep -E 'wasm_ebpf_(process_exits|oom_kills)_total'

# Is backpressure active?
wasm-ctl node ebpf-status
```

**Likely causes:**
1. Node CPU saturated → Add nodes or reduce `max_instances`
2. Memory pressure → eBPF triggered, instances killed
3. Circuit breaker flapping → Check upstream health
4. Cold starts happening → Increase `idle_timeout_secs`

### Symptom: 401 errors on all requests

**Check:**
```bash
# Is OIDC provider reachable?
curl <issuer_url>/.well-known/openid-configuration

# Is JWKS cached?
wasm-ctl gateway show <app_id>

# Check auth metrics
curl http://node:9090/metrics | grep wasm_gateway_auth_failure_total
```

**Likely causes:**
1. Keycloak/realms down → Check OIDC provider
2. Clock skew > 30s → Sync NTP
3. Wrong audience → Verify `audience` in config
4. Expired JWKS cache → Check `jwks_refresh_secs`

### Symptom: 429 errors (rate limited)

**Check:**
```bash
# Current rate limit config
wasm-ctl gateway show <app_id>

# Rate limit metrics
curl http://node:9090/metrics | grep wasm_gateway_rate_limit_denied_total
```

**Fix:**
```bash
# Increase rate limit
wasm-ctl gateway set-rate-limit <app_id> \
  --rps 1000 \
  --burst 200 \
  --distributed
```

### Symptom: eBPF security incidents firing

**Check:**
```bash
# View recent incidents
wasm-ctl node ebpf-status

# Check which syscalls triggered
grep "security incident" /var/log/wasm-node/audit.jsonl | tail -20
```

**Action:**
1. Identify the app and instance
2. Check if it was a false positive (legitimate syscall)
3. Update the WASI policy allowlist if needed
4. Kill the instance if malicious

### Symptom: Node shows DEGRADED but not UNHEALTHY

**Check:**
```bash
# Which dependency is failing?
wasm-ctl node health
# or
curl http://node:9090/readyz | jq '.dependencies'
```

**Likely causes:**
- NATS disconnected → Check network, restart NATS
- Disk full → Run GC, delete old artifacts
- Memory pressure → Kill largest instance, add RAM

---

## Quick Reference

| Task | Command |
|------|---------|
| View node health | `wasm-ctl node health` |
| View eBPF status | `wasm-ctl node ebpf-status` |
| Prune idle instances | `wasm-ctl node ebpf-config --prune-idle` |
| Kill largest instance | `wasm-ctl node ebpf-config --kill-largest` |
| Get metrics | `curl http://node:9090/metrics` |
| Full status | `curl http://node:9090/status` |
| Liveness | `curl http://node:9090/livez` |
| Readiness | `curl http://node:9090/readyz` |
| Change log level | `wasm-ctl node config --set logging_level=debug` |
| View gateway config | `wasm-ctl gateway show <app_id>` |
| View app list | `wasm-ctl app list` |
| View instances | `wasm-ctl instances` |
| Stream logs | `wasm-ctl logs <app_id>` |

## Schedule telemetry

`wasm_schedule_events_total{outcome="..."}` is a cumulative node counter for
periodic triggers. Event-driven NATS triggers (`kind = "nats"`) report on the
dedicated counter `wasm_nats_trigger_events_total{outcome="..."}` (outcomes:
`activated`, `invoked`, `success`, `failure`, `rejected_4xx`, `timeout`,
`payload_too_large`, `skipped_concurrency`, `skipped_capacity`, `rate_limited`,
`circuit_open`, `cancelled`) and emit audit events with type
`nats_trigger_event` (actor `platform:nats-trigger`, with high-frequency drop
outcomes rate-limited and statistics coalesced in redb). Outcomes for periodic
schedules are a fixed set: `activated`, `invoked`, `success`,
`failure`, `timeout`, `missed`, `skipped_concurrency`, `skipped_capacity`,
`rate_limited`, `circuit_open`, and `cancelled`. A missed event increments by
the number of elapsed buckets that were discarded. Activation identifies a
newly observed schedule, including after a node restart; it is not an invocation.
These labels deliberately omit application, trigger, and delivery IDs to keep
metric cardinality bounded. Counters reset with the node process; schedule
high-water marks remain in the node's redb store.

Each event also uses the existing local audit path
`/var/log/wasm-node/audit.jsonl`, with event type `schedule_event`, actor
`platform:scheduler`, node ID, application revision, trigger name, outcome,
count, and scheduled bucket timestamp. The existing audit collector envelope
is emitted through the `audit` target. Audit-file write failures are reported
by the existing audit writer; these events do not constitute a separate durable
message queue. Operational warnings include reconciliation and invocation
errors. No model credentials or checkpoint payloads are part of this telemetry.

```promql
sum(rate(wasm_schedule_events_total{outcome=~"failure|timeout|missed|skipped_concurrency|skipped_capacity"}[5m]))
```

A persistent `missed` increase can indicate restart downtime, host contention,
or slow reconciliation. `skipped_concurrency` means the preceding delivery or
cold start still occupies the configured slot; increase bounds only after
checking application leases and resource capacity. `rate_limited` and
`circuit_open` share the node's application controls with ordinary traffic.
For the execution, duplicate-delivery, and crash-loss boundaries, see
[periodic triggers](deploying-applications.md#periodic-triggers).

Validation for this feature uses a real `wasm32-wasip2` fixture and local native
loopback tests in WSL. It does not establish production timing guarantees or
validate a Firecracker/kernel-eBPF deployment.
