# proxy

A reverse proxy / API gateway built on [Pingora](https://github.com/cloudflare/pingora), responsible for routing incoming HTTP/HTTPS requests to upstream Wasm instances.

## Overview

The proxy crate serves as the front-door to the Wasm Cloud Platform. It handles all inbound traffic and provides a full-featured API gateway with:

- **Host + path routing** — route requests to the correct upstream based on `Host` header and URL path
- **Round-robin upstream selection** — distribute requests across healthy instances
- **Cold-start support** — trigger instance spawn on first request to an idle app
- **Cross-node load balancing** — forward requests to less-loaded nodes when the local node is saturated
- **Rate limiting** — local token-bucket rate limiter plus a distributed rate limiter for cluster-wide limits
- **Authentication** — OIDC/JWT validation via `OidcProvider`, API key validation via `ApiKeyValidator`, and bearer token checks
- **CORS** — configurable Cross-Origin Resource Sharing headers
- **Circuit breaker** — per-upstream circuit breaking to prevent cascading failures
- **Request transforms** — header injection/modification before forwarding
- **Health probes** — periodic upstream health checking
- **DNS webhooks** — notify external DNS providers of instance changes
- **Admin API** — internal management endpoints with their own rate limiting
- **Prometheus metrics** — request counters, latency histograms, error rates
- **TLS & HTTP/2 ALPN** — Post-Quantum hybrid TLS (`X25519MLKEM768`) termination on `https_port` and dedicated `mtls_port`, negotiating HTTP/2 (`h2`) or HTTP/1.1 (`http/1.1`), rejecting `CONNECT` (`405`), exposing `/_platform/health`, and enforcing RFC 8705/9440 mTLS with per-request `notAfter` checks on long-lived connections

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      ProxyServer                        │
│  (Pingora server bootstrap, TLS config, listener setup) │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                      WasmProxy                          │
│  (Pingora ProxyHttp trait impl — request lifecycle)     │
│                                                         │
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │ HostRouter  │  │  Gateway     │  │ RateLimiter   │  │
│  │ (routing)   │  │  (auth/CORS) │  │ (local)       │  │
│  └─────────────┘  └──────────────┘  └───────────────┘  │
│                                                         │
│  ┌──────────────────────┐  ┌────────────────────────┐  │
│  │ UpstreamRegistry     │  │ CircuitBreakerManager  │  │
│  │ (upstream selection) │  │ (fault tolerance)      │  │
│  └──────────────────────┘  └────────────────────────┘  │
│                                                         │
│  ┌──────────────────────┐  ┌────────────────────────┐  │
│  │ NodeLoadTable        │  │ DistributedRateLimiter │  │
│  │ (cross-node routing) │  │ (cluster-wide limits)  │  │
│  └──────────────────────┘  └────────────────────────┘  │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                   Upstream Wasm Instance                │
└─────────────────────────────────────────────────────────┘
```

### Request Flow

1. **Incoming request** arrives at `WasmProxy::request_filter()`
2. **HostRouter::resolve()** matches the `Host` header to a configured route
3. **Gateway::authenticate()** enforces the route's auth policy (None / ApiKey / Oidc)
4. **RateLimiter::check_request()** enforces per-route rate limits
5. **CircuitBreakerManager** checks if the upstream circuit is open
6. **UpstreamRegistry** selects a healthy upstream via round-robin
7. If no local upstream is available or the node is overloaded, **NodeLoadTable** selects a remote node
8. Request is forwarded to the upstream; response is streamed back to the client
9. Metrics are recorded and the circuit breaker state is updated based on the response

## Public API

### Core Types

| Type | Description |
|------|-------------|
| `ProxyServer` | Top-level Pingora server wrapper. Handles configuration, TLS setup, and server lifecycle. |
| `WasmProxy` | Implements Pingora's `ProxyHttp` trait. Orchestrates the full request lifecycle including routing, auth, rate limiting, and upstream selection. |
| `Gateway` | Handles authentication (OIDC, API key, bearer token) and CORS policy enforcement. |
| `HostRouter` | Resolves incoming requests to upstream configurations based on `Host` header and path. |
| `UpstreamRegistry` | Manages the set of upstream Wasm instances for each route. Provides round-robin selection of healthy backends. |
| `NodeLoadTable` | Tracks load metrics across cluster nodes for cross-node load balancing decisions. |
| `RateLimiter` | Local token-bucket rate limiter for per-route and per-IP request throttling. |
| `DistributedRateLimiter` | Cluster-wide rate limiting backed by a shared store. |
| `CircuitBreakerManager` | Per-upstream circuit breaker state machine (closed → open → half-open → closed). |
| `OidcProvider` | OpenID Connect / JWT validation. Fetches JWKS from the identity provider and verifies tokens. |
| `ApiKeyValidator` | Validates API keys by comparing SHA-256 hashes against stored values. |
| `BackpressureSignal` | Communicates upstream overload state back to the proxy layer. |
| `HealthState` | Tracks upstream health check results. |
| `DnsWebhookManager` | Calls external DNS webhooks when instances are added or removed. |
| `AuthState` | Shared authentication state including OIDC configuration and API key store. |

### Configuration

| Type | Description |
|------|-------------|
| `ProxyTimeouts` | Configurable timeouts for connect, read, and write operations. |

## Known Issues & Improvements

### Routing and transport

- Local upstream selection runs before overload steering. If a healthy local endpoint exists, the request stays local even when the node is above the remote-steering threshold.
- `HostRouter::resolve()` takes an asynchronous read lock on each request. This is correct but remains a potential contention point at very high route lookup rates.
- `ProxyTimeouts` enforces `keepalive_idle_timeout` (including `h2_idle_timeout` on HTTP/TLS listeners), `max_header_size` (`431`), `request_body_read_timeout` (downstream `set_read_timeout` + streaming `request_body_filter` `408`), and per-application `upstream_read_timeout` aligned to `min(max(upstream_read_timeout, app_timeout + 5s [+ 10s remote-steer]), max_upstream_read_timeout)`.

### Request limits

- The proxy enforces `max_body_size_bytes` (10 MiB in node startup) both on `Content-Length` headers and on streamed chunked / HTTP/2 bodies in `request_body_filter` (`413`), and rejects slow uploads exceeding `request_body_read_timeout` with `408`.
- The local rate limiter prunes idle per-IP buckets every five minutes. Per-app buckets and success counters remain until application removal calls the cleanup path.
- `CircuitBreakerManager::prune_removed_apps()` exists, but lifecycle callers must invoke it with the active application set; the manager has no independent background pruning loop.

### Gateway lifecycle

- OIDC uses provider discovery by default and accepts an explicit private JWKS override. Issuer, audience, signature, expiry, and role/scope authorization are enforced in the request filter.
- API-key validation hashes the presented key with SHA-256 and compares the resulting map key. Keys therefore need high entropy; the current CLI does not expose an API-key creation or rotation lifecycle.
- Gateway route configuration is held in asynchronous locks to support live updates. Large, frequent configuration updates can briefly contend with request reads.

## Security Considerations

### Forwarded client addresses

`X-Forwarded-For` and `X-Real-IP` are used only when the direct peer belongs to `auth.trusted_proxies`. Otherwise the proxy uses the socket peer and ignores forwarded headers. Keep the trusted proxy CIDRs narrow.

### Bearer and API keys

Admin bearer tokens use `common::crypto::constant_time_eq`. API keys are stored and looked up as unsalted SHA-256 digests, so operators must generate random high-entropy keys and protect the storage database.

### Request bodies

The configured body limit currently relies on `Content-Length`. An upstream load balancer should also enforce a byte-counted body limit, especially for chunked requests.

### CORS

`allow_credentials = true` combined with wildcard `"*"` is rejected fail-closed — the proxy never reflects an arbitrary `Origin` with credentials, and emits `Vary: Origin` (plus preflight `Vary` headers) whenever a specific origin is returned. Restrict `allowed_origins` explicitly for credentialed routes.

### Internal identity

The proxy removes caller-supplied platform identity and trace headers before adding trusted values. All `X-User-*` claims are replaced from authenticated identity, independently of route transforms; transforms cannot inject reserved identity headers. See the [upstream identity contract](../../docs/gateway/oidc-setup.md#upstream-identity-contract) for the edge and mesh header sets and migration behavior. Node-local `.internal` routing still depends on correct namespace-qualified application IDs and the supervisor's local placement contract.
