# Mutual TLS (mTLS) — RFC 8705 & RFC 9440 Guide

Wasm Cloud Platform terminates **mutual TLS (mTLS)** at the host proxy layer (Pingora + `rustls`/`aws-lc-rs`), enforces **RFC 8705 §3** certificate-bound access tokens (`cnf["x5t#S256"]`) in the built-in API Gateway, mints host-managed **SPIFFE X.509** identities for node-local East-West traffic, and supports host-managed **outbound mTLS** without ever exposing private key bytes inside a WASI guest sandbox.

The implementation is strictly IdP-agnostic and interoperates with any standards-compliant OIDC provider (Keycloak, Entra ID, Okta, Auth0, Authentik) as well as platform-hosted WASI components such as **OpenID-Connect-WASI-Hub** and **Wasm-Secret-Manager**.

---

## Standard HTTP Forwarding Contract (RFC 9440)

| Header | Format | Role |
|---|---|---|
| `Client-Cert` | RFC 9440 Structured Fields Byte Sequence: `:<base64_standard(DER)>:` (max 16 KiB DER) | Leaf X.509 certificate presented during TLS handshake (or host-minted SPIFFE leaf cert on `internal_gateway`) |
| `X-Ssl-Client-Verify` | `SUCCESS` (CA-verified chain or host-authenticated internal workload) or `NONE` (presented unverified / self-signed) | Allows WASI apps to distinguish `tls_client_auth` (RFC 8705 §2.1) from `self_signed_tls_client_auth` (RFC 8705 §2.2) |

### Anti-Spoofing & Secret Handling Invariants

- On **every** incoming request (HTTP, HTTPS without mTLS, HTTPS with mTLS, and `internal_gateway`), caller-supplied `Client-Cert`, `Client-Cert-Chain`, `X-Ssl-Client-Verify`, and any custom `cert_header_name` / `verify_header_name` are **stripped fail-closed** before routing, auth, and upstream forwarding.
- Route transforms (`transform.add_headers`) cannot inject reserved identity or client-certificate headers.
- Raw `Client-Cert` values and private keys are never logged (`Debug` redacts to `der_len`, `verified`, and `x5t#S256` thumbprint only).
- Private keys never enter WASI guest environment variables or filesystems.

---

## 1. Edge mTLS Termination (`[proxy]`)

RFC 8705 §5 recommends a **dedicated mTLS listener** (`mtls_port`) separate from the primary browser-facing `https_port` (`mtls_endpoint_aliases`), so browsers visiting normal HTTPS routes never receive client-certificate selection prompts. Both listeners share the same `HostRouter` and API Gateway configuration, negotiate **HTTP/2 (`h2`) or HTTP/1.1 (`http/1.1`) via ALPN** over `rustls` + `aws-lc-rs`, enforce strict `Host`/`:authority` validation, reject `CONNECT` with `405`, and re-verify `PeerClientCert` `notAfter` expiry on every request over long-lived HTTP/2 connections.

```toml
[proxy]
http_port = 8080
https_port = 8443
tls_cert = "/etc/wasm-node/tls/server.crt"
tls_key = "/etc/wasm-node/tls/server.key"

# Dedicated RFC 8705 §5 mTLS listener (e.g. mtls.auth.local, mtls.secrets.local)
mtls_bind = "0.0.0.0"
mtls_port = 8444
mtls_client_auth = "optional_unverified" # none | optional | required | optional_unverified
mtls_client_ca_cert = "/etc/wasm-node/tls/client-ca.pem"
mtls_forward_client_cert_header = true   # default: true on mtls_port

# Optional: custom header names (defaults shown)
cert_header_name = "client-cert"
verify_header_name = "x-ssl-client-verify"

# SPIFFE trust domain for host-managed internal mesh X.509 workload identities
workload_trust_domain = "cluster.local"
```

### `client_auth` / `mtls_client_auth` Modes

| Mode | CA Bundle Required | TLS Handshake Behavior | `X-Ssl-Client-Verify` |
|---|---|---|---|
| `none` (default on `https_port`) | No | No client certificate requested | Never injected |
| `optional` | Yes | Anonymous allowed; presented cert must chain to CA | `SUCCESS` (omitted if anonymous) |
| `required` (default on `mtls_port`) | Yes | Client certificate chaining to CA is mandatory (`tls_client_auth`) | `SUCCESS` |
| `optional_unverified` | Optional | Validates DER structure (≤ 16 KiB), `notBefore..notAfter`, and mandatory TLS `CertificateVerify` Proof-of-Possession; allows self-signed (`self_signed_tls_client_auth`) | `SUCCESS` if CA-verified, `NONE` otherwise |

### Live CA Bundle & Auth Rotation (`SIGHUP`)

Sending `SIGHUP` to `wasm-node` reloads `client_ca_cert` / `mtls_client_ca_cert` atomically on live listeners via `MtlsCaReloader` without restarting or dropping connections, and reloads admin auth tokens and artifact peer tokens from the config file while enforcing production invariants (`auth.enabled`, `auth.require_tls`, strong 64-hex tokens) fail-closed. If an updated PEM file or config is invalid, the active verifier and auth state are preserved and an error is logged.

---

## 2. API Gateway RFC 8705 §3 Enforcement & Route Policies

### Automatic Certificate-Bound JWT Verification (`cnf["x5t#S256"]`)

Whenever the API Gateway validates a JWT (on **Edge Pingora** or **`InternalGateway`**) using `[gateway.oidc]`:

- `OidcProvider` supports **RS256/RS384/RS512**, **PS256/PS384/PS512**, **ES256** (P-256), **ES384** (P-384), and **EdDSA** (Ed25519) JWKs, rejecting symmetric (`HS*` / `kty=oct`) keys and algorithm mismatches fail-closed.
- If the JWT contains `cnf.x5t#S256`, the Gateway verifies it in constant time against the SHA-256 thumbprint (`base64url_nopad(SHA-256(DER))`) of:
  - the TLS peer leaf certificate on Edge (`PeerClientCert::x5t_s256()`), or
  - the eBPF-authenticated caller's host-managed SPIFFE certificate on `InternalGateway`.
- Missing, malformed, or mismatched certificates are rejected with **`401 Unauthorized`**. Regular Bearer JWTs without `cnf.x5t#S256` continue to work unchanged.
- If the OIDC issuer uses a private CA (for example, a platform-hosted `OpenID-Connect-WASI-Hub` over HTTPS), configure `ca_cert` in `[gateway.oidc]`:

```toml
[gateway.oidc]
issuer_url = "https://auth.local:8443"
jwks_url = "https://auth.local:8443/.well-known/jwks.json"
ca_cert = "/etc/wasm-node/tls/platform-ca.pem"
audience = "my-platform-api"
```

### Per-Route & Per-Endpoint `mtls` Policy

Declare route- or endpoint-level mTLS requirements in an application manifest or via `wasm-ctl`:

```toml
[gateway]
mtls = "verified"             # none | present | verified
forward_workload_mtls = true  # inject caller SPIFFE Client-Cert on internal_gateway

[[gateway.endpoints]]
path = "/token"
methods = ["POST"]
auth = "none"
mtls = "present"              # accepts both CA-verified and self_signed_tls_client_auth
```

Or imperatively via `wasm-ctl` (preserves existing `auth`, `cors`, `rate_limit`, and `endpoints` settings):

```bash
wasm-ctl gateway set-mtls agents/oidc-hub:v1 --mtls present --forward-workload-mtls
wasm-ctl gateway set-mtls agents/sm-api:v1 --mtls verified --forward-workload-mtls
```

---

## 3. Node-Local Internal Mesh Workload X.509 Identity

For same-node WASI → WASI traffic over `<app>.<namespace>.internal:9080` (`InternalGateway`), the host lazily initializes an ephemeral ECDSA P-256 internal CA (`WorkloadCertAuthority`, automatically rotated on a 7-day CA lifetime) and mints cached 24-hour X.509 v3 certificates carrying a canonical SPIFFE URI SAN:

```text
spiffe://<workload_trust_domain>/ns/<namespace>/app/<name>:<version>
```

Leaf private keys are dropped immediately on the host after signing and never enter any WASI guest. Setting `gateway.forward_workload_mtls = true` or `gateway.mtls != "none"` automatically routes same-namespace calls through `InternalGateway`.

Read the node's internal workload Root CA PEM (requires admin `read_token` when auth is enabled):

```bash
curl -H "Authorization: Bearer $READ_TOKEN" https://127.0.0.1:9090/admin/mtls/workload-ca
```

### End-to-End Flow: WASI Worker → OIDC Hub → Secret Manager / Business API

```mermaid
sequenceDiagram
    participant Worker as WASI Worker (no private key)
    participant IG as InternalGateway (eBPF + Host CA)
    participant IdP as OpenID-Connect-WASI-Hub
    participant SM as Wasm-Secret-Manager / API

    Worker->>IG: POST http://oidc-hub.agents.internal:9080/token
    Note over IG: Strip forged Client-Cert<br/>Verify eBPF caller = agents/worker:v4<br/>Inject SPIFFE Client-Cert (x5t#S256 = T_w)
    IG->>IdP: Forward with Client-Cert + X-Ssl-Client-Verify: SUCCESS
    IdP-->>Worker: JWT bound to cnf["x5t#S256"] = T_w

    Worker->>IG: GET http://sm-api.agents.internal:9080/v1/secrets<br/>Authorization: Bearer <JWT>
    Note over IG: Verify eBPF caller = agents/worker:v4<br/>If gateway auth enabled: check JWT cnf == T_w<br/>Inject SPIFFE Client-Cert (T_w)
    IG->>SM: Forward with JWT + Client-Cert (T_w)
    Note over SM: Verify JWT cnf["x5t#S256"] == SHA-256(Client-Cert)
    SM-->>Worker: 200 OK (secret payload)
```

If another workload (`agents/other:v1`) steals that JWT and replays it, `InternalGateway` derives `T_other != T_w` and rejects the call with `401 Unauthorized` (and `sm-api` independently rejects any `cnf` mismatch).

---

## 4. Optional Host-Managed Outbound mTLS

When a WASI component must call an external HTTPS API requiring a client certificate, declare `policy.network.outbound_mtls` referencing host-managed secrets in `SecretProvider`:

```toml
[policy.network]
profile = "egress_allowlist"
allowed_http_hosts = ["mtls.external-idp.example"]
allowed_cidrs = ["203.0.113.0/24"]

[policy.network.outbound_mtls]
client_cert_secret = "EXT_MTLS_CERT_PEM"
client_key_secret = "EXT_MTLS_KEY_PEM"
server_ca_secret = "EXT_MTLS_CA_PEM"         # optional private server CA
allowed_hosts = ["mtls.external-idp.example"] # client cert presented ONLY to these hosts
```

- `Supervisor` resolves these secrets strictly on the host at instance spawn and attaches a `rustls::ClientConfig` (negotiating ALPN `h2` / `http/1.1`) to the runtime `PolicyHttpHooks`.
- These secrets are **not** added to guest WASI environment variables unless explicitly listed in `secret_keys` (which operators should never do for private keys).
- `allowed_hosts` fails closed when empty; requests to HTTPS hosts outside `allowed_hosts` use standard TLS without client authentication.

---

## Verification Boundary

Unit and integration tests in `proxy`, `internal_gateway`, `config`, `runtime`, and `supervisor` validate live Pingora TLS 1.3 mTLS handshakes (`required`, `optional`, `optional_unverified`, expired cert rejection, mismatched-key PoP rejection, live CA reload), anti-spoofing, RFC 9440 / RFC 8705 `cnf["x5t#S256"]` enforcement, multi-algorithm JWKS (`RS256`, `ES256`, `EdDSA`), private-CA HTTPS JWKS fetches, SPIFFE workload certificates, and host-managed outbound mTLS. Production PKI issuance, external load balancers, and CA rotation workflows remain operator responsibilities.
