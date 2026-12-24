# Dependency security exception register

Reviewed: `2026-12-24`

Owner: platform maintainers

This register defines every advisory that the locked workspace is permitted to
ignore. `.cargo/audit.toml` is the executable policy. The release manifest binds
that file by SHA-256 and copies the exact exception list reported by
`cargo-audit`; a candidate cannot conceal or silently add an exception.

An exception is neither a claim that an advisory is false nor a permanent
waiver. Review all entries before every signed promotion, on any relevant
dependency update, and no later than `2027-01-07`. Remove an entry immediately
when its dependency disappears or a compatible upstream fix is available.

| Advisory | Locked path and classification | Reachability and temporary control | Removal condition |
|---|---|---|---|
| `RUSTSEC-2026-0620` | `curve25519-dalek 4.1.3` through `async-nats 0.53.0 -> nkeys 0.4.5 -> ed25519-dalek 2.0`; AVX-512 backend arithmetic bug under nightly Rust. | Advisory applies only when compiled with nightly Rust on AVX-512 CPUs; its documented workaround is compiling on stable Rust. The workspace toolchain is pinned to stable `1.100.1` in `rust-toolchain.toml`, and direct workspace `ed25519-dalek 3.0.0` / `x25519-dalek 3.0.0` already resolve to `curve25519-dalek 5.1.0`. The `async-nats` `"nkeys"` feature is retained solely for NATS `.creds` file authentication (`ConnectOptions::with_credentials_file`). | Upgrade `async-nats` once it adopts `nkeys >= 0.6` (which uses `ed25519-dalek 3.0.0` / `curve25519-dalek 5.x`), then remove this exception and rerun NATS auth tests. |
| `RUSTSEC-2026-0543` | `chrono 0.4.46` (transitive-only via `pingora-core 0.9.1`; all direct workspace crates migrated to `jiff 1.1.1`); unmaintained. | Maintenance/supply-chain debt, not a published vulnerability. Pinned by `Cargo.lock` and covered by source/build attestations. | Upgrade Pingora once `pingora-core` removes its `chrono` dependency. |
| `RUSTSEC-2024-0449` | `unsafe-libyaml 0.2.11` through `pingora-core 0.9.1 -> serde_yaml 0.9.34+deprecated`; unmaintained. | Maintenance/supply-chain debt, not a published vulnerability. The platform constructs Pingora configuration programmatically in Rust rather than parsing untrusted YAML through `serde_yaml`. | Upgrade Pingora once `pingora-core` removes `serde_yaml` / `unsafe-libyaml`. |
| `RUSTSEC-2024-0388` | `derivative 2.2.0` through `pingora-core 0.9.1` / `pingora-load-balancing 0.9.1`; unmaintained. | Maintenance/supply-chain debt; pinned by `Cargo.lock` and covered by source/build attestations. | Upgrade Pingora once it replaces `derivative`. |
| `RUSTSEC-2025-0134` | `rustls-pemfile 2.2.0` through `pingora-rustls 0.9.1`; unmaintained. | Maintenance/supply-chain debt. Production TLS material remains validated by fail-closed TLS configuration and integration tests. | Upgrade Pingora once `pingora-rustls` migrates to `rustls-pki-types` PEM parsing. |

## Recently resolved vulnerabilities (2026-12-24)

The following Wasmtime advisories published on `2026-12-17` were eliminated by
upgrading `wasmtime`, `wasmtime-wasi`, and `wasmtime-wasi-http` from `51.0.1`
to `52.0.1`:

- `RUSTSEC-2026-0691` (async fiber nested Wasm entry stack limit)
- `RUSTSEC-2026-0692` (Winch `table.copy`/`table.fill`/`table.init` stack pointer desync)
- `RUSTSEC-2026-0693` (cross-thread GC stack root handling)

## Recently resolved exceptions (removed 2026-12-07)

The following previously tracked advisories were eliminated by upgrading to
Pingora `0.9.1` and `wasi-pg-client 0.3.0` (dropping `wstd` / `instant`) on
Rust `1.100.1`:

- `RUSTSEC-2024-0437` (`protobuf` via `pingora-core 0.8.1`)
- `RUSTSEC-2026-0253` (`lru 0.16.4` via Pingora)
- `RUSTSEC-2025-0069` (`daemonize` via Pingora)
- `RUSTSEC-2024-0384` (`instant` via `wstd` / `wasi-pg-client 0.2`)

## Rejected exception

`RUSTSEC-2023-0071` (`rsa 0.9.10`) is not accepted. The OIDC/JWT implementation
uses `jsonwebtoken` with its `aws-lc-rs` backend, and tests generate ephemeral
RSA keys with that same backend rather than the vulnerable Rust RSA key
generator. No private key is committed. The release check must confirm that
`cargo tree -i rsa@0.9.10 --locked` finds no matching package.

## Required review commands

Run in WSL/Linux:

```bash
export CARGO_TARGET_DIR=/tmp/wasm-cloud-platform-target
cargo audit --deny warnings
cargo deny check advisories bans sources

cd /tmp
cargo audit \
  --file /mnt/d/dev/Wasm-Cloud-Platform/Cargo.lock \
  --json --deny warnings > wcp-unfiltered-audit.json
```

The first two commands enforce the approved policy. The third deliberately runs
outside the repository so `.cargo/audit.toml` cannot filter the review view.
Compare every unfiltered finding with this register before signing or
promoting a release.
