# Testing the Messaging Crate

This crate uses the shared host container runtime helper to spin up NATS containers through Podman or Docker directly.

## Running Tests

### With Docker

If you have Docker installed and running:

```bash
cargo test -p messaging
```

### With Podman (WSL/Linux)

The tests automatically detect and use Podman if available.

Simply run:

```bash
cargo test -p messaging
```

## Tests Included

To compare serialization cost and process peak RSS on Linux, build the
`measure_envelope` example once and run each mode in a fresh process:

```bash
export CARGO_TARGET_DIR=/tmp/wasm-cloud-platform-target
cargo build --locked -p messaging --example measure_envelope
for mode in owned borrowed; do
  /usr/bin/time -f '%M KiB peak RSS' "$CARGO_TARGET_DIR/debug/examples/measure_envelope" "$mode"
done
```

Each process serializes 100 unsigned snapshots containing 4,096 artifact hashes.
Elapsed time covers serialization and destruction of each output buffer. Peak RSS
covers the entire process. Neither measurement includes a NATS connection.

The focused `cargo test -p messaging url_auth --lib` tests do not start a
container. They cover percent-decoding, credential-free SDK diagnostics,
credentials-file conflicts, token/user-password URL forms, bounded server lists
and refusal of mixed/divergent authentication. The config crate additionally
checks TOML/CLI list preservation and all-server production TLS enforcement.

- **test_pub_sub_deploy_app**: Tests basic pub/sub functionality with NATS
- **test_jetstream_durable_replay**: Tests JetStream durable consumer and message replay

## Troubleshooting

### Port Already in Use

If you get "port already in use" errors:

Use an available ephemeral port or the owning fixture's exact recorded cleanup
path. Never stop/remove brokers by matching `nats` in a global container list:
other development stacks can be using them. Preserve unrelated containers and
volumes; verify cleanup against the fixture's actual recorded identities.

### Podman Socket Not Found

Ensure Podman is running and the socket exists:

```bash
podman info | grep sock
ls -la /run/user/1000/podman/podman.sock
```

If the socket doesn't exist, start the Podman service:

```bash
systemctl --user enable --now podman.socket
```
