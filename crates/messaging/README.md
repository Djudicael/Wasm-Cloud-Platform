# messaging

NATS-based pub/sub message bus for the Wasm Cloud Platform.

## Overview

The `messaging` crate provides a NATS-backed publish/subscribe message bus that serves as the central nervous system for platform event distribution. It wraps the `async_nats` client with higher-level abstractions for connection management, event publishing, subscription handling, and JetStream integration.

## Architecture

The crate is organized around several core components:

- **NatsBus** — The primary interface wrapping the `async_nats` client. Manages connections, publishes events, creates subscriptions, and configures JetStream streams and consumers.
- **Event** — An enum representing all platform events, with a `subject()` method that maps each variant to its NATS subject string.
- **NatsHealth / NatsHealthWatcher** — Connection state tracking and health reporting. `NatsHealthWatcher` periodically requests JetStream account information and records probe success or failure.
- **run_publisher** — A background task that drains events from a channel and publishes them to NATS, decoupling event production from network I/O.

Event flow:
1. Producers send `Event` variants through a channel.
2. `run_publisher` drains the channel and calls `NatsBus::publish()`.
3. Subscribers receive events via `subscribe()` or `subscribe_durable()` (JetStream).
4. `NatsHealthWatcher` probes the server and updates connected/degraded state.

## Public API

| Type | Description |
|------|-------------|
| `NatsBus` | NATS client wrapper: plaintext/local `connect()`, credentials `connect_secure()`, explicit CA/mTLS `connect_with_tls()`, publish/subscribe, and JetStream setup |
| `Event` | Enum of all platform events with `subject() -> String` mapping |
| `NatsHealth` | Connection state holder (connected flag, last update timestamp) |
| `NatsHealthWatcher` | Background task that performs a bounded server-response health probe |
| `run_publisher` | Spawns a background task to drain and publish events from a channel |
| `MessageEnvelope` | Wrapper for envelope-wrapped message serialization/deserialization |
| `DurableDelivery` | Broker stream name, stream creation epoch and stream sequence, supplied by `subscribe_durable_with_delivery()` |

Connection methods apply explicit URL user/password or token authentication and
accept at most 16 comma-separated server addresses with one identical decoded
authentication identity. Mixed or divergent identities and URL credentials
combined with a credentials file fail before connecting. Addresses passed to
the SDK omit authentication userinfo. See [NATS setup](../../docs/nats-setup.md)
for percent-encoding, TLS and configuration details.
The platform subscriber filters the SDK's credential-bearing CONNECT event
before log/OTLP fanout, including at TRACE. A custom subscriber must reuse
`common::logging::safe_sdk_event` to retain that protection.

`subscribe_durable()` retains its event-only callback. Both durable subscription
methods pull one message per batch and renew the active delivery with progress
acknowledgements every third of the consumer's effective acknowledgement window
(30 seconds for newly created production consumers). Successful handlers ACK;
failed handlers NAK until the consumer's configured final delivery, when
the subscriber publishes a quarantine record. It sends TERM only after JetStream
acknowledges storage in QUARANTINE. It makes up to three publish attempts with
the same message ID so JetStream can deduplicate retries within its duplicate
window. If all attempts fail, the source remains unacknowledged. At the broker's
delivery limit, an operator must recover it before source-stream retention expires.
New consumers allow three deliveries.
Long artifact compilation therefore does not consume retries solely because it
exceeds the initial acknowledgement window. Handlers must yield during lengthy
work; the node compiles artifacts with `spawn_blocking`.

The node uses broker delivery metadata to persist per-application ordering
fences for deploy/remove events. Pending work may retry; completed duplicates
and older intents are ignored. This is a node lifecycle safeguard, not a general
exactly-once message-processing contract.

## Known Issues & Improvements

### JetStream & Reliability

- Continuous subscriptions run in background tasks without a cancellation handle.
  The one-shot `wait_for_event()` releases its subscription when the caller
  drops the wait, including when a bootstrap timeout expires.
- **No JoinHandle stored for subscriber tasks** — Subscriber task failures are invisible to the caller.

### Publisher

- The publisher drains a bounded channel. A failed publish is logged and the
  worker continues with the next event. It does not retry or dead-letter that event.
- **`run_publisher` stops when all channel senders are dropped, but has no explicit cancellation token** — Callers must own and close the channel as part of shutdown.

### Health Monitoring

- **Health is probe-based rather than driven by connection callbacks** — `NatsHealthWatcher` requests JetStream account information and marks the dependency disconnected on failure. Detection time is bounded by the configured polling interval and the two-second probe timeout.


### Serialization & Protocol

- **`Event::subject()` allocates `String` on every call** — Static subjects could return `&'static str` to avoid allocation.

### Configuration

- **`node_id` initially defaults to `"unknown"`** — Node startup calls `set_node_id()` before publishing. Other consumers must do the same to avoid misattributed envelopes.

## Security Considerations

- `connect_with_tls()` supports a private CA, credentials, and a client
  certificate/key pair. Node production admission separately requires a
  `tls://` URL and credentials; the generic crate keeps plaintext `connect()`
  for local test fixtures.
- **Server-side subject authorization remains required** — NATS accounts and
  permissions must restrict each component to its required subjects. Client TLS
  proves transport identity but does not define those permissions.
- Subscribers check that the event maps to its actual delivery subject. When a
  shared cluster HMAC key is configured, subscribers also verify the envelope
  signature and check the sender for events that declare a node identity.
- **JetStream data at rest** — No encryption is applied to persisted JetStream messages. Sensitive event payloads may be stored in plaintext on the NATS server.
- **Subscriber task isolation** — Subscriber tasks share the same Tokio runtime with no resource limits, potentially allowing a misbehaving subscriber to impact other components.
