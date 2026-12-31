pub mod events;
pub mod publisher;
pub mod reconnect;
mod url_auth;

#[cfg(test)]
mod tests;

use async_nats::jetstream::{
    self, consumer::pull::Config as PullConfig, stream::Config as StreamConfig,
};
use async_nats::Client;
use common::error::PlatformError;
use common::protocol::{MessageEnvelope, PROTOCOL_VERSION};
use events::Event;
use tokio::time::{sleep, Duration};
use tokio_stream::StreamExt;

const DURABLE_MAX_DELIVER: i64 = 3;

/// Broker-assigned ordering, independent of publisher clocks and event bodies.
#[derive(Debug, Clone)]
pub struct DurableDelivery {
    pub stream: String,
    pub stream_created: String,
    pub sequence: u64,
}
pub const QUARANTINE_STREAM: &str = "QUARANTINE";
const QUARANTINE_SUBJECT_PREFIX: &str = "quarantine";
pub const DEPLOY_STREAM_SUBJECTS: &[&str] = &["deploy.>", "routes.>"];
pub const CONTROL_STREAM_SUBJECTS: &[&str] = &[
    "instance.ready.>",
    "instance.dead.>",
    "secrets.update.>",
    "secrets.delete.>",
    "config.update.>",
    "gateway.config.>",
];
pub const NODE_STREAM_SUBJECTS: &[&str] =
    &["node.load.>", "cluster.node_joined.>", "cluster.snapshot.>"];
pub const HEALTH_STREAM_SUBJECTS: &[&str] =
    &["cluster.health.changed.>", "cluster.health.snapshot.>"];
pub const PLATFORM_STREAM_SUBJECTS: &[&str] = &[
    "platform.upgrade.>",
    "platform.upgrade_complete.>",
    "platform.draining.>",
    "config.hot_reload.>",
    "platform.deploy_ingress.>",
];
pub const EBPF_STREAM_SUBJECTS: &[&str] = &[
    "ebpf.pressure.*",
    "ebpf.pressure.recovered.*",
    "ebpf.security.incident.*",
];
pub const QUARANTINE_STREAM_SUBJECTS: &[&str] = &["quarantine.>"];
pub const JETSTREAM_STREAM_SUBJECT_SPECS: &[(&str, &[&str])] = &[
    ("DEPLOY", DEPLOY_STREAM_SUBJECTS),
    ("CONTROL", CONTROL_STREAM_SUBJECTS),
    ("NODE", NODE_STREAM_SUBJECTS),
    ("HEALTH", HEALTH_STREAM_SUBJECTS),
    ("PLATFORM", PLATFORM_STREAM_SUBJECTS),
    ("EBPF", EBPF_STREAM_SUBJECTS),
    (QUARANTINE_STREAM, QUARANTINE_STREAM_SUBJECTS),
];

#[derive(Debug, serde::Serialize)]
struct QuarantinedJetStreamMessage {
    stream: String,
    consumer: String,
    original_subject: String,
    stream_sequence: u64,
    consumer_sequence: u64,
    delivered: i64,
    reason: String,
    quarantined_at: String,
    payload: Vec<u8>,
}

#[derive(Clone)]
/// NATS message bus for publish/subscribe.
/// Cloning is cheap because [`async_nats::Client`] uses internal `Arc`s.
pub struct NatsBus {
    client: Client,
    /// Node ID included in every published `MessageEnvelope` so receivers
    /// can identify the sender and check protocol compatibility.
    node_id: String,
    /// Optional shared 32-byte cluster HMAC-SHA256 key used to sign outgoing
    /// control-plane envelopes and fail-closed verify incoming ones.
    hmac_key: Option<[u8; 32]>,
    /// Set once JetStream streams have been provisioned on this bus so
    /// `publish()` awaits JetStream `PubAck` with `Nats-Msg-Id` deduplication.
    jetstream_ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for NatsBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsBus")
            .field("node_id", &self.node_id)
            .field("hmac_auth_enabled", &self.hmac_key.is_some())
            .finish_non_exhaustive()
    }
}

impl NatsBus {
    fn stream_retention(name: &str) -> (i64, Duration) {
        match name {
            // NODE carries StateSnapshot (encrypted secrets, API keys, fetch manifests)
            // and periodic load telemetry: expire quickly so snapshots do not linger.
            "NODE" => (10_000, Duration::from_secs(3_600)),
            // CONTROL carries SecretUpdate / InstanceReady: bound retention to 24h.
            "CONTROL" => (50_000, Duration::from_secs(86_400)),
            // DEPLOY preserves deployment & route replay history with higher capacity.
            "DEPLOY" => (50_000, Duration::ZERO),
            // QUARANTINE / HEALTH / PLATFORM / EBPF retain up to 7 days.
            _ => (10_000, Duration::from_secs(7 * 86_400)),
        }
    }

    async fn create_stream(
        js: &jetstream::Context,
        name: &str,
        subjects: &[&str],
    ) -> Result<(), PlatformError> {
        let (max_messages, max_age) = Self::stream_retention(name);
        let desired_subjects: Vec<String> = subjects.iter().map(|s| s.to_string()).collect();
        let config = StreamConfig {
            name: name.to_string(),
            subjects: desired_subjects.clone(),
            max_messages,
            max_age,
            ..Default::default()
        };
        let stream = js
            .get_or_create_stream(config.clone())
            .await
            .map_err(PlatformError::messaging_source)?;
        if stream.cached_info().config.subjects != desired_subjects {
            let _ = js.update_stream(config).await;
        }
        Ok(())
    }

    /// Connect to the NATS server.
    pub async fn connect(url: &str) -> Result<Self, PlatformError> {
        Self::connect_with_tls(url, None, None, None, None).await
    }

    /// Connect to the NATS server securely using a credentials file.
    pub async fn connect_secure(url: &str, creds_path: &str) -> Result<Self, PlatformError> {
        Self::connect_with_tls(url, Some(creds_path), None, None, None).await
    }

    /// Connect with NATS credentials and optional private-CA or mutual-TLS material.
    pub async fn connect_with_tls(
        url: &str,
        creds_path: Option<&str>,
        ca_cert: Option<&str>,
        client_cert: Option<&str>,
        client_key: Option<&str>,
    ) -> Result<Self, PlatformError> {
        let (address, url_options) = url_auth::options(url, creds_path.is_some())?;
        let mut options = match creds_path {
            Some(path) => async_nats::ConnectOptions::with_credentials_file(path)
                .await
                .map_err(|_| PlatformError::messaging("failed to load NATS credentials file"))?,
            None => url_options,
        };
        if let Some(path) = ca_cert {
            options = options
                .add_root_certificates(std::path::PathBuf::from(path))
                .require_tls(true);
        }
        match (client_cert, client_key) {
            (Some(cert), Some(key)) => {
                options = options
                    .add_client_certificate(cert.into(), key.into())
                    .require_tls(true);
            }
            (None, None) => {}
            _ => {
                return Err(PlatformError::messaging(
                    "NATS client certificate and key must be configured together",
                ));
            }
        }
        let client = options
            .connect(address)
            .await
            .map_err(|e| PlatformError::messaging(format!("NATS connect failed: {}", e.kind())))?;
        tracing::info!(
            private_ca = ca_cert.is_some(),
            mutual_tls = client_cert.is_some(),
            credentials = creds_path.is_some(),
            "connected to NATS with explicit security options"
        );
        Ok(NatsBus {
            client,
            node_id: "unknown".to_string(),
            hmac_key: None,
            jetstream_ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Set the node ID used in published `MessageEnvelope` headers.
    /// Must be called before any `publish()` calls for the sender field
    /// to be meaningful.
    pub fn set_node_id(&mut self, node_id: String) {
        self.node_id = node_id;
    }

    /// Configure a shared 32-byte HMAC-SHA256 key for control-plane envelope
    /// signing and fail-closed receiver verification.
    pub fn set_hmac_key(&mut self, key: [u8; 32]) {
        self.hmac_key = Some(key);
    }

    /// Return whether control-plane envelope HMAC authentication is enabled.
    pub fn has_hmac_key(&self) -> bool {
        self.hmac_key.is_some()
    }

    /// Publish an event to the appropriate subject, wrapped in a `MessageEnvelope`
    /// that carries the protocol version, sender identity, and optional HMAC tag.
    pub async fn publish(&self, event: &Event) -> Result<(), PlatformError> {
        let subject = event.subject();
        let mut envelope = MessageEnvelope::new(&self.node_id, event);
        if let Some(key) = &self.hmac_key {
            envelope
                .sign_hmac(key, &subject)
                .map_err(PlatformError::messaging)?;
        }
        let payload = serde_json::to_vec(&envelope).map_err(PlatformError::messaging_source)?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(
            async_nats::header::NATS_MESSAGE_ID,
            common::auth::AuthConfig::generate_token(),
        );
        // When JetStream has been bootstrapped on this bus, publish via
        // JetStream with Nats-Msg-Id deduplication and await Raft PubAck.
        if self
            .jetstream_ready
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let js = async_nats::jetstream::new(self.client.clone());
            match js
                .publish_with_headers(subject.clone(), headers.clone(), payload.clone().into())
                .await
            {
                Ok(ack_fut) => {
                    ack_fut.await.map_err(|e| {
                        PlatformError::messaging(format!(
                            "JetStream PubAck failed for {subject}: {e}"
                        ))
                    })?;
                    return Ok(());
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        async_nats::jetstream::context::PublishErrorKind::StreamNotFound
                    ) => {}
                Err(err) => {
                    return Err(PlatformError::messaging(format!(
                        "JetStream publish to {subject} failed: {err}"
                    )));
                }
            }
        }
        self.client
            .publish_with_headers(subject.clone(), headers, payload.into())
            .await
            .map_err(|e| PlatformError::messaging(format!("publish to {subject}: {e}")))?;
        self.client
            .flush()
            .await
            .map_err(|e| PlatformError::messaging(format!("flush publish to {subject}: {e}")))?;
        Ok(())
    }

    /// Subscribe to a subject pattern and return a stream of Events.
    ///
    /// Messages MUST be wrapped in a compatible `MessageEnvelope`. When a cluster
    /// HMAC key is configured, envelopes without a valid signature or with a
    /// spoofed sender are rejected.
    pub async fn subscribe<F, Fut>(&self, subject: &str, handler: F) -> Result<(), PlatformError>
    where
        F: Fn(Event) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut sub = self
            .client
            .subscribe(subject.to_string())
            .await
            .map_err(|e| PlatformError::messaging(format!("subscribe to {subject}: {e}")))?;

        let subject = subject.to_string();
        let hmac_key = self.hmac_key;
        tokio::spawn(async move {
            while let Some(msg) = sub.next().await {
                match Self::deserialize_event(&msg.payload, &msg.subject, hmac_key.as_ref()) {
                    Ok(event) => handler(event).await,
                    Err(e) => tracing::warn!(
                        subject = %subject,
                        msg_subject = %msg.subject,
                        error = %e,
                        "failed to deserialize or authenticate NATS message"
                    ),
                }
            }
        });
        Ok(())
    }

    /// Fetch the latest message per matching subject from a JetStream stream
    /// using an ephemeral `LastPerSubject` pull consumer, returning each
    /// authenticated event alongside its JetStream publish timestamp (Unix secs).
    pub async fn fetch_last_per_subject(
        &self,
        stream_name: &str,
        filter_subject: &str,
        max_messages: usize,
        timeout: Duration,
    ) -> Result<Vec<(Event, Option<u64>)>, PlatformError> {
        let js = jetstream::new(self.client.clone());
        let stream = match js.get_stream(stream_name).await {
            Ok(s) => s,
            Err(_) => return Ok(Vec::new()),
        };

        let consumer = stream
            .create_consumer(jetstream::consumer::pull::Config {
                durable_name: None,
                filter_subject: filter_subject.to_string(),
                deliver_policy: jetstream::consumer::DeliverPolicy::LastPerSubject,
                ack_policy: jetstream::consumer::AckPolicy::None,
                inactive_threshold: Duration::from_secs(15),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                PlatformError::messaging(format!(
                    "create LastPerSubject consumer on {stream_name} ({filter_subject}): {e}"
                ))
            })?;

        let mut messages = consumer
            .fetch()
            .max_messages(max_messages)
            .expires(timeout)
            .messages()
            .await
            .map_err(|e| {
                PlatformError::messaging(format!(
                    "fetch LastPerSubject from {stream_name} ({filter_subject}): {e}"
                ))
            })?;

        let mut results = Vec::new();
        while let Some(msg_res) = messages.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(
                        stream = %stream_name,
                        filter = %filter_subject,
                        error = %e,
                        "error reading replayed JetStream message"
                    );
                    break;
                }
            };
            let published_secs = msg
                .info()
                .ok()
                .and_then(|info| u64::try_from(info.published.unix_timestamp()).ok());
            match Self::deserialize_event(&msg.payload, &msg.subject, self.hmac_key.as_ref()) {
                Ok(event) => results.push((event, published_secs)),
                Err(e) => tracing::warn!(
                    stream = %stream_name,
                    msg_subject = %msg.subject,
                    error = %e,
                    "skipping unauthenticated or malformed replayed JetStream message"
                ),
            }
        }
        Ok(results)
    }

    /// Create durable JetStream subjects for deployment events.
    pub async fn setup_jetstream(&self) -> Result<(), PlatformError> {
        const MAX_ATTEMPTS: usize = 60;
        const RETRY_DELAY: Duration = Duration::from_millis(500);
        let js = jetstream::new(self.client.clone());

        let mut last_error: Option<PlatformError> = None;
        for attempt in 1..=MAX_ATTEMPTS {
            if let Err(error) = js.query_account().await {
                let error = PlatformError::messaging_source(error);
                tracing::debug!(
                    attempt,
                    error = %error,
                    "JetStream account info not ready yet"
                );
                last_error = Some(error);
                if attempt < MAX_ATTEMPTS {
                    sleep(RETRY_DELAY).await;
                    continue;
                }
                break;
            }

            let mut failed = None;
            for (name, subjects) in JETSTREAM_STREAM_SUBJECT_SPECS {
                if let Err(error) = Self::create_stream(&js, name, subjects).await {
                    failed = Some((name, error));
                    break;
                }
            }

            match failed {
                None => {
                    self.jetstream_ready
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    return Ok(());
                }
                Some((stream_name, error)) => {
                    let should_retry = attempt < MAX_ATTEMPTS;
                    tracing::debug!(
                        stream = stream_name,
                        attempt,
                        error = %error,
                        "JetStream bootstrap not ready yet"
                    );
                    last_error = Some(error);
                    if should_retry {
                        sleep(RETRY_DELAY).await;
                        continue;
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            PlatformError::messaging("exhausted JetStream setup retries unexpectedly")
        }))
    }

    /// Subscribe to a durable JetStream consumer, acknowledging messages.
    pub async fn subscribe_durable<F, Fut>(
        &self,
        stream_name: &str,
        consumer_name: &str,
        filter_subject: Option<&str>,
        handler: F,
    ) -> Result<(), PlatformError>
    where
        F: Fn(Event) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), PlatformError>> + Send + 'static,
    {
        self.subscribe_durable_with_delivery(
            stream_name,
            consumer_name,
            filter_subject,
            move |event, _| handler(event),
        )
        .await
    }

    pub async fn subscribe_durable_with_delivery<F, Fut>(
        &self,
        stream_name: &str,
        consumer_name: &str,
        filter_subject: Option<&str>,
        handler: F,
    ) -> Result<(), PlatformError>
    where
        F: Fn(Event, DurableDelivery) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), PlatformError>> + Send + 'static,
    {
        self.subscribe_durable_configured(
            stream_name,
            consumer_name,
            filter_subject,
            Duration::from_secs(30),
            handler,
        )
        .await
    }

    async fn subscribe_durable_configured<F, Fut>(
        &self,
        stream_name: &str,
        consumer_name: &str,
        filter_subject: Option<&str>,
        ack_wait: Duration,
        handler: F,
    ) -> Result<(), PlatformError>
    where
        F: Fn(Event, DurableDelivery) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), PlatformError>> + Send + 'static,
    {
        let js = jetstream::new(self.client.clone());
        let mut stream = js
            .get_stream(stream_name)
            .await
            .map_err(PlatformError::messaging_source)?;
        let stream_created = stream
            .info()
            .await
            .map_err(PlatformError::messaging_source)?
            .created
            .to_string();

        let stream_name_owned = stream_name.to_string();
        let consumer_name_owned = consumer_name.to_string();
        let filter_subject = filter_subject.unwrap_or_default().to_string();
        let pull_config = PullConfig {
            durable_name: Some(consumer_name_owned.clone()),
            filter_subject,
            // Give the consumer 30 seconds to process and ACK each message
            // before it becomes eligible for redelivery.
            ack_wait,
            // Redeliver up to 3 times before giving up on a message.
            // Prevents infinite redelivery loops for poison messages.
            max_deliver: DURABLE_MAX_DELIVER,
            ..Default::default()
        };
        let consumer = stream
            .get_or_create_consumer(&consumer_name_owned, pull_config.clone())
            .await
            .map_err(PlatformError::messaging_source)?;

        // Do not prefetch a large batch that can expire while another event
        // compiles. Handler progress acknowledgements keep the current lease.
        let mut actual_wait = consumer.cached_info().config.ack_wait;
        let mut max_deliver = consumer.cached_info().config.max_deliver;
        let mut messages = consumer
            .stream()
            .max_messages_per_batch(1)
            .messages()
            .await
            .map_err(PlatformError::messaging_source)?;

        let hmac_key = self.hmac_key;
        let client = self.client.clone();
        let handler = std::sync::Arc::new(handler);
        let mut stream_created = stream_created;
        tokio::spawn(async move {
            let mut reconnect_backoff = Duration::from_millis(250);
            loop {
                while let Some(message) = messages.next().await {
                    reconnect_backoff = Duration::from_millis(250);
                    let msg = match message {
                        Ok(msg) => msg,
                        Err(error) => {
                            // A transient pull-consumer error must not silently terminate the
                            // node's control plane. The message stream can continue yielding
                            // after an item-level error.
                            tracing::warn!(
                                error = %error,
                                consumer = %consumer_name_owned,
                                "JetStream consumer stream error; continuing"
                            );
                            continue;
                        }
                    };
                    let info = match msg.info() {
                        Ok(info) => info,
                        Err(error) => {
                            tracing::error!(%error, "invalid JetStream delivery metadata; leaving source unacknowledged");
                            continue;
                        }
                    };
                    let delivery = DurableDelivery {
                        stream: info.stream.to_owned(),
                        stream_created: stream_created.clone(),
                        sequence: info.stream_sequence,
                    };
                    match Self::deserialize_event(&msg.payload, &msg.subject, hmac_key.as_ref()) {
                        Ok(event) => {
                            let result = {
                                let processing = handler(event, delivery);
                                tokio::pin!(processing);
                                let period = if actual_wait.is_zero() {
                                    Duration::from_secs(10)
                                } else {
                                    (actual_wait / 3).max(Duration::from_millis(1))
                                };
                                let mut progress = tokio::time::interval_at(
                                    tokio::time::Instant::now() + period,
                                    period,
                                );
                                progress.set_missed_tick_behavior(
                                    tokio::time::MissedTickBehavior::Skip,
                                );
                                loop {
                                    tokio::select! {
                                        result = &mut processing => break result,
                                        _ = progress.tick() => {
                                            if !matches!(tokio::time::timeout(Duration::from_secs(2),
                                                msg.ack_with(async_nats::jetstream::AckKind::Progress)).await, Ok(Ok(()))) {
                                                tracing::warn!("JetStream processing acknowledgement failed");
                                            }
                                        }
                                    }
                                }
                            };
                            match result {
                                Ok(()) => {
                                    if let Err(e) = msg.double_ack().await {
                                        tracing::warn!(error = %e, "JetStream double_ack failed");
                                    }
                                }
                                Err(e) => {
                                    if max_deliver > 0 && info.delivered >= max_deliver {
                                        Self::quarantine_message(
                                            &js,
                                            &msg,
                                            &stream_created,
                                            format!("handler failed after retry exhaustion: {e}"),
                                        )
                                        .await;
                                        continue;
                                    }
                                    tracing::warn!(
                                        error = %e,
                                        "JetStream handler failed; NAKing for redelivery"
                                    );
                                    let _ = msg
                                        .ack_with(async_nats::jetstream::AckKind::Nak(None))
                                        .await;
                                }
                            }
                        }
                        Err(e) => {
                            if max_deliver > 0 && info.delivered >= max_deliver {
                                Self::quarantine_message(
                                    &js,
                                    &msg,
                                    &stream_created,
                                    format!("deserialization failed after retry exhaustion: {e}"),
                                )
                                .await;
                                continue;
                            }
                            tracing::warn!(
                                error = %e,
                                "failed to deserialize or authenticate NATS JetStream message"
                            );
                            // NAK malformed messages so they can be redelivered (up to retry limit)
                            let _ = msg
                                .ack_with(async_nats::jetstream::AckKind::Nak(None))
                                .await;
                        }
                    }
                }

                // Stream terminated (e.g. NATS restart or consumer recreation).
                // Resubscribe with bounded exponential backoff so the node's
                // control plane recovers automatically without restart.
                tracing::warn!(
                    stream = %stream_name_owned,
                    consumer = %consumer_name_owned,
                    connection_state = ?client.connection_state(),
                    backoff_ms = reconnect_backoff.as_millis() as u64,
                    "JetStream durable consumer stream ended; resubscribing"
                );
                tokio::time::sleep(reconnect_backoff).await;
                reconnect_backoff = (reconnect_backoff * 2).min(Duration::from_secs(10));

                match js.get_stream(&stream_name_owned).await {
                    Ok(mut next_stream) => {
                        if let Ok(info) = next_stream.info().await {
                            stream_created = info.created.to_string();
                        }
                        match next_stream
                            .get_or_create_consumer(&consumer_name_owned, pull_config.clone())
                            .await
                        {
                            Ok(next_consumer) => {
                                actual_wait = next_consumer.cached_info().config.ack_wait;
                                max_deliver = next_consumer.cached_info().config.max_deliver;
                                match next_consumer
                                    .stream()
                                    .max_messages_per_batch(1)
                                    .messages()
                                    .await
                                {
                                    Ok(next_messages) => {
                                        messages = next_messages;
                                        tracing::info!(
                                            stream = %stream_name_owned,
                                            consumer = %consumer_name_owned,
                                            "JetStream durable consumer resubscribed"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            stream = %stream_name_owned,
                                            consumer = %consumer_name_owned,
                                            error = %err,
                                            "failed to reopen JetStream message stream; will retry"
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    stream = %stream_name_owned,
                                    consumer = %consumer_name_owned,
                                    error = %err,
                                    "failed to recreate JetStream durable consumer; will retry"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            stream = %stream_name_owned,
                            consumer = %consumer_name_owned,
                            error = %err,
                            "failed to re-open JetStream stream; will retry"
                        );
                    }
                }
            }
        });
        Ok(())
    }

    /// Redact secret-bearing subjects before publishing to the QUARANTINE stream
    /// so sensitive values (or encrypted secret snapshots) are never duplicated
    /// into long-lived quarantine logs.
    pub(crate) fn sanitize_quarantine_payload(subject: &str, raw_payload: &[u8]) -> Vec<u8> {
        let sensitive_subject =
            subject.starts_with("secrets.") || subject.starts_with("cluster.snapshot.");
        let sensitive_marker = raw_payload
            .windows(b"encrypted_secrets".len())
            .any(|w| w == b"encrypted_secrets")
            || raw_payload
                .windows(b"plaintext_utf8".len())
                .any(|w| w == b"plaintext_utf8")
            || raw_payload
                .windows(b"secret_update".len())
                .any(|w| w == b"secret_update");
        if sensitive_subject || sensitive_marker {
            b"{\"redacted\":true,\"reason\":\"sensitive control-plane payload omitted from quarantine\"}"
                .to_vec()
        } else {
            raw_payload.to_vec()
        }
    }

    async fn quarantine_message(
        js: &jetstream::Context,
        msg: &async_nats::jetstream::Message,
        stream_created: &str,
        reason: String,
    ) {
        let info = match msg.info() {
            Ok(info) => info,
            Err(error) => {
                tracing::error!(error = %error, "failed to read JetStream message metadata for quarantine");
                return;
            }
        };
        let sanitized_payload = Self::sanitize_quarantine_payload(&msg.subject, &msg.payload);
        let record = QuarantinedJetStreamMessage {
            stream: info.stream.to_string(),
            consumer: info.consumer.to_string(),
            original_subject: msg.subject.to_string(),
            stream_sequence: info.stream_sequence,
            consumer_sequence: info.consumer_sequence,
            delivered: info.delivered,
            reason,
            quarantined_at: jiff::Timestamp::now().to_string(),
            payload: sanitized_payload,
        };
        let subject = format!(
            "{QUARANTINE_SUBJECT_PREFIX}.{}.{}",
            sanitize_subject_token(&record.stream),
            sanitize_subject_token(&record.consumer)
        );
        let payload = match serde_json::to_vec(&record) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(%error, "failed to serialize quarantine record");
                return;
            }
        };
        let payload = jetstream::message::PublishMessage::build().payload(payload.into());
        // Distinct consumer names can map to the same sanitized subject token.
        let message_id = format!(
            "{}:{}:{}:{stream_created}:{}",
            info.stream.len(),
            info.stream,
            info.consumer,
            info.stream_sequence
        );
        for attempt in 1..=3 {
            let publish = payload
                .clone()
                .expected_stream(QUARANTINE_STREAM)
                .message_id(&message_id);
            let result = async { js.send_publish(subject.clone(), publish).await?.await }.await;
            match result {
                Ok(_) => {
                    if let Err(error) = msg.ack_with(jetstream::AckKind::Term).await {
                        tracing::warn!(%error, "quarantine persisted but source termination failed");
                    }
                    return;
                }
                Err(error) => {
                    tracing::error!(%error, %subject, sequence = info.stream_sequence, attempt,
                        "quarantine persistence unconfirmed; leaving source unacknowledged");
                    if attempt < 3 {
                        sleep(Duration::from_secs(attempt)).await;
                    }
                }
            }
        }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Deserialize and authenticate a NATS payload into an `Event`.
    ///
    /// Only canonical `MessageEnvelope<Event>` payloads are accepted; bare
    /// `Event` payloads are rejected so protocol-version and HMAC checks
    /// cannot be bypassed.
    pub(crate) fn deserialize_event(
        payload: &[u8],
        subject: &str,
        hmac_key: Option<&[u8; 32]>,
    ) -> Result<Event, String> {
        let envelope = serde_json::from_slice::<MessageEnvelope<Event>>(payload)
            .map_err(|e| format!("envelope deserialization failed: {e}"))?;
        if !envelope.is_compatible() {
            return Err(format!(
                "incompatible protocol version {} (current: {}, min: {})",
                envelope.protocol_version,
                PROTOCOL_VERSION,
                common::protocol::MIN_COMPATIBLE_PROTOCOL,
            ));
        }
        if let Some(key) = hmac_key {
            envelope.verify_hmac(key, subject)?;
            if let Some(declared_node) = envelope.payload.declared_sender_node_id() {
                if !declared_node.is_empty() && envelope.sender != declared_node {
                    return Err(format!(
                        "control-plane envelope sender '{}' does not match event node_id '{}'",
                        envelope.sender, declared_node
                    ));
                }
            }
        }
        if envelope.payload.subject() != subject {
            return Err("event does not match delivery subject".to_string());
        }
        Ok(envelope.payload)
    }

    /// Wait for the first valid event matching the subject pattern.
    /// This is useful for cluster bootstrap where we need to wait for StateSnapshot.
    pub async fn wait_for_event(&self, subject_pattern: &str) -> Result<Event, PlatformError> {
        let mut sub = self
            .client
            .subscribe(subject_pattern.to_string())
            .await
            .map_err(|e| {
                PlatformError::messaging(format!("subscribe to {subject_pattern}: {e}"))
            })?;

        while let Some(msg) = sub.next().await {
            match Self::deserialize_event(&msg.payload, &msg.subject, self.hmac_key.as_ref()) {
                Ok(event) => return Ok(event),
                Err(error) => {
                    tracing::warn!(
                        subject = %msg.subject,
                        error = %error,
                        "ignoring invalid or unauthenticated NATS event while waiting"
                    );
                }
            }
        }
        Err(PlatformError::messaging(
            "subscription ended while waiting for event",
        ))
    }
}

fn sanitize_subject_token(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod unit_security_tests {
    use super::*;
    use common::types::AppId;

    #[test]
    fn bare_event_without_envelope_is_rejected() {
        let event = Event::RemoveApp {
            app_id: AppId::new("default/app", "v1"),
        };
        let bare = serde_json::to_vec(&event).unwrap();
        let err = NatsBus::deserialize_event(&bare, &event.subject(), None).unwrap_err();
        assert!(err.contains("envelope deserialization failed"));
    }

    #[test]
    fn authenticated_envelope_verifies_hmac_subject_and_sender() {
        let key = [0x33u8; 32];
        let event = Event::NodeDraining {
            node_id: "node-1".to_string(),
            drain_timeout_secs: 15,
        };
        let subject = event.subject();

        // Missing HMAC rejected when key configured
        let unsigned = MessageEnvelope::new("node-1", event.clone());
        let raw_unsigned = serde_json::to_vec(&unsigned).unwrap();
        assert!(NatsBus::deserialize_event(&raw_unsigned, "deploy.app.new", None).is_err());
        assert!(NatsBus::deserialize_event(&raw_unsigned, &subject, Some(&key)).is_err());

        // Signed with matching sender and subject passes
        let mut signed = MessageEnvelope::new("node-1", event.clone());
        signed.sign_hmac(&key, &subject).unwrap();
        let raw_signed = serde_json::to_vec(&signed).unwrap();
        assert!(NatsBus::deserialize_event(&raw_signed, &subject, Some(&key)).is_ok());

        // Wrong subject fails
        assert!(
            NatsBus::deserialize_event(&raw_signed, "platform.draining.node-2", Some(&key))
                .is_err()
        );

        // Spoofed sender (envelope sender != event node_id) fails even if signed with key
        let mut spoofed = MessageEnvelope::new("node-evil", event);
        spoofed.sign_hmac(&key, &subject).unwrap();
        let raw_spoofed = serde_json::to_vec(&spoofed).unwrap();
        let err = NatsBus::deserialize_event(&raw_spoofed, &subject, Some(&key)).unwrap_err();
        assert!(err.contains("does not match event node_id"));
    }

    #[test]
    fn quarantine_redacts_secret_and_snapshot_payloads() {
        let secret_bytes = br#"{"payload":{"type":"secret_update","value":"super-secret"}}"#;
        let sanitized =
            NatsBus::sanitize_quarantine_payload("secrets.update.default/app:v1", secret_bytes);
        let text = String::from_utf8(sanitized).unwrap();
        assert!(text.contains("\"redacted\":true"));
        assert!(!text.contains("super-secret"));

        let snap = NatsBus::sanitize_quarantine_payload("cluster.snapshot.node-1", b"cipherdata");
        assert!(String::from_utf8(snap)
            .unwrap()
            .contains("\"redacted\":true"));

        let benign = NatsBus::sanitize_quarantine_payload("deploy.app.new", b"{\"ok\":true}");
        assert_eq!(benign, b"{\"ok\":true}");
    }

    #[test]
    fn subject_sanitization_neutralizes_dots_and_wildcards() {
        let event = Event::NodeDraining {
            node_id: "node.1.*.>".to_string(),
            drain_timeout_secs: 5,
        };
        assert_eq!(event.subject(), "platform.draining.node_1____");
    }
}
