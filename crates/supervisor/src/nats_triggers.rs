//! Event-driven NATS triggers (`kind = "nats"`) with native multi-node
//! load distribution (`queue_group` / shared JetStream durable consumer).
use crate::{
    audit::{write_audit_event, AuditEvent, AuditEventType},
    Supervisor,
};
use async_nats::jetstream::{self, AckKind};
use common::{
    triggers::{duration, validate_jetstream_stream_name, NatsTrigger},
    types::AppId,
};
use messaging::NatsBus;
use metrics::exporter::Metrics;
use proxy::{gateway::circuit_breaker::CircuitBreakerManager, rate_limiter::RateLimiter};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{watch, Semaphore},
    task::JoinSet,
};
use tokio_stream::StreamExt;

const NATS_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const STATS_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const HIGH_FREQ_AUDIT_WINDOW: Duration = Duration::from_secs(10);
const JETSTREAM_FETCH_EXPIRES: Duration = Duration::from_secs(1);
const CLUSTER_DEFAULT_MAX_ACK_PENDING: i64 = 1_000;

struct ActiveSubscription {
    declaration: NatsTrigger,
    cancel: watch::Sender<bool>,
    draining: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryOutcome {
    Success,
    PermanentFailure,
    RetryableFailure,
    Timeout,
    Cancelled,
}

type PendingStatKey = (AppId, String, &'static str);
type AuditLimitKey = (String, String, &'static str);

#[derive(Default)]
struct StatsCoalescer {
    pending: Mutex<HashMap<PendingStatKey, (u64, u64)>>,
    audit_last_emitted: Mutex<HashMap<AuditLimitKey, Instant>>,
}

impl StatsCoalescer {
    fn record_stat(&self, app: &AppId, trigger: &str, outcome: &'static str, count: u64, ts: u64) {
        if let Ok(mut map) = self.pending.lock() {
            let entry = map
                .entry((app.clone(), trigger.to_string(), outcome))
                .or_insert((0, ts));
            entry.0 = entry.0.saturating_add(count);
            entry.1 = entry.1.max(ts);
        }
    }

    fn should_emit_audit(&self, app: &AppId, trigger: &str, outcome: &'static str) -> bool {
        if matches!(outcome, "invoked" | "success") {
            return false;
        }
        let rate_limited = matches!(
            outcome,
            "skipped_concurrency" | "skipped_capacity" | "rate_limited" | "payload_too_large"
        );
        if !rate_limited {
            return true;
        }
        let now = Instant::now();
        if let Ok(mut map) = self.audit_last_emitted.lock() {
            if map.len() > 4096 {
                map.retain(|_, last| now.duration_since(*last) < HIGH_FREQ_AUDIT_WINDOW);
            }
            let key = (app.0.clone(), trigger.to_string(), outcome);
            if let Some(last) = map.get(&key) {
                if now.duration_since(*last) < HIGH_FREQ_AUDIT_WINDOW {
                    return false;
                }
            }
            map.insert(key, now);
        }
        true
    }

    fn drain_batch(&self) -> Vec<(AppId, String, &'static str, u64, u64)> {
        let Ok(mut map) = self.pending.lock() else {
            return Vec::new();
        };
        let mut batch: Vec<_> = map
            .drain()
            .map(|((app, trigger, outcome), (count, ts))| (app, trigger, outcome, count, ts))
            .collect();
        batch.sort_by_key(|(_, _, outcome, _, ts)| (*ts, outcome_phase_rank(outcome)));
        batch
    }
}

fn outcome_phase_rank(outcome: &str) -> u8 {
    match outcome {
        "activated" => 0,
        "invoked" => 1,
        _ => 2,
    }
}

struct NatsIdleGuard(watch::Sender<bool>);

impl Drop for NatsIdleGuard {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// Reconciles deployed applications' `kind = "nats"` triggers against NATS
/// Core queue subscriptions and JetStream durable consumers.
pub struct NatsTriggerRunner {
    pub supervisor: Arc<Supervisor>,
    pub bus: NatsBus,
    pub metrics: Arc<Metrics>,
    pub rate_limiter: Arc<RateLimiter>,
    pub circuit_breaker: Arc<CircuitBreakerManager>,
}

impl NatsTriggerRunner {
    fn record(
        &self,
        coalescer: &StatsCoalescer,
        app: &AppId,
        trigger: &str,
        outcome: &'static str,
        count: u64,
        ts_ms: u64,
    ) {
        self.metrics
            .nats_trigger_events_total
            .with_label_values(&[outcome])
            .inc_by(count);
        coalescer.record_stat(app, trigger, outcome, count, ts_ms);

        if coalescer.should_emit_audit(app, trigger, outcome) {
            let node_id = self.supervisor.node_id.clone();
            let app_id = app.0.clone();
            let trigger_owned = trigger.to_string();
            drop(tokio::task::spawn_blocking(move || {
                write_audit_event(
                    "/var/log/wasm-node/audit.jsonl",
                    &AuditEvent {
                        timestamp: now_ms(),
                        node_id,
                        event_type: AuditEventType::NatsTriggerEvent,
                        actor: "platform:nats-trigger".into(),
                        app_id,
                        details: serde_json::json!({
                            "kind": "nats",
                            "trigger": trigger_owned,
                            "outcome": outcome,
                            "count": count,
                            "timestamp_ms": ts_ms,
                        }),
                    },
                );
            }));
        }
    }

    async fn flush_stats(&self, coalescer: &StatsCoalescer) {
        let batch = coalescer.drain_batch();
        if batch.is_empty() {
            return;
        }
        let store = self.supervisor.store.clone();
        let node_id = self.supervisor.node_id.clone();
        let res = tokio::task::spawn_blocking(move || {
            let refs: Vec<(&AppId, &str, &str, u64, u64)> = batch
                .iter()
                .map(|(app, trig, outcome, count, ts)| (app, trig.as_str(), *outcome, *count, *ts))
                .collect();
            store.record_trigger_outcomes_batch(&node_id, &refs)
        })
        .await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, "nats trigger stats batch persistence failed");
            }
            Err(error) => {
                tracing::warn!(%error, "nats trigger stats flush task panicked");
            }
        }
    }

    /// Run reconciliation and active NATS subscriptions until `stop` or
    /// Supervisor terminal trigger stop fires. Signals `nats_trigger_idle`
    /// back to `true` (even on drop/panic) only after all subscriptions drain.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        self.supervisor.nats_trigger_idle.send_replace(false);
        let _idle_guard = NatsIdleGuard(self.supervisor.nats_trigger_idle.clone());
        let mut terminal = self.supervisor.trigger_stop.subscribe();
        if *terminal.borrow() || *stop.borrow() {
            return;
        }

        const RECONCILE_INTERVAL: Duration = Duration::from_millis(250);
        let coalescer = Arc::new(StatsCoalescer::default());
        let mut active: HashMap<(AppId, String), ActiveSubscription> = HashMap::new();
        let mut sub_tasks: JoinSet<(AppId, String)> = JoinSet::new();
        let global = Arc::new(Semaphore::new(256));
        let mut sleep_dur = Duration::ZERO;
        let mut last_flush = Instant::now();

        loop {
            let sleep = tokio::time::sleep(sleep_dur);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                _ = terminal.changed() => break,
                maybe_done = sub_tasks.join_next(), if !sub_tasks.is_empty() => {
                    match maybe_done {
                        Some(Ok(key)) => {
                            let was_draining =
                                active.remove(&key).is_some_and(|sub| sub.draining);
                            if was_draining {
                                sleep_dur = Duration::ZERO;
                            }
                        }
                        Some(Err(join_err)) => {
                            tracing::error!(error = %join_err, "NATS trigger subscription task panicked");
                            // Prune any subscription whose cancel channel has no receivers left;
                            // wait for the next reconcile interval rather than spinning hot.
                            active.retain(|_, sub| !sub.cancel.is_closed());
                        }
                        None => {}
                    }
                }
                _ = &mut sleep => {
                    if *stop.borrow() || *terminal.borrow() {
                        break;
                    }
                    if let Err(error) = self
                        .reconcile(&coalescer, &mut active, &mut sub_tasks, &global)
                        .await
                    {
                        // Fail closed only when authoritative storage cannot be read.
                        for sub in active.values_mut() {
                            let _ = sub.cancel.send(true);
                            sub.draining = true;
                        }
                        tracing::error!(%error, "nats trigger reconciliation failed");
                    }
                    if last_flush.elapsed() >= STATS_FLUSH_INTERVAL {
                        self.flush_stats(&coalescer).await;
                        last_flush = Instant::now();
                    }
                    sleep_dur = RECONCILE_INTERVAL;
                }
            }
        }

        for sub in active.values() {
            let _ = sub.cancel.send(true);
        }
        while let Some(res) = sub_tasks.join_next().await {
            if let Err(join_err) = res {
                tracing::error!(error = %join_err, "NATS trigger subscription task panicked during shutdown");
            }
        }
        active.clear();
        self.flush_stats(&coalescer).await;
    }

    async fn reconcile(
        self: &Arc<Self>,
        coalescer: &Arc<StatsCoalescer>,
        active: &mut HashMap<(AppId, String), ActiveSubscription>,
        sub_tasks: &mut JoinSet<(AppId, String)>,
        global: &Arc<Semaphore>,
    ) -> Result<(), String> {
        let paused_apps: HashSet<String> = self.supervisor.paused_triggers.read().await.clone();
        let store = self.supervisor.store.clone();
        type ActiveNatsTriggers = Vec<(AppId, Vec<NatsTrigger>)>;
        let snapshot =
            tokio::task::spawn_blocking(move || -> Result<Option<ActiveNatsTriggers>, String> {
                if store
                    .load_meta("control-node-draining")
                    .map_err(|e| e.to_string())?
                    .as_deref()
                    == Some("true")
                    || store
                        .load_meta("control-node-cordoned")
                        .map_err(|e| e.to_string())?
                        .as_deref()
                        == Some("true")
                {
                    return Ok(None);
                }
                let apps = store.list_deployed_apps().map_err(|e| e.to_string())?;
                let mut found = Vec::new();
                for app in apps {
                    if paused_apps.contains(&app.0) {
                        continue;
                    }
                    let Some(config) = store.load_config(&app).map_err(|e| e.to_string())? else {
                        // App removed concurrently by GC; skip only this app.
                        continue;
                    };
                    if config.triggers.is_empty() {
                        continue;
                    }
                    if let Err(error) = common::triggers::validate_app_config(&config) {
                        // Isolate malformed app config: never tear down other apps' triggers.
                        tracing::error!(
                            app = %app.0,
                            %error,
                            "skipping NATS triggers for app with invalid trigger configuration"
                        );
                        continue;
                    }
                    let mut nats_triggers = Vec::new();
                    for trigger in &config.triggers {
                        let Some(nats) = trigger.as_nats() else {
                            continue;
                        };
                        if store
                            .load_meta(&format!("control-trigger-paused:{}|{}", app.0, nats.id))
                            .map_err(|e| e.to_string())?
                            .as_deref()
                            == Some("true")
                        {
                            continue;
                        }
                        nats_triggers.push(nats.clone());
                    }
                    if !nats_triggers.is_empty() {
                        found.push((app, nats_triggers));
                    }
                }
                Ok(Some(found))
            })
            .await
            .map_err(|e| format!("nats trigger snapshot failed: {e}"))??;

        let Some(active_apps) = snapshot else {
            for sub in active.values_mut() {
                let _ = sub.cancel.send(true);
                sub.draining = true;
            }
            return Ok(());
        };

        let now = now_ms();
        let mut present = HashSet::new();
        for (app, triggers) in active_apps {
            for trigger in triggers {
                let key = (app.clone(), trigger.id.clone());
                present.insert(key.clone());
                if let Some(existing) = active.get_mut(&key) {
                    if existing.declaration == trigger && !existing.draining {
                        continue;
                    }
                    // Signal cancellation and wait for the old subscription task
                    // to unsubscribe & finish draining before spawning its replacement.
                    let _ = existing.cancel.send(true);
                    existing.draining = true;
                    continue;
                }
                let (cancel_tx, cancel_rx) = watch::channel(false);
                self.record(coalescer, &app, &trigger.id, "activated", 1, now);
                active.insert(
                    key.clone(),
                    ActiveSubscription {
                        declaration: trigger.clone(),
                        cancel: cancel_tx,
                        draining: false,
                    },
                );
                let runner = self.clone();
                let coalescer_clone = coalescer.clone();
                let app_clone = app.clone();
                let global_clone = global.clone();
                sub_tasks.spawn(async move {
                    if trigger.jetstream {
                        runner
                            .run_jetstream_subscription(
                                coalescer_clone,
                                app_clone,
                                trigger,
                                global_clone,
                                cancel_rx,
                            )
                            .await;
                    } else {
                        runner
                            .run_core_subscription(
                                coalescer_clone,
                                app_clone,
                                trigger,
                                global_clone,
                                cancel_rx,
                            )
                            .await;
                    }
                    key
                });
            }
        }

        for (key, sub) in active.iter_mut() {
            if !present.contains(key) && !sub.draining {
                let _ = sub.cancel.send(true);
                sub.draining = true;
            }
        }
        Ok(())
    }

    async fn run_core_subscription(
        self: Arc<Self>,
        coalescer: Arc<StatsCoalescer>,
        app: AppId,
        trigger: NatsTrigger,
        global: Arc<Semaphore>,
        mut cancel: watch::Receiver<bool>,
    ) {
        let queue_group = trigger.effective_queue_group(&app);
        let permits = Arc::new(Semaphore::new(trigger.max_concurrency as usize));
        let mut deliveries: JoinSet<()> = JoinSet::new();

        let mut retry_delay = Duration::from_millis(250);
        loop {
            if *cancel.borrow() {
                break;
            }
            let sub_fut = tokio::time::timeout(
                NATS_RPC_TIMEOUT,
                self.bus
                    .client()
                    .queue_subscribe(trigger.subject.clone(), queue_group.clone()),
            );
            let sub_result = tokio::select! {
                biased;
                _ = cancel.changed() => break,
                res = sub_fut => res,
            };
            let mut sub = match sub_result {
                Ok(Ok(sub)) => {
                    retry_delay = Duration::from_millis(250);
                    tracing::info!(
                        app = %app.0,
                        trigger = %trigger.id,
                        subject = %trigger.subject,
                        queue_group = %queue_group,
                        "NATS core trigger subscribed"
                    );
                    sub
                }
                Ok(Err(error)) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        subject = %trigger.subject,
                        %error,
                        "failed to subscribe NATS core trigger; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
                Err(_) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        subject = %trigger.subject,
                        "timed out subscribing NATS core trigger; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
            };

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.changed() => {
                        let _ = tokio::time::timeout(SHUTDOWN_RPC_TIMEOUT, sub.unsubscribe()).await;
                        drain_deliveries(&mut deliveries).await;
                        return;
                    }
                    maybe_done = deliveries.join_next(), if !deliveries.is_empty() => {
                        if let Some(Err(join_err)) = maybe_done {
                            tracing::error!(app = %app.0, trigger = %trigger.id, error = %join_err, "NATS core delivery task panicked");
                        }
                    }
                    maybe_msg = sub.next() => {
                        let Some(msg) = maybe_msg else {
                            tokio::select! {
                                _ = cancel.changed() => {
                                    drain_deliveries(&mut deliveries).await;
                                    return;
                                }
                                _ = tokio::time::sleep(retry_delay) => {}
                            }
                            retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                            break;
                        };
                        let ts = now_ms();
                        if msg.payload.len() > trigger.max_payload_bytes {
                            tracing::warn!(
                                app = %app.0,
                                trigger = %trigger.id,
                                payload_bytes = msg.payload.len(),
                                max_payload_bytes = trigger.max_payload_bytes,
                                "dropping oversized NATS trigger message"
                            );
                            self.record(&coalescer, &app, &trigger.id, "payload_too_large", 1, ts);
                            continue;
                        }
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            self.record(&coalescer, &app, &trigger.id, "skipped_concurrency", 1, ts);
                            continue;
                        };
                        let Ok(global_permit) = global.clone().try_acquire_owned() else {
                            self.record(&coalescer, &app, &trigger.id, "skipped_capacity", 1, ts);
                            continue;
                        };
                        let message_id = extract_message_id(msg.headers.as_ref())
                            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                        let content_type = extract_content_type(msg.headers.as_ref());
                        let subject = msg.subject.to_string();
                        let payload = msg.payload.to_vec();
                        let runner = self.clone();
                        let coalescer_clone = coalescer.clone();
                        let app_clone = app.clone();
                        let trigger_clone = trigger.clone();
                        let cancel_sub = cancel.clone();
                        deliveries.spawn(async move {
                            let (_permit, _global_permit) = (permit, global_permit);
                            let _ = runner
                                .deliver_nats(
                                    &coalescer_clone,
                                    &app_clone,
                                    trigger_clone,
                                    message_id,
                                    subject,
                                    payload,
                                    content_type,
                                    cancel_sub,
                                )
                                .await;
                        });
                    }
                }
            }
        }
        drain_deliveries(&mut deliveries).await;
    }

    async fn run_jetstream_subscription(
        self: Arc<Self>,
        coalescer: Arc<StatsCoalescer>,
        app: AppId,
        trigger: NatsTrigger,
        global: Arc<Semaphore>,
        mut cancel: watch::Receiver<bool>,
    ) {
        let queue_group = trigger.effective_queue_group(&app);
        let permits = Arc::new(Semaphore::new(trigger.max_concurrency as usize));
        let nak_delay = trigger.effective_nak_delay();
        let max_deliver = trigger.effective_max_deliver();
        let js = jetstream::new(self.bus.client().clone());
        let ack_wait = duration(&trigger.timeout)
            .unwrap_or_else(|_| Duration::from_secs(30))
            .saturating_add(Duration::from_secs(10));
        let progress_interval =
            (ack_wait / 3).clamp(Duration::from_secs(2), Duration::from_secs(30));
        let mut deliveries: JoinSet<()> = JoinSet::new();
        let mut retry_delay = Duration::from_millis(250);

        loop {
            if *cancel.borrow() {
                break;
            }
            let stream_name = match &trigger.stream {
                Some(name) => Ok(name.clone()),
                None => {
                    let fut = tokio::time::timeout(
                        NATS_RPC_TIMEOUT,
                        js.stream_by_subject(&trigger.subject),
                    );
                    match tokio::select! {
                        biased;
                        _ = cancel.changed() => break,
                        res = fut => res,
                    } {
                        Ok(Ok(name)) => Ok(name),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("timed out resolving JetStream stream by subject".into()),
                    }
                }
            };
            let stream_name = match stream_name {
                Ok(name) => name,
                Err(error) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        subject = %trigger.subject,
                        %error,
                        "JetStream stream for NATS trigger not ready; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
            };

            // Defense-in-depth: reject reserved platform streams even when
            // resolved dynamically via `stream_by_subject`. Park until
            // cancelled/reconfigured instead of hot-looping respawns.
            if let Err(error) = validate_jetstream_stream_name(&stream_name) {
                tracing::error!(
                    app = %app.0,
                    trigger = %trigger.id,
                    stream = %stream_name,
                    %error,
                    "refusing to attach NATS trigger to reserved platform JetStream stream"
                );
                self.record(&coalescer, &app, &trigger.id, "failure", 1, now_ms());
                let _ = cancel.changed().await;
                break;
            }

            let stream_fut = tokio::time::timeout(NATS_RPC_TIMEOUT, js.get_stream(&stream_name));
            let stream = match tokio::select! {
                biased;
                _ = cancel.changed() => break,
                res = stream_fut => res,
            } {
                Ok(Ok(s)) => s,
                Ok(Err(error)) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        stream = %stream_name,
                        %error,
                        "failed to open JetStream stream for NATS trigger; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
                Err(_) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        stream = %stream_name,
                        "timed out opening JetStream stream; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
            };

            let desired_cfg = jetstream::consumer::pull::Config {
                durable_name: Some(queue_group.clone()),
                filter_subject: trigger.subject.clone(),
                ack_policy: jetstream::consumer::AckPolicy::Explicit,
                ack_wait,
                max_deliver,
                max_ack_pending: CLUSTER_DEFAULT_MAX_ACK_PENDING,
                ..Default::default()
            };
            let consumer_fut = tokio::time::timeout(
                NATS_RPC_TIMEOUT,
                stream.get_or_create_consumer(&queue_group, desired_cfg.clone()),
            );
            let consumer = match tokio::select! {
                biased;
                _ = cancel.changed() => break,
                res = consumer_fut => res,
            } {
                Ok(Ok(c)) => c,
                Ok(Err(error)) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        stream = %stream_name,
                        consumer = %queue_group,
                        %error,
                        "failed to attach JetStream durable consumer; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
                Err(_) => {
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        stream = %stream_name,
                        consumer = %queue_group,
                        "timed out attaching JetStream durable consumer; retrying"
                    );
                    tokio::select! {
                        _ = cancel.changed() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                    continue;
                }
            };

            // Verify existing consumer configuration fail-closed: `get_or_create_consumer`
            // ignores requested config when a consumer already exists.
            let existing_cfg = consumer.cached_info().config.clone();
            let subject_matches = (existing_cfg.filter_subject == trigger.subject
                && existing_cfg.filter_subjects.is_empty())
                || (existing_cfg.filter_subject.is_empty()
                    && existing_cfg.filter_subjects.len() == 1
                    && existing_cfg.filter_subjects[0] == trigger.subject);
            if !subject_matches
                || existing_cfg.ack_policy != jetstream::consumer::AckPolicy::Explicit
            {
                tracing::error!(
                    app = %app.0,
                    trigger = %trigger.id,
                    stream = %stream_name,
                    consumer = %queue_group,
                    expected_subject = %trigger.subject,
                    actual_subject = %existing_cfg.filter_subject,
                    "existing JetStream durable consumer filter/ack_policy mismatch; refusing to consume"
                );
                self.record(&coalescer, &app, &trigger.id, "failure", 1, now_ms());
                let _ = cancel.changed().await;
                break;
            }
            if existing_cfg.ack_wait != ack_wait
                || existing_cfg.max_deliver != max_deliver
                || existing_cfg.max_ack_pending != CLUSTER_DEFAULT_MAX_ACK_PENDING
            {
                // Patch only mutable trigger-managed fields on top of the existing
                // consumer config so immutable and operator-tuned settings survive.
                let mut update_cfg = existing_cfg;
                update_cfg.ack_wait = ack_wait;
                update_cfg.max_deliver = max_deliver;
                update_cfg.max_ack_pending = CLUSTER_DEFAULT_MAX_ACK_PENDING;
                let update_fut =
                    tokio::time::timeout(NATS_RPC_TIMEOUT, stream.update_consumer(update_cfg));
                match tokio::select! {
                    biased;
                    _ = cancel.changed() => break,
                    res = update_fut => res,
                } {
                    Ok(Ok(_updated)) => {}
                    Ok(Err(error)) => {
                        tracing::warn!(
                            app = %app.0,
                            trigger = %trigger.id,
                            consumer = %queue_group,
                            %error,
                            "failed to reconcile JetStream durable consumer config; continuing with existing consumer"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            app = %app.0,
                            trigger = %trigger.id,
                            consumer = %queue_group,
                            "timed out reconciling JetStream durable consumer config"
                        );
                    }
                }
            }

            retry_delay = Duration::from_millis(250);
            tracing::info!(
                app = %app.0,
                trigger = %trigger.id,
                stream = %stream_name,
                subject = %trigger.subject,
                consumer = %queue_group,
                max_deliver,
                "NATS JetStream trigger consumer attached"
            );

            // Fair multi-node pull loop: acquire BOTH local concurrency permit
            // and global capacity permit BEFORE pulling a single message from
            // JetStream so no node prefetches or starves peer nodes.
            loop {
                let permit = loop {
                    tokio::select! {
                        biased;
                        _ = cancel.changed() => {
                            drain_deliveries(&mut deliveries).await;
                            return;
                        }
                        maybe_done = deliveries.join_next(), if !deliveries.is_empty() => {
                            if let Some(Err(join_err)) = maybe_done {
                                tracing::error!(app = %app.0, trigger = %trigger.id, error = %join_err, "JetStream delivery task panicked");
                            }
                        }
                        res = permits.clone().acquire_owned() => {
                            match res {
                                Ok(p) => break p,
                                Err(_) => {
                                    drain_deliveries(&mut deliveries).await;
                                    return;
                                }
                            }
                        }
                    }
                };

                let global_permit = loop {
                    tokio::select! {
                        biased;
                        _ = cancel.changed() => {
                            drop(permit);
                            drain_deliveries(&mut deliveries).await;
                            return;
                        }
                        maybe_done = deliveries.join_next(), if !deliveries.is_empty() => {
                            if let Some(Err(join_err)) = maybe_done {
                                tracing::error!(app = %app.0, trigger = %trigger.id, error = %join_err, "JetStream delivery task panicked");
                            }
                        }
                        res = global.clone().acquire_owned() => {
                            match res {
                                Ok(p) => break p,
                                Err(_) => {
                                    drop(permit);
                                    drain_deliveries(&mut deliveries).await;
                                    return;
                                }
                            }
                        }
                    }
                };

                let fetch_fut = consumer
                    .fetch()
                    .max_messages(1)
                    .expires(JETSTREAM_FETCH_EXPIRES)
                    .messages();
                let mut batch = tokio::select! {
                    biased;
                    _ = cancel.changed() => {
                        drop((permit, global_permit));
                        drain_deliveries(&mut deliveries).await;
                        return;
                    }
                    res = fetch_fut => match res {
                        Ok(b) => b,
                        Err(error) => {
                            drop((permit, global_permit));
                            tracing::warn!(
                                app = %app.0,
                                trigger = %trigger.id,
                                %error,
                                "JetStream trigger fetch failed; backing off before reattach"
                            );
                            tokio::select! {
                                _ = cancel.changed() => {
                                    drain_deliveries(&mut deliveries).await;
                                    return;
                                }
                                _ = tokio::time::sleep(retry_delay) => {}
                            }
                            retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                            break;
                        }
                    }
                };

                let maybe_msg = loop {
                    tokio::select! {
                        biased;
                        _ = cancel.changed() => {
                            // If a message was already dispatched by JetStream for this
                            // 1-message fetch, immediately NAK it so a healthy peer picks
                            // it up without waiting `ack_wait`.
                            if let Ok(Some(Ok(in_flight))) =
                                tokio::time::timeout(JETSTREAM_FETCH_EXPIRES, batch.next()).await
                            {
                                let _ = tokio::time::timeout(
                                    SHUTDOWN_RPC_TIMEOUT,
                                    in_flight.ack_with(AckKind::Nak(None)),
                                )
                                .await;
                            }
                            drop(batch);
                            drop((permit, global_permit));
                            drain_deliveries(&mut deliveries).await;
                            return;
                        }
                        maybe_done = deliveries.join_next(), if !deliveries.is_empty() => {
                            if let Some(Err(join_err)) = maybe_done {
                                tracing::error!(app = %app.0, trigger = %trigger.id, error = %join_err, "JetStream delivery task panicked");
                            }
                        }
                        msg = batch.next() => break msg,
                    }
                };
                drop(batch);

                let Some(msg_res) = maybe_msg else {
                    // Fetch window expired idle; release permits and loop cleanly.
                    drop((permit, global_permit));
                    continue;
                };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(error) => {
                        drop((permit, global_permit));
                        tracing::warn!(
                            app = %app.0,
                            trigger = %trigger.id,
                            %error,
                            "JetStream trigger message error; backing off before reattach"
                        );
                        tokio::select! {
                            _ = cancel.changed() => {
                                drain_deliveries(&mut deliveries).await;
                                return;
                            }
                            _ = tokio::time::sleep(retry_delay) => {}
                        }
                        retry_delay = (retry_delay * 2).min(Duration::from_secs(5));
                        break;
                    }
                };

                let ts = now_ms();
                if msg.payload.len() > trigger.max_payload_bytes {
                    drop((permit, global_permit));
                    tracing::warn!(
                        app = %app.0,
                        trigger = %trigger.id,
                        payload_bytes = msg.payload.len(),
                        max_payload_bytes = trigger.max_payload_bytes,
                        "terminating oversized JetStream trigger message"
                    );
                    let _ = tokio::time::timeout(SHUTDOWN_RPC_TIMEOUT, msg.ack_with(AckKind::Term))
                        .await;
                    self.record(&coalescer, &app, &trigger.id, "payload_too_large", 1, ts);
                    continue;
                }

                let message_id = extract_message_id(msg.headers.as_ref())
                    .or_else(|| {
                        msg.info()
                            .ok()
                            .map(|info| format!("js:{stream_name}:{}", info.stream_sequence))
                    })
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                let content_type = extract_content_type(msg.headers.as_ref());
                let subject = msg.subject.to_string();
                let payload = msg.payload.to_vec();
                let runner = self.clone();
                let coalescer_clone = coalescer.clone();
                let app_clone = app.clone();
                let trigger_clone = trigger.clone();
                let cancel_sub = cancel.clone();
                deliveries.spawn(async move {
                    let (_permit, _global_permit) = (permit, global_permit);
                    let progress_stop = Arc::new(tokio::sync::Notify::new());
                    let progress_stop_bg = progress_stop.clone();
                    let msg_for_heartbeat = msg.clone();
                    let heartbeat = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                _ = progress_stop_bg.notified() => break,
                                _ = tokio::time::sleep(progress_interval) => {
                                    let _ = msg_for_heartbeat.ack_with(AckKind::Progress).await;
                                }
                            }
                        }
                    });
                    let outcome = runner
                        .deliver_nats(
                            &coalescer_clone,
                            &app_clone,
                            trigger_clone,
                            message_id,
                            subject,
                            payload,
                            content_type,
                            cancel_sub,
                        )
                        .await;
                    progress_stop.notify_one();
                    heartbeat.abort();
                    let _ = heartbeat.await;
                    match outcome {
                        DeliveryOutcome::Success => {
                            if let Ok(Err(err)) =
                                tokio::time::timeout(SHUTDOWN_RPC_TIMEOUT, msg.ack()).await
                            {
                                tracing::warn!(
                                    app = %app_clone.0,
                                    error = %err,
                                    "failed to ack JetStream trigger message"
                                );
                            }
                        }
                        DeliveryOutcome::PermanentFailure => {
                            if let Ok(Err(err)) = tokio::time::timeout(
                                SHUTDOWN_RPC_TIMEOUT,
                                msg.ack_with(AckKind::Term),
                            )
                            .await
                            {
                                tracing::warn!(
                                    app = %app_clone.0,
                                    error = %err,
                                    "failed to term permanent 4xx JetStream trigger message"
                                );
                            }
                        }
                        DeliveryOutcome::RetryableFailure | DeliveryOutcome::Timeout => {
                            if let Ok(Err(err)) = tokio::time::timeout(
                                SHUTDOWN_RPC_TIMEOUT,
                                msg.ack_with(AckKind::Nak(Some(nak_delay))),
                            )
                            .await
                            {
                                tracing::warn!(
                                    app = %app_clone.0,
                                    error = %err,
                                    "failed to nak JetStream trigger message"
                                );
                            }
                        }
                        DeliveryOutcome::Cancelled => {
                            // Immediate redelivery to a healthy sibling node without waiting `nak_delay`.
                            if let Ok(Err(err)) = tokio::time::timeout(
                                SHUTDOWN_RPC_TIMEOUT,
                                msg.ack_with(AckKind::Nak(None)),
                            )
                            .await
                            {
                                tracing::warn!(
                                    app = %app_clone.0,
                                    error = %err,
                                    "failed to immediately nak cancelled JetStream trigger message"
                                );
                            }
                        }
                    }
                });
            }
        }
        drain_deliveries(&mut deliveries).await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_nats(
        &self,
        coalescer: &StatsCoalescer,
        app: &AppId,
        trigger: NatsTrigger,
        message_id: String,
        subject: String,
        payload: Vec<u8>,
        content_type: Option<String>,
        mut cancel: watch::Receiver<bool>,
    ) -> DeliveryOutcome {
        if *cancel.borrow() {
            return DeliveryOutcome::Cancelled;
        }
        let source_ip = std::net::Ipv4Addr::LOCALHOST.into();
        if self.rate_limiter.check_request(&app.0, source_ip).is_err() {
            self.record(coalescer, app, &trigger.id, "rate_limited", 1, now_ms());
            return DeliveryOutcome::RetryableFailure;
        }
        if let Err(error) = self.supervisor.nats_trigger_is_current(app, &trigger).await {
            tracing::warn!(%error, app = %app.0, trigger = %trigger.id, "nats trigger no longer current");
            self.record(coalescer, app, &trigger.id, "cancelled", 1, now_ms());
            return DeliveryOutcome::Cancelled;
        }
        let Some(admission) = self.circuit_breaker.admit(&app.0) else {
            self.record(coalescer, app, &trigger.id, "circuit_open", 1, now_ms());
            return DeliveryOutcome::RetryableFailure;
        };
        let addr = match self.supervisor.ensure_instance(app).await {
            Ok(addr) => addr,
            Err(error) => {
                tracing::warn!(%error, app = %app.0, trigger = %trigger.id, "nats trigger cold start failed");
                admission.complete(false);
                self.record(coalescer, app, &trigger.id, "failure", 1, now_ms());
                return DeliveryOutcome::RetryableFailure;
            }
        };
        self.record(coalescer, app, &trigger.id, "invoked", 1, now_ms());
        let deadline = duration(&trigger.timeout).expect("validated nats trigger timeout");
        let delivery = tokio::time::timeout(
            deadline,
            self.supervisor.invoke_nats_trigger(
                app,
                trigger.clone(),
                message_id,
                subject,
                payload,
                content_type,
                addr,
            ),
        );
        let result = tokio::select! {
            biased;
            _ = cancel.changed() => {
                admission.cancel_without_upstream_fault();
                self.record(coalescer, app, &trigger.id, "cancelled", 1, now_ms());
                return DeliveryOutcome::Cancelled;
            }
            result = delivery => result,
        };
        let (outcome_label, delivery_outcome, cb_success) = match result {
            Ok(Ok(status)) if (200..300).contains(&status) => {
                self.rate_limiter.record_success(&app.0, source_ip);
                ("success", DeliveryOutcome::Success, true)
            }
            Ok(Ok(status)) if (400..500).contains(&status) && status != 408 && status != 429 => {
                tracing::warn!(
                    app = %app.0,
                    trigger = %trigger.id,
                    status,
                    "nats trigger handler returned permanent 4xx rejection"
                );
                ("rejected_4xx", DeliveryOutcome::PermanentFailure, true)
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    app = %app.0,
                    trigger = %trigger.id,
                    %error,
                    "nats trigger delivery failed"
                );
                if error == "trigger execution timeout" {
                    ("timeout", DeliveryOutcome::Timeout, false)
                } else {
                    ("failure", DeliveryOutcome::RetryableFailure, false)
                }
            }
            Ok(Ok(status)) => {
                tracing::warn!(
                    app = %app.0,
                    trigger = %trigger.id,
                    status,
                    "nats trigger handler returned retryable non-2xx status"
                );
                ("failure", DeliveryOutcome::RetryableFailure, status < 500)
            }
            Err(_) => ("timeout", DeliveryOutcome::Timeout, false),
        };
        admission.complete(cb_success);
        self.record(coalescer, app, &trigger.id, outcome_label, 1, now_ms());
        delivery_outcome
    }
}

async fn drain_deliveries(deliveries: &mut JoinSet<()>) {
    while let Some(res) = deliveries.join_next().await {
        if let Err(join_err) = res {
            tracing::error!(error = %join_err, "NATS trigger delivery task panicked during drain");
        }
    }
}

fn extract_message_id(headers: Option<&async_nats::HeaderMap>) -> Option<String> {
    let val = headers?.get("Nats-Msg-Id")?.as_str().trim();
    if val.is_empty() || val.len() > 128 || !val.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(val.to_string())
}

fn extract_content_type(headers: Option<&async_nats::HeaderMap>) -> Option<String> {
    let val = headers?.get("Content-Type")?.as_str().trim();
    if val.is_empty() || val.len() > 128 || !val.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(val.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{
        triggers::Trigger,
        types::{AppConfig, FuelQuota, MemoryPages},
    };
    use std::path::{Path, PathBuf};

    fn find_p3_probe_wasm() -> PathBuf {
        let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "../../target".into());
        let p3_path = Path::new(&target).join("wasm32-wasip3/debug/http_p3_probe.wasm");
        if p3_path.exists() {
            return p3_path;
        }
        Path::new(&target).join("wasm32-wasip2/debug/http_p3_probe.wasm")
    }

    fn make_node_supervisor(
        dir: &Path,
        node_id: &str,
        bind_ip: std::net::Ipv4Addr,
        app_config: &AppConfig,
        artifact: &[u8],
    ) -> (Arc<Supervisor>, Arc<Metrics>) {
        let store = storage::Store::open(&dir.join(format!("{node_id}.redb"))).unwrap();
        store.save_config(app_config).unwrap();
        store.store_artifact(&app_config.id, artifact).unwrap();
        let listener = std::net::TcpListener::bind((bind_ip, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let runtime = runtime::WasmRuntime::new().unwrap();
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move { while event_rx.recv().await.is_some() {} });
        let supervisor = Supervisor::new(
            store,
            node_id.to_string(),
            runtime,
            Arc::new(crate::port_alloc::PortAllocator::new(
                std::net::IpAddr::V4(bind_ip),
                port,
                port.saturating_add(4),
            )),
            Arc::new(proxy::upstream::UpstreamRegistry::default()),
            Arc::new(proxy::router::HostRouter::default()),
            Arc::new(crate::network::LocalServiceRegistry::default()),
            common::INTERNAL_GATEWAY_PORT,
            4 * 1024 * 1024 * 1024,
            Arc::new(|_, _| Vec::new()),
            event_tx,
            None,
        );
        let metrics = Arc::new(Metrics::new());
        (supervisor, metrics)
    }

    /// Requires a running NATS server with JetStream (`WCP_TEST_NATS_URL`, default
    /// `nats://127.0.0.1:4222`) and `cargo build --target wasm32-wasip2 -p http-p3-probe`.
    #[tokio::test]
    #[ignore = "requires live NATS server with JetStream and built http-p3-probe"]
    async fn nats_triggers_core_queue_group_single_delivery_and_jetstream_ack_nak() {
        let nats_url = std::env::var("WCP_TEST_NATS_URL")
            .unwrap_or_else(|_| "nats://127.0.0.1:4222".to_string());
        let bus_a = NatsBus::connect(&nats_url)
            .await
            .expect("connect NATS bus A");
        let bus_b = NatsBus::connect(&nats_url)
            .await
            .expect("connect NATS bus B");
        let wasm = std::fs::read(find_p3_probe_wasm()).expect("read http_p3_probe.wasm");
        let artifact = runtime::WasmRuntime::new().unwrap().compile(&wasm).unwrap();

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let core_subject = format!("app.product.app-api.core-{suffix}");
        let js_subject = format!("app.product.app-api.js-{suffix}");
        let js_stream_name = format!("APP_TRIG_{}", suffix[..8].to_uppercase());
        let core_qg = format!("qg-core-{}", &suffix[..8]);
        let js_qg = format!("qg-js-{}", &suffix[..8]);

        // Create JetStream stream for the JetStream trigger test.
        let js = jetstream::new(bus_a.client().clone());
        let js_stream = js
            .create_stream(jetstream::stream::Config {
                name: js_stream_name.clone(),
                subjects: vec![js_subject.clone()],
                ..Default::default()
            })
            .await
            .expect("create JetStream stream");

        let app_id = AppId::new_namespaced("product", "app-api", "v1");
        let mut config = AppConfig::default_for(app_id.clone());
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        config.triggers.push(Trigger::Nats(NatsTrigger {
            id: "nats-echo".into(),
            subject: core_subject.clone(),
            queue_group: Some(core_qg.clone()),
            route: "/_platform/triggers/nats-echo".into(),
            method: "POST".into(),
            // >= burst size (6) so random Core NATS queue-group skew to one
            // node never legitimately trips `skipped_concurrency` in this test.
            max_concurrency: 8,
            timeout: "10s".into(),
            max_payload_bytes: 65_536,
            jetstream: false,
            stream: None,
            nak_delay_ms: None,
            max_deliver: None,
        }));

        let dir = tempfile::tempdir().unwrap();
        let (sup_a, metrics_a) = make_node_supervisor(
            dir.path(),
            "node-a",
            std::net::Ipv4Addr::new(127, 0, 0, 22),
            &config,
            &artifact,
        );
        let (sup_b, metrics_b) = make_node_supervisor(
            dir.path(),
            "node-b",
            std::net::Ipv4Addr::new(127, 0, 0, 23),
            &config,
            &artifact,
        );

        let runner_a = Arc::new(NatsTriggerRunner {
            supervisor: sup_a.clone(),
            bus: bus_a.clone(),
            metrics: metrics_a.clone(),
            rate_limiter: Arc::new(RateLimiter::new(Default::default())),
            circuit_breaker: Arc::new(CircuitBreakerManager::new()),
        });
        let runner_b = Arc::new(NatsTriggerRunner {
            supervisor: sup_b.clone(),
            bus: bus_b.clone(),
            metrics: metrics_b.clone(),
            rate_limiter: Arc::new(RateLimiter::new(Default::default())),
            circuit_breaker: Arc::new(CircuitBreakerManager::new()),
        });

        let (stop_tx, stop_rx) = watch::channel(false);
        let task_a = tokio::spawn(runner_a.run(stop_rx.clone()));
        let task_b = tokio::spawn(runner_b.run(stop_rx));

        // Wait until both runners activate their core queue subscription.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while metrics_a
            .nats_trigger_events_total
            .with_label_values(&["activated"])
            .get()
            < 1
            || metrics_b
                .nats_trigger_events_total
                .with_label_values(&["activated"])
                .get()
                < 1
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "runners did not activate NATS trigger"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Allow queue_subscribe RPCs to settle on the NATS server.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Publish 6 messages to the shared queue_group subject.
        let start = tokio::time::Instant::now();
        for i in 0..6 {
            let mut headers = async_nats::HeaderMap::new();
            headers.insert("Nats-Msg-Id", format!("core-msg-{i}").as_str());
            headers.insert("Content-Type", "application/json");
            bus_a
                .client()
                .publish_with_headers(
                    core_subject.clone(),
                    headers,
                    format!(r#"{{"seq":{i}}}"#).into(),
                )
                .await
                .unwrap();
        }
        bus_a.client().flush().await.unwrap();

        // Wait until total successes across node-a + node-b reaches 6.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let a_ok = metrics_a
                .nats_trigger_events_total
                .with_label_values(&["success"])
                .get();
            let b_ok = metrics_b
                .nats_trigger_events_total
                .with_label_values(&["success"])
                .get();
            if a_ok + b_ok == 6 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected 6 total deliveries across queue_group, got a={a_ok} b={b_ok}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Ensure no duplicate delivery arrives after settling.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let a_ok = metrics_a
            .nats_trigger_events_total
            .with_label_values(&["success"])
            .get();
        let b_ok = metrics_b
            .nats_trigger_events_total
            .with_label_values(&["success"])
            .get();
        assert_eq!(
            a_ok + b_ok,
            6,
            "multi-node queue_group must process each message exactly once"
        );
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "NATS wakeup should be fast"
        );

        // Verify Supervisor::stop_schedules() drains NatsTriggerRunner cleanly.
        sup_a.stop_schedules().await;
        sup_b.stop_schedules().await;
        let _ = stop_tx.send(true);
        let _ = task_a.await;
        let _ = task_b.await;
        sup_a.shutdown_all(Duration::from_secs(5)).await;
        sup_b.shutdown_all(Duration::from_secs(5)).await;

        // 2. JetStream mode:
        //    - 200 -> ACK once
        //    - 400 -> Term once (no redelivery)
        //    - 500 -> NAK with backoff and redelivered up to max_deliver=3
        let mut js_config = AppConfig::default_for(app_id.clone());
        js_config.fuel_quota = FuelQuota(2_000_000_000);
        js_config.memory_limit = MemoryPages(2048);
        js_config.triggers.push(Trigger::Nats(NatsTrigger {
            id: "nats-echo".into(),
            subject: js_subject.clone(),
            queue_group: Some(js_qg.clone()),
            route: "/_platform/triggers/nats-echo".into(),
            method: "POST".into(),
            max_concurrency: 2,
            timeout: "10s".into(),
            max_payload_bytes: 65_536,
            jetstream: true,
            stream: Some(js_stream_name.clone()),
            nak_delay_ms: Some(150),
            max_deliver: Some(3),
        }));
        let (sup_js, metrics_js) = make_node_supervisor(
            dir.path(),
            "node-js",
            std::net::Ipv4Addr::new(127, 0, 0, 24),
            &js_config,
            &artifact,
        );
        let runner_js = Arc::new(NatsTriggerRunner {
            supervisor: sup_js.clone(),
            bus: bus_a.clone(),
            metrics: metrics_js.clone(),
            rate_limiter: Arc::new(RateLimiter::new(Default::default())),
            circuit_breaker: Arc::new(CircuitBreakerManager::new()),
        });
        let (stop_js_tx, stop_js_rx) = watch::channel(false);
        let task_js = tokio::spawn(runner_js.run(stop_js_rx));

        // Publish one 200-OK, one 400-Term, and one 500-Nak message into JetStream.
        js.publish(js_subject.clone(), r#"{"ok":true}"#.into())
            .await
            .unwrap()
            .await
            .unwrap();
        js.publish(js_subject.clone(), "bad-400".into())
            .await
            .unwrap()
            .await
            .unwrap();
        js.publish(js_subject.clone(), "fail-500".into())
            .await
            .unwrap()
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while metrics_js
            .nats_trigger_events_total
            .with_label_values(&["success"])
            .get()
            < 1
            || metrics_js
                .nats_trigger_events_total
                .with_label_values(&["rejected_4xx"])
                .get()
                < 1
            || metrics_js
                .nats_trigger_events_total
                .with_label_values(&["failure"])
                .get()
                < 3
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "JetStream runner should ACK 200, Term 400, and NAK/redeliver 500 up to max_deliver=3 (success={}, rejected_4xx={}, failure={})",
                metrics_js
                    .nats_trigger_events_total
                    .with_label_values(&["success"])
                    .get(),
                metrics_js
                    .nats_trigger_events_total
                    .with_label_values(&["rejected_4xx"])
                    .get(),
                metrics_js
                    .nats_trigger_events_total
                    .with_label_values(&["failure"])
                    .get(),
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Verify 400 was terminated (never redelivered) and 500 stopped at max_deliver=3.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            metrics_js
                .nats_trigger_events_total
                .with_label_values(&["rejected_4xx"])
                .get(),
            1,
            "permanent 4xx must be terminated on first attempt"
        );
        assert_eq!(
            metrics_js
                .nats_trigger_events_total
                .with_label_values(&["failure"])
                .get(),
            3,
            "500 must stop redelivering after max_deliver=3"
        );

        let _ = stop_js_tx.send(true);
        let _ = task_js.await;
        sup_js.shutdown_all(Duration::from_secs(5)).await;
        let _ = js
            .delete_stream(js_stream.cached_info().config.name.clone())
            .await;
    }
}
