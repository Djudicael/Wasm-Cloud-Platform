//! Durable high-water marks, not a work queue. Missed ticks are never replayed.
use crate::{tables::SCHEMA_META, Store};
use common::{error::PlatformError, triggers::ScheduleTrigger, types::AppId};
use redb::ReadableTable;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Cursor {
    declaration: ScheduleTrigger,
    bucket: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TriggerTick {
    pub scheduled_at_ms: u64,
    pub missed: u64,
}

pub fn cursor_key(node: &str, app: &AppId, id: &str) -> String {
    format!(
        "schedule_cursor:{}",
        serde_json::to_string(&(node, &app.0, id)).expect("string tuple serializes")
    )
}
pub fn stats_key(node: &str, app: &AppId, id: &str) -> String {
    format!(
        "schedule-stats:{}",
        serde_json::to_string(&(node, &app.0, id)).expect("string tuple serializes")
    )
}

impl Store {
    pub fn record_trigger_outcome(
        &self,
        node: &str,
        app: &AppId,
        id: &str,
        outcome: &str,
        count: u64,
        scheduled_at_ms: u64,
    ) -> Result<(), PlatformError> {
        let key = stats_key(node, app, id);
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            let mut value:serde_json::Value=table.get(key.as_str()).map_err(PlatformError::storage_source)?.map(|v|serde_json::from_str(v.value())).transpose().map_err(PlatformError::storage_source)?.unwrap_or_else(||serde_json::json!({"node":node,"app":app.0,"trigger":id,"counts":{},"lastFireAtMs":null,"lastCompletedAtMs":null}));
            let n = value["counts"][outcome]
                .as_u64()
                .unwrap_or(0)
                .checked_add(count)
                .ok_or_else(|| PlatformError::storage("trigger counter exhausted"))?;
            value["counts"][outcome] = serde_json::json!(n);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(PlatformError::storage_source)?
                .as_millis() as u64;
            value["lastEventAtMs"] = serde_json::json!(now);
            value["lastOutcome"] = serde_json::json!(outcome);
            if outcome == "invoked" {
                value["lastFireAtMs"] = serde_json::json!(scheduled_at_ms);
            }
            if matches!(outcome, "success" | "failure" | "timeout" | "cancelled") {
                value["lastCompletedAtMs"] = serde_json::json!(now);
            }
            table
                .insert(key.as_str(), value.to_string().as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Persist a batch of coalesced trigger outcome increments in a single
    /// redb write transaction to avoid per-message write amplification.
    pub fn record_trigger_outcomes_batch(
        &self,
        node: &str,
        updates: &[(&AppId, &str, &str, u64, u64)],
    ) -> Result<(), PlatformError> {
        if updates.is_empty() {
            return Ok(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(PlatformError::storage_source)?
            .as_millis() as u64;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            for (app, id, outcome, count, event_ts_ms) in updates {
                let key = stats_key(node, app, id);
                let mut value: serde_json::Value = table
                    .get(key.as_str())
                    .map_err(PlatformError::storage_source)?
                    .map(|v| serde_json::from_str(v.value()))
                    .transpose()
                    .map_err(PlatformError::storage_source)?
                    .unwrap_or_else(|| {
                        serde_json::json!({
                            "node": node,
                            "app": app.0,
                            "trigger": id,
                            "counts": {},
                            "lastFireAtMs": null,
                            "lastCompletedAtMs": null
                        })
                    });
                let n = value["counts"][*outcome]
                    .as_u64()
                    .unwrap_or(0)
                    .checked_add(*count)
                    .ok_or_else(|| PlatformError::storage("trigger counter exhausted"))?;
                value["counts"][*outcome] = serde_json::json!(n);
                let prev_event = value["lastEventAtMs"].as_u64().unwrap_or(0);
                value["lastEventAtMs"] = serde_json::json!(prev_event.max(*event_ts_ms).max(now));
                value["lastOutcome"] = serde_json::json!(outcome);
                if *outcome == "invoked" {
                    let prev_fire = value["lastFireAtMs"].as_u64().unwrap_or(0);
                    value["lastFireAtMs"] = serde_json::json!(prev_fire.max(*event_ts_ms));
                }
                if matches!(
                    *outcome,
                    "success" | "failure" | "rejected_4xx" | "timeout" | "cancelled"
                ) {
                    let prev_completed = value["lastCompletedAtMs"].as_u64().unwrap_or(0);
                    value["lastCompletedAtMs"] =
                        serde_json::json!(prev_completed.max(*event_ts_ms));
                }
                table
                    .insert(key.as_str(), value.to_string().as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }
        tx.commit().map_err(PlatformError::storage_source)
    }
    /// Commit before dispatch: a crash can lose a tick but cannot replay a bucket.
    pub fn advance_trigger_cursor(
        &self,
        node: &str,
        app: &AppId,
        declaration: &ScheduleTrigger,
        now_ms: u64,
    ) -> Result<Option<TriggerTick>, PlatformError> {
        common::triggers::validate(&[common::triggers::Trigger::Schedule(declaration.clone())])
            .map_err(PlatformError::ConfigValidation)?;
        let interval = common::triggers::duration(&declaration.every)
            .map_err(PlatformError::ConfigValidation)?
            .as_millis() as u64;
        let bucket = now_ms / interval;
        let key = cursor_key(node, app, &declaration.id);
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        let tick;
        {
            let mut table = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            let previous: Option<Cursor> = table
                .get(key.as_str())
                .map_err(PlatformError::storage_source)?
                .map(|v| serde_json::from_str(v.value()))
                .transpose()
                .map_err(PlatformError::storage_source)?;
            tick = match previous {
                Some(old) if old.declaration == *declaration => {
                    if bucket <= old.bucket {
                        return Ok(None);
                    }
                    Some(TriggerTick {
                        scheduled_at_ms: bucket * interval,
                        missed: bucket - old.bucket - 1,
                    })
                }
                _ => None, // New/changed schedules start at the next boundary.
            };
            let value = serde_json::to_string(&Cursor {
                declaration: declaration.clone(),
                bucket,
            })
            .map_err(PlatformError::storage_source)?;
            table
                .insert(key.as_str(), value.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(tick)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_skips_backlog_and_clock_rollback_does_not_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.redb");
        let app = AppId::new("scheduled", "v1");
        let s = ScheduleTrigger {
            id: "tick".into(),
            every: "1s".into(),
            route: "/_platform/triggers/tick".into(),
            method: "POST".into(),
            max_concurrency: 1,
            timeout: "1s".into(),
        };
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(
                store.advance_trigger_cursor("n1", &app, &s, 1_500).unwrap(),
                None
            );
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.advance_trigger_cursor("n1", &app, &s, 5_100).unwrap(),
            Some(TriggerTick {
                scheduled_at_ms: 5_000,
                missed: 3
            })
        );
        for now in [5_999, 2_000] {
            assert_eq!(
                store.advance_trigger_cursor("n1", &app, &s, now).unwrap(),
                None
            );
        }
        assert_eq!(
            store.advance_trigger_cursor("n2", &app, &s, 5_100).unwrap(),
            None
        );
        assert_eq!(
            store
                .advance_trigger_cursor("n1", &app, &s, 6_100)
                .unwrap()
                .unwrap()
                .missed,
            0
        );
        store.mark_undeployed(&app.0).unwrap();
        let tx = store.db.begin_write().unwrap();
        tx.open_table(SCHEMA_META)
            .unwrap()
            .insert(format!("_undeploy:{}", app.0).as_str(), "1")
            .unwrap();
        tx.commit().unwrap();
        assert_eq!(store.gc_undeployed_apps(0).unwrap(), 1);
        assert_eq!(
            store.advance_trigger_cursor("n1", &app, &s, 8_100).unwrap(),
            None
        );
    }
}
