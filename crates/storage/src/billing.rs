use crate::tables::BILLING;
use crate::Store;
use common::billing::BillingRecord;
use common::error::PlatformError;
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

use std::collections::{BTreeMap, BTreeSet};

const EXPORT_CHECKPOINTS: &str = "billing_export_checkpoints_v1";
const EXPORT_WATERMARK: &str = "billing_export_watermark";

impl Store {
    /// Bounded source scan under one read transaction. Refuse a larger source
    /// instead of returning incomplete usage/cost totals as complete.
    pub fn scoped_billing_window(
        &self,
        apps: &std::collections::BTreeSet<String>,
        start: u64,
        end: u64,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;
        if table.len().map_err(PlatformError::storage_source)? > 4096 {
            return Err(PlatformError::ConfigValidation(
                "billing source exceeds bounded scan budget".into(),
            ));
        }
        let mut out = Vec::new();
        for row in table.iter().map_err(PlatformError::storage_source)? {
            let (_, raw) = row.map_err(PlatformError::storage_source)?;
            let record: BillingRecord =
                serde_json::from_str(raw.value()).map_err(PlatformError::storage_source)?;
            if apps.contains(&record.app_id)
                && record.timestamp_ms >= start
                && record.timestamp_ms < end
            {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn parse_billing_key(key: &str) -> Option<(&str, u64)> {
        let (node_id, seq_str) = key.rsplit_once(':')?;
        let seq = seq_str.parse::<u64>().ok()?;
        Some((node_id, seq))
    }

    pub fn write_billing_record(&self, record: &BillingRecord) -> Result<(), PlatformError> {
        let key = format!("{}:{}", record.node_id, record.seq);
        let json = serde_json::to_string(record).map_err(PlatformError::storage_source)?;

        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(BILLING)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(key.as_str(), json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Persist a batch of billing records atomically in a single write transaction.
    pub fn write_billing_records_batch(
        &self,
        records: &[BillingRecord],
    ) -> Result<(), PlatformError> {
        if records.is_empty() {
            return Ok(());
        }
        let serialized: Vec<(String, String)> = records
            .iter()
            .map(|record| {
                let key = format!("{}:{}", record.node_id, record.seq);
                let json = serde_json::to_string(record).map_err(PlatformError::storage_source)?;
                Ok((key, json))
            })
            .collect::<Result<_, PlatformError>>()?;

        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(BILLING)
                .map_err(PlatformError::storage_source)?;
            for (key, json) in &serialized {
                table
                    .insert(key.as_str(), json.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Persist a batch of billing records AND update the node's billing cursor
    /// in a single atomic redb write transaction so crashes can never leave the
    /// cursor behind committed records (which would reuse sequence numbers and
    /// corrupt the hash chain).
    pub fn write_billing_records_batch_with_cursor(
        &self,
        records: &[BillingRecord],
        cursor_key: &str,
        cursor_json: &str,
    ) -> Result<(), PlatformError> {
        if records.is_empty() {
            return Ok(());
        }
        let serialized: Vec<(String, String)> = records
            .iter()
            .map(|record| {
                let key = format!("{}:{}", record.node_id, record.seq);
                let json = serde_json::to_string(record).map_err(PlatformError::storage_source)?;
                Ok((key, json))
            })
            .collect::<Result<_, PlatformError>>()?;

        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(BILLING)
                .map_err(PlatformError::storage_source)?;
            for (key, json) in &serialized {
                table
                    .insert(key.as_str(), json.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
            let mut meta = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            meta.insert(cursor_key, cursor_json)
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Prune already-exported billing records while retaining the newest
    /// `keep_recent_per_node` records per node so `BILLING` stays bounded.
    pub fn prune_exported_billing_records(
        &self,
        keep_recent_per_node: usize,
    ) -> Result<u64, PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        let mut deleted = 0u64;
        {
            let meta = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            let checkpoints: BTreeMap<String, u64> = match meta
                .get(EXPORT_CHECKPOINTS)
                .map_err(PlatformError::storage_source)?
            {
                Some(raw) => {
                    serde_json::from_str(raw.value()).map_err(PlatformError::storage_source)?
                }
                None => return Ok(0),
            };
            drop(meta);
            if checkpoints.is_empty() {
                return Ok(0);
            }
            let mut table = tx
                .open_table(BILLING)
                .map_err(PlatformError::storage_source)?;
            let mut per_node: BTreeMap<String, Vec<(u64, String)>> = BTreeMap::new();
            for entry in table.iter().map_err(PlatformError::storage_source)? {
                let (k, _) = entry.map_err(PlatformError::storage_source)?;
                if let Some((node_id, seq)) = Self::parse_billing_key(k.value()) {
                    per_node
                        .entry(node_id.to_string())
                        .or_default()
                        .push((seq, k.value().to_string()));
                }
            }
            for (node_id, mut entries) in per_node {
                let Some(&exported_seq) = checkpoints.get(&node_id) else {
                    continue;
                };
                entries.sort_by_key(|(seq, _)| *seq);
                let removable_end = entries.len().saturating_sub(keep_recent_per_node);
                for (seq, key) in &entries[..removable_end] {
                    if *seq <= exported_seq {
                        table
                            .remove(key.as_str())
                            .map_err(PlatformError::storage_source)?;
                        deleted += 1;
                    }
                }
            }
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(deleted)
    }

    pub fn get_billing_sequence(&self) -> Result<u64, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut max_seq = 0u64;
        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (k, _) = entry.map_err(PlatformError::storage_source)?;
            let key_str = k.value();
            if let Some((_, seq)) = Self::parse_billing_key(key_str) {
                max_seq = max_seq.max(seq);
            }
        }
        Ok(max_seq)
    }

    pub fn get_billing_sequence_for_node(&self, node_id: &str) -> Result<u64, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut max_seq = 0u64;
        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (k, _) = entry.map_err(PlatformError::storage_source)?;
            let key_str = k.value();
            if let Some((record_node_id, seq)) = Self::parse_billing_key(key_str) {
                if record_node_id == node_id {
                    max_seq = max_seq.max(seq);
                }
            }
        }

        Ok(max_seq)
    }

    pub fn get_last_billing_hash(&self) -> Result<String, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut last_record: Option<BillingRecord> = None;
        let mut max_seq = 0u64;

        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (_, v) = entry.map_err(PlatformError::storage_source)?;
            let record: BillingRecord =
                serde_json::from_str(v.value()).map_err(PlatformError::storage_source)?;

            if record.seq > max_seq {
                max_seq = record.seq;
                last_record = Some(record);
            }
        }

        Ok(last_record.map(|r| r.record_hash).unwrap_or_default())
    }

    pub fn get_last_billing_hash_for_node(&self, node_id: &str) -> Result<String, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut last_record: Option<BillingRecord> = None;
        let mut max_seq = 0u64;

        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (_, v) = entry.map_err(PlatformError::storage_source)?;
            let record: BillingRecord =
                serde_json::from_str(v.value()).map_err(PlatformError::storage_source)?;

            if record.node_id == node_id && record.seq > max_seq {
                max_seq = record.seq;
                last_record = Some(record);
            }
        }

        Ok(last_record.map(|r| r.record_hash).unwrap_or_default())
    }

    pub fn get_billing_records_for_node(
        &self,
        node_id: &str,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut records = Vec::new();
        let prefix = format!("{node_id}:");
        let end = format!("{node_id};");
        for entry in table
            .range(prefix.as_str()..end.as_str())
            .map_err(PlatformError::storage_source)?
        {
            let (key, value) = entry.map_err(PlatformError::storage_source)?;
            if Self::parse_billing_key(key.value()).is_some_and(|(owner, _)| owner == node_id) {
                records.push(
                    serde_json::from_str(value.value()).map_err(PlatformError::storage_source)?,
                );
            }
        }

        Ok(records)
    }

    pub fn get_all_billing_records(&self) -> Result<Vec<BillingRecord>, PlatformError> {
        self.billing_records_matching(|_| true)
    }

    fn billing_records_matching(
        &self,
        matches: impl Fn(&BillingRecord) -> bool,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;

        let mut records = Vec::new();

        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (_, v) = entry.map_err(PlatformError::storage_source)?;
            let record: BillingRecord =
                serde_json::from_str(v.value()).map_err(PlatformError::storage_source)?;
            if matches(&record) {
                records.push(record);
            }
        }

        Ok(records)
    }

    pub fn read_unexported_billing_records(
        &self,
        limit: usize,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (tx, checkpoints) = loop {
            let tx = self
                .db
                .begin_read()
                .map_err(PlatformError::storage_source)?;
            let meta = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            if let Some(raw) = meta
                .get(EXPORT_CHECKPOINTS)
                .map_err(PlatformError::storage_source)?
            {
                let checkpoints: BTreeMap<String, u64> =
                    serde_json::from_str(raw.value()).map_err(PlatformError::storage_source)?;
                break (tx, checkpoints);
            }
            drop(meta);
            drop(tx);
            self.initialize_billing_checkpoints()?;
        };
        let table = tx
            .open_table(BILLING)
            .map_err(PlatformError::storage_source)?;
        // Decimal sequence suffixes have variable width in existing databases.
        // Keep only the earliest page of keys, and decode only its records.
        let mut page: BTreeSet<(u64, String)> = BTreeSet::new();
        for row in table.iter().map_err(PlatformError::storage_source)? {
            let (key, _) = row.map_err(PlatformError::storage_source)?;
            let (node, seq) = Self::parse_billing_key(key.value())
                .ok_or_else(|| PlatformError::storage("invalid billing record key"))?;
            if checkpoints.get(node).is_some_and(|last| seq <= *last) {
                continue;
            }
            if page.len() == limit {
                if page
                    .last()
                    .is_some_and(|(last, owner)| (seq, node) >= (*last, owner.as_str()))
                {
                    continue;
                }
                page.pop_last();
            }
            page.insert((seq, node.to_owned()));
        }
        page.into_iter()
            .map(|(seq, node)| {
                let key = format!("{node}:{seq}");
                let value = table
                    .get(key.as_str())
                    .map_err(PlatformError::storage_source)?
                    .ok_or_else(|| {
                        PlatformError::storage("billing record missing from read snapshot")
                    })?;
                let record: BillingRecord =
                    serde_json::from_str(value.value()).map_err(PlatformError::storage_source)?;
                if record.seq != seq || record.node_id != node {
                    return Err(PlatformError::storage(
                        "billing record identity differs from its key",
                    ));
                }
                Ok(record)
            })
            .collect()
    }

    fn initialize_billing_checkpoints(&self) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut meta = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            if meta
                .get(EXPORT_CHECKPOINTS)
                .map_err(PlatformError::storage_source)?
                .is_some()
            {
                return Ok(());
            }
            let mut checkpoints: BTreeMap<String, u64> = BTreeMap::new();
            if let Some(value) = meta
                .get(EXPORT_WATERMARK)
                .map_err(PlatformError::storage_source)?
            {
                let legacy = value
                    .value()
                    .parse::<u64>()
                    .map_err(PlatformError::storage_source)?;
                let table = tx
                    .open_table(BILLING)
                    .map_err(PlatformError::storage_source)?;
                for row in table.iter().map_err(PlatformError::storage_source)? {
                    let (key, _) = row.map_err(PlatformError::storage_source)?;
                    let (node, seq) = Self::parse_billing_key(key.value())
                        .ok_or_else(|| PlatformError::storage("invalid billing record key"))?;
                    if seq <= legacy {
                        let last = checkpoints.entry(node.to_owned()).or_default();
                        *last = (*last).max(seq);
                    }
                }
            }
            let json =
                serde_json::to_string(&checkpoints).map_err(PlatformError::storage_source)?;
            meta.insert(EXPORT_CHECKPOINTS, json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Acknowledge a successfully delivered page returned by read_unexported_billing_records.
    pub fn acknowledge_billing_export(
        &self,
        records: &[BillingRecord],
    ) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut meta = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            let mut checkpoints: BTreeMap<String, u64> = serde_json::from_str(
                meta.get(EXPORT_CHECKPOINTS)
                    .map_err(PlatformError::storage_source)?
                    .ok_or_else(|| PlatformError::storage("billing export checkpoints missing"))?
                    .value(),
            )
            .map_err(PlatformError::storage_source)?;
            for record in records {
                let last = checkpoints.entry(record.node_id.clone()).or_default();
                *last = (*last).max(record.seq);
            }
            let json =
                serde_json::to_string(&checkpoints).map_err(PlatformError::storage_source)?;
            meta.insert(EXPORT_CHECKPOINTS, json.as_str())
                .map_err(PlatformError::storage_source)?;
            let previous = meta
                .get(EXPORT_WATERMARK)
                .map_err(PlatformError::storage_source)?
                .map(|v| v.value().parse::<u64>())
                .transpose()
                .map_err(PlatformError::storage_source)?
                .unwrap_or(0);
            let watermark = checkpoints
                .values()
                .copied()
                .max()
                .unwrap_or(0)
                .max(previous);
            meta.insert(EXPORT_WATERMARK, watermark.to_string().as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    pub fn get_billing_export_watermark(&self) -> Result<u64, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(crate::tables::SCHEMA_META)
            .map_err(PlatformError::storage_source)?;
        let watermark = table
            .get(EXPORT_WATERMARK)
            .map_err(PlatformError::storage_source)?
            .map(|v| v.value().parse::<u64>())
            .transpose()
            .map_err(PlatformError::storage_source)?
            .unwrap_or(0);
        Ok(watermark)
    }

    /// Explicitly reset the legacy global export position.
    pub fn set_billing_export_watermark(&self, seq: u64) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(crate::tables::SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            table
                .remove(EXPORT_CHECKPOINTS)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(EXPORT_WATERMARK, seq.to_string().as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    pub fn read_billing_records_for_tenant(
        &self,
        tenant_id: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        self.billing_records_matching(|r| {
            r.tenant_id == tenant_id && r.timestamp_ms >= start_ms && r.timestamp_ms < end_ms
        })
    }

    pub fn read_billing_records_for_app(
        &self,
        app_id: &str,
    ) -> Result<Vec<BillingRecord>, PlatformError> {
        self.billing_records_matching(|r| r.app_id == app_id)
    }

    pub fn read_all_billing_records(&self) -> Result<Vec<BillingRecord>, PlatformError> {
        self.get_all_billing_records()
    }
}
