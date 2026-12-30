use crate::{tables::ROUTES, Store};
use common::{error::PlatformError, types::Route};
use redb::{ReadableDatabase, ReadableTable};
use std::collections::HashMap;

/// Normalize a route hostname (trimmed, lowercase ASCII).
pub fn normalize_route_host(host: &str) -> String {
    host.trim().to_ascii_lowercase()
}

/// Normalize a route path prefix to a canonical leading-slash, no-trailing-slash
/// form (except `"/"` itself), matching `proxy::gateway::path::canonical_prefix`.
pub fn normalize_route_path_prefix(path_prefix: &str) -> String {
    let trimmed = path_prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let without_trailing = with_leading.trim_end_matches('/');
    if without_trailing.is_empty() {
        "/".to_string()
    } else {
        without_trailing.to_string()
    }
}

/// Canonical composite storage key for a `(host, path_prefix)` route entry.
///
/// DNS hostnames never contain `|`, so `{host}|{normalized_prefix}` never
/// collides with legacy bare-`{host}` keys stored by earlier versions.
pub fn route_storage_key(host: &str, path_prefix: &str) -> String {
    format!(
        "{}|{}",
        normalize_route_host(host),
        normalize_route_path_prefix(path_prefix)
    )
}

fn route_matches_host(route: &Route, normalized_host: &str) -> bool {
    normalize_route_host(&route.host) == normalized_host
}

fn route_matches_host_and_prefix(
    route: &Route,
    normalized_host: &str,
    normalized_prefix: &str,
) -> bool {
    route_matches_host(route, normalized_host)
        && normalize_route_path_prefix(&route.path_prefix) == normalized_prefix
}

/// Find any legacy bare-host key matching `(normalized_host, normalized_prefix)`
/// in the `ROUTES` table.
fn find_legacy_key_for_prefix(
    table: &impl ReadableTable<&'static str, &'static str>,
    normalized_host: &str,
    normalized_prefix: &str,
) -> Result<Option<(String, Route)>, PlatformError> {
    if let Some(raw) = table
        .get(normalized_host)
        .map_err(PlatformError::storage_source)?
    {
        if let Ok(prev) = serde_json::from_str::<Route>(raw.value()) {
            if route_matches_host_and_prefix(&prev, normalized_host, normalized_prefix) {
                return Ok(Some((normalized_host.to_string(), prev)));
            }
        }
    }
    // Also handle mixed-case legacy keys if any exist on disk.
    for entry in table.iter().map_err(PlatformError::storage_source)? {
        let (k, v) = entry.map_err(PlatformError::storage_source)?;
        let key = k.value();
        if key.contains('|') {
            continue;
        }
        if let Ok(prev) = serde_json::from_str::<Route>(v.value()) {
            if route_matches_host_and_prefix(&prev, normalized_host, normalized_prefix) {
                return Ok(Some((key.to_string(), prev)));
            }
        }
    }
    Ok(None)
}

impl Store {
    pub fn save_route(&self, route: &Route) -> Result<(), PlatformError> {
        let normalized_host = normalize_route_host(&route.host);
        let normalized_prefix = normalize_route_path_prefix(&route.path_prefix);
        let composite_key = format!("{normalized_host}|{normalized_prefix}");
        let json = serde_json::to_string(route).map_err(PlatformError::storage_source)?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ROUTES)
                .map_err(PlatformError::storage_source)?;
            if let Some((legacy_key, _)) =
                find_legacy_key_for_prefix(&table, &normalized_host, &normalized_prefix)?
            {
                table
                    .remove(legacy_key.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
            table
                .insert(composite_key.as_str(), json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Delete a specific `(host, path_prefix)` route without affecting other
    /// prefixes registered on the same host. Returns the deleted route if found.
    pub fn delete_route_prefix(
        &self,
        host: &str,
        path_prefix: &str,
    ) -> Result<Option<Route>, PlatformError> {
        let normalized_host = normalize_route_host(host);
        let normalized_prefix = normalize_route_path_prefix(path_prefix);
        let composite_key = format!("{normalized_host}|{normalized_prefix}");
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        let removed = {
            let mut table = tx
                .open_table(ROUTES)
                .map_err(PlatformError::storage_source)?;
            let mut deleted: Option<Route> = table
                .remove(composite_key.as_str())
                .map_err(PlatformError::storage_source)?
                .and_then(|v| serde_json::from_str::<Route>(v.value()).ok());
            if let Some((legacy_key, prev)) =
                find_legacy_key_for_prefix(&table, &normalized_host, &normalized_prefix)?
            {
                table
                    .remove(legacy_key.as_str())
                    .map_err(PlatformError::storage_source)?;
                if deleted.is_none() {
                    deleted = Some(prev);
                }
            }
            deleted
        };
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(removed)
    }

    /// Delete all routes associated with `host` (across all path prefixes and
    /// any legacy bare-host entry).
    pub fn delete_route(&self, host: &str) -> Result<(), PlatformError> {
        let normalized_host = normalize_route_host(host);
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ROUTES)
                .map_err(PlatformError::storage_source)?;
            let mut keys_to_remove = Vec::new();
            for entry in table.iter().map_err(PlatformError::storage_source)? {
                let (k, v) = entry.map_err(PlatformError::storage_source)?;
                let key = k.value();
                if key.eq_ignore_ascii_case(&normalized_host)
                    || key
                        .split_once('|')
                        .is_some_and(|(h, _)| h == normalized_host)
                    || serde_json::from_str::<Route>(v.value())
                        .ok()
                        .is_some_and(|r| route_matches_host(&r, &normalized_host))
                {
                    keys_to_remove.push(key.to_string());
                }
            }
            for key in keys_to_remove {
                table
                    .remove(key.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    pub fn list_routes(&self) -> Result<Vec<Route>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(ROUTES)
            .map_err(PlatformError::storage_source)?;
        // Deduplicate by canonical `(host, prefix)` keeping the newest entry in
        // case a legacy bare-host key and a composite key coexist on disk.
        let mut by_key: HashMap<String, Route> = HashMap::new();
        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (_, v) = entry.map_err(PlatformError::storage_source)?;
            let route: Route =
                serde_json::from_str(v.value()).map_err(PlatformError::storage_source)?;
            let key = route_storage_key(&route.host, &route.path_prefix);
            match by_key.get(&key) {
                Some(existing) if existing.updated_at > route.updated_at => {}
                _ => {
                    by_key.insert(key, route);
                }
            }
        }
        Ok(by_key.into_values().collect())
    }

    /// Load a specific `(host, path_prefix)` route (with legacy bare-host fallback).
    pub fn load_route_prefix(
        &self,
        host: &str,
        path_prefix: &str,
    ) -> Result<Option<Route>, PlatformError> {
        let normalized_host = normalize_route_host(host);
        let normalized_prefix = normalize_route_path_prefix(path_prefix);
        let composite_key = format!("{normalized_host}|{normalized_prefix}");
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(ROUTES)
            .map_err(PlatformError::storage_source)?;
        if let Some(v) = table
            .get(composite_key.as_str())
            .map_err(PlatformError::storage_source)?
        {
            return Ok(Some(
                serde_json::from_str(v.value()).map_err(PlatformError::storage_source)?,
            ));
        }
        Ok(
            find_legacy_key_for_prefix(&table, &normalized_host, &normalized_prefix)?
                .map(|(_, route)| route),
        )
    }

    /// Load all routes registered for a given `host` (across all path prefixes).
    pub fn load_routes_for_host(&self, host: &str) -> Result<Vec<Route>, PlatformError> {
        let normalized_host = normalize_route_host(host);
        Ok(self
            .list_routes()?
            .into_iter()
            .filter(|r| route_matches_host(r, &normalized_host))
            .collect())
    }

    /// Backward-compatible single-route lookup by host: prefers the root `"/"`
    /// prefix when present, otherwise returns the first route for that host.
    pub fn load_route(&self, host: &str) -> Result<Option<Route>, PlatformError> {
        if let Some(root) = self.load_route_prefix(host, "/")? {
            return Ok(Some(root));
        }
        let mut all = self.load_routes_for_host(host)?;
        all.sort_by(|a, b| a.path_prefix.cmp(&b.path_prefix));
        Ok(all.into_iter().next())
    }

    /// Atomically persist `route` under its composite `(host, normalized_path_prefix)`
    /// key unless an existing route for that exact `(host, path_prefix)` has a
    /// strictly newer `updated_at` timestamp (`prev.updated_at > route.updated_at`).
    ///
    /// Equal timestamps (`prev.updated_at == route.updated_at`) are accepted so
    /// legitimate rapid updates within the same millisecond or from legacy
    /// second-granularity publishers are never falsely discarded as stale.
    pub fn save_route_if_newer(&self, route: &Route) -> Result<bool, PlatformError> {
        let normalized_host = normalize_route_host(&route.host);
        let normalized_prefix = normalize_route_path_prefix(&route.path_prefix);
        let composite_key = format!("{normalized_host}|{normalized_prefix}");
        let json = serde_json::to_string(route).map_err(PlatformError::storage_source)?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ROUTES)
                .map_err(PlatformError::storage_source)?;
            let existing = match table
                .get(composite_key.as_str())
                .map_err(PlatformError::storage_source)?
            {
                Some(v) => serde_json::from_str::<Route>(v.value()).ok(),
                None => find_legacy_key_for_prefix(&table, &normalized_host, &normalized_prefix)?
                    .map(|(_, r)| r),
            };
            if let Some(prev) = existing {
                if prev.updated_at > route.updated_at {
                    tracing::warn!(
                        host = %route.host,
                        path_prefix = %route.path_prefix,
                        existing_updated_at = prev.updated_at,
                        incoming_updated_at = route.updated_at,
                        "route update ignored (existing is strictly newer)"
                    );
                    return Ok(false);
                }
            }
            if let Some((legacy_key, _)) =
                find_legacy_key_for_prefix(&table, &normalized_host, &normalized_prefix)?
            {
                table
                    .remove(legacy_key.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
            table
                .insert(composite_key.as_str(), json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::AppId;
    use tempfile::NamedTempFile;

    #[test]
    fn test_route_storage_lifecycle() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = Store::open(temp_file.path()).unwrap();

        let route = Route {
            host: "api.myapp.com".to_string(),
            app_id: AppId("myapp".to_string()),
            path_prefix: "/".to_string(),
            strip_prefix: false,
            created_at: 100,
            updated_at: 100,
        };

        // 1. save and list
        store.save_route(&route).unwrap();
        let routes = store.list_routes().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].host, "api.myapp.com");

        // 2. load specific
        let loaded = store.load_route("api.myapp.com").unwrap().unwrap();
        assert_eq!(loaded.app_id.0, "myapp");

        // 3. save if newer (strictly older timestamp is rejected)
        let older_route = Route {
            updated_at: 50,
            ..route.clone()
        };
        let updated = store.save_route_if_newer(&older_route).unwrap();
        assert!(!updated);

        // 4. save if newer (equal timestamp in same burst is accepted)
        let same_ts_route = Route {
            app_id: AppId("myapp-v2".to_string()),
            updated_at: 100,
            ..route.clone()
        };
        assert!(store.save_route_if_newer(&same_ts_route).unwrap());
        assert_eq!(
            store.load_route("api.myapp.com").unwrap().unwrap().app_id.0,
            "myapp-v2"
        );

        // 5. save if newer (newer timestamp)
        let newer_route = Route {
            updated_at: 200,
            ..route.clone()
        };
        let updated = store.save_route_if_newer(&newer_route).unwrap();
        assert!(updated);

        let loaded_new = store.load_route("api.myapp.com").unwrap().unwrap();
        assert_eq!(loaded_new.updated_at, 200);

        // 6. delete
        store.delete_route("api.myapp.com").unwrap();
        let loaded_deleted = store.load_route("api.myapp.com").unwrap();
        assert!(loaded_deleted.is_none());
        assert!(store.list_routes().unwrap().is_empty());
    }

    #[test]
    fn test_multi_prefix_same_host_burst_and_targeted_delete() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = Store::open(temp_file.path()).unwrap();

        let same_ts = 1_798_000_000_000u64;
        let specs = [
            ("/api/v1/", "product/app-api:v1"),
            ("/auth", "product/oidc-hub:v1"),
            ("/oauth2", "product/oidc-hub:v1"),
            ("/.well-known", "product/oidc-hub:v1"),
            ("/", "product/chat:v1"),
        ];

        for (prefix, app) in specs {
            let route = Route {
                host: "hub.example.com".to_string(),
                app_id: AppId(app.to_string()),
                path_prefix: prefix.to_string(),
                strip_prefix: false,
                created_at: same_ts,
                updated_at: same_ts,
            };
            assert!(
                store.save_route_if_newer(&route).unwrap(),
                "prefix {prefix} must be accepted on same host within same timestamp"
            );
        }

        let all = store.load_routes_for_host("hub.example.com").unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(
            store
                .load_route_prefix("hub.example.com", "/api/v1")
                .unwrap()
                .unwrap()
                .app_id
                .0,
            "product/app-api:v1"
        );

        // Deleting a single prefix leaves the other 4 intact.
        let removed = store
            .delete_route_prefix("hub.example.com", "/api/v1")
            .unwrap();
        assert!(removed.is_some());
        assert!(store
            .load_route_prefix("hub.example.com", "/api/v1/")
            .unwrap()
            .is_none());
        assert_eq!(
            store.load_routes_for_host("hub.example.com").unwrap().len(),
            4
        );

        // Deleting the host without prefix removes all remaining prefixes.
        store.delete_route("hub.example.com").unwrap();
        assert!(store
            .load_routes_for_host("hub.example.com")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn test_legacy_bare_host_key_migration() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = Store::open(temp_file.path()).unwrap();

        // Simulate a legacy pre-composite-key redb entry keyed solely by host.
        let legacy = Route {
            host: "legacy.example.com".to_string(),
            app_id: AppId("legacy:v1".to_string()),
            path_prefix: "/".to_string(),
            strip_prefix: false,
            created_at: 1000,
            updated_at: 1000,
        };
        let tx = store.db.begin_write().unwrap();
        {
            let mut table = tx.open_table(ROUTES).unwrap();
            table
                .insert(
                    "legacy.example.com",
                    serde_json::to_string(&legacy).unwrap().as_str(),
                )
                .unwrap();
        }
        tx.commit().unwrap();

        // Legacy entry is readable via load_route and load_route_prefix.
        assert_eq!(
            store
                .load_route("legacy.example.com")
                .unwrap()
                .unwrap()
                .app_id
                .0,
            "legacy:v1"
        );

        // Strictly older update against the legacy entry is still rejected.
        let stale = Route {
            updated_at: 500,
            app_id: AppId("stale:v1".to_string()),
            ..legacy.clone()
        };
        assert!(!store.save_route_if_newer(&stale).unwrap());

        // Adding a second prefix on the same host preserves the legacy "/" route.
        let api_route = Route {
            host: "legacy.example.com".to_string(),
            app_id: AppId("api:v1".to_string()),
            path_prefix: "/api".to_string(),
            strip_prefix: false,
            created_at: 1000,
            updated_at: 1000,
        };
        assert!(store.save_route_if_newer(&api_route).unwrap());
        assert_eq!(
            store
                .load_routes_for_host("legacy.example.com")
                .unwrap()
                .len(),
            2
        );

        // Updating the "/" route migrates it cleanly to the composite key without duplicates.
        let updated_root = Route {
            updated_at: 2000,
            app_id: AppId("legacy:v2".to_string()),
            ..legacy
        };
        assert!(store.save_route_if_newer(&updated_root).unwrap());
        assert_eq!(
            store
                .load_routes_for_host("legacy.example.com")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .load_route_prefix("legacy.example.com", "/")
                .unwrap()
                .unwrap()
                .app_id
                .0,
            "legacy:v2"
        );
    }
}
