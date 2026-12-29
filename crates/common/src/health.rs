// crates/common/src/health.rs
use serde::{Deserialize, Serialize};

/// The overall health state of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeHealthStatus {
    /// All dependencies healthy, accepting traffic.
    Healthy,
    /// Some dependencies degraded, still serving existing apps.
    Degraded,
    /// Critical dependency failed, cannot reliably serve traffic.
    Unhealthy,
}

/// The health status of an individual dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyStatus {
    /// Dependency is responding normally.
    Healthy,
    /// Dependency is responding but with elevated latency or errors.
    Degraded,
    /// Dependency is not responding or returning errors.
    Unhealthy,
    /// Dependency has not been checked yet (startup).
    Unknown,
}

/// Detailed health information about a single dependency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyHealth {
    /// The name of the dependency (e.g., "nats", "redb", "disk").
    pub name: String,
    /// Current status.
    pub status: DependencyStatus,
    /// Human-readable message (e.g., "connected", "last write failed: disk full").
    pub message: String,
    /// Latency of the last health check in milliseconds (if applicable).
    pub latency_ms: Option<u64>,
    /// Timestamp of the last successful check (ISO-8601).
    pub last_check: String,
}

/// The complete health report for a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHealthReport {
    /// The node's overall health status.
    pub status: NodeHealthStatus,

    /// The node's identity.
    pub node_id: String,

    /// ISO-8601 timestamp of this report.
    pub timestamp: String,

    /// How long the node has been running (seconds).
    pub uptime_secs: u64,

    /// Whether the node has completed startup initialization.
    pub startup_complete: bool,

    /// Whether the node is accepting new requests.
    pub accepting_requests: bool,

    /// Number of active Wasm instances across all apps.
    pub active_instances: u32,

    /// Number of deployed apps.
    pub deployed_apps: u32,

    /// Individual dependency health reports.
    pub dependencies: Vec<DependencyHealth>,

    /// Per-app health summaries.
    pub apps: Vec<AppHealthSummary>,
}

/// Health summary for a single app deployed on this node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppHealthSummary {
    /// The app identifier (e.g., "api-users:v2").
    pub app_id: String,
    /// Number of running instances.
    pub instances: u32,
    /// Number of healthy instances (passing health checks).
    pub healthy_instances: u32,
    /// Whether at least one instance is accepting traffic.
    pub serving: bool,
}

/// The type of health probe being performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeType {
    /// Startup probe: has the node finished initializing?
    Startup,
    /// Liveness probe: is the node process alive?
    Liveness,
    /// Readiness probe: can the node serve traffic?
    Readiness,
}

/// Breakdown of Linux process resident memory from `/proc/self/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessMemoryBreakdown {
    pub vm_rss_bytes: u64,
    pub rss_anon_bytes: u64,
    pub rss_file_bytes: u64,
    pub rss_shmem_bytes: u64,
}

/// Return the effective memory ceiling (minimum of configured, physical, and cgroup limits).
pub fn effective_memory_limit_bytes(configured_bytes: u64) -> u64 {
    effective_memory_limit(
        configured_bytes,
        get_physical_memory_bytes(),
        get_cgroup_memory_limit_bytes(),
    )
}

/// Check the node process memory usage.
///
/// **Note:** This function performs blocking I/O (reads `/proc/self/status` on Linux)
/// and should be called via [`tokio::task::spawn_blocking`] in async contexts to avoid
/// blocking the tokio runtime.
pub fn check_memory(max_memory_bytes: u64) -> DependencyHealth {
    check_memory_with_detail(max_memory_bytes, None)
}

/// Check the node process memory usage with an optional runtime breakdown suffix
/// (e.g. loaded `PreparedModule` and retained P3 warm pool counts).
pub fn check_memory_with_detail(
    max_memory_bytes: u64,
    extra_detail: Option<&str>,
) -> DependencyHealth {
    let breakdown = process_memory_breakdown();
    let physical_bytes = get_physical_memory_bytes();
    let cgroup_bytes = get_cgroup_memory_limit_bytes();
    let effective_limit = effective_memory_limit(max_memory_bytes, physical_bytes, cgroup_bytes);

    let (status, message) = match breakdown {
        Some(mem) => {
            let used = mem.vm_rss_bytes;
            let used_mb = used / (1024 * 1024);
            let anon_mb = mem.rss_anon_bytes / (1024 * 1024);
            let file_mb = mem.rss_file_bytes / (1024 * 1024);
            let effective_mb = effective_limit / (1024 * 1024);
            let configured_mb = max_memory_bytes / (1024 * 1024);
            let physical_mb = physical_bytes.map(|bytes| bytes / (1024 * 1024));
            let cgroup_mb = cgroup_bytes.map(|bytes| bytes / (1024 * 1024));
            let percent = (used as f64 / effective_limit as f64) * 100.0;
            let extra = extra_detail
                .filter(|s| !s.is_empty())
                .map(|s| format!("; {s}"))
                .unwrap_or_default();
            let capacity = format!(
                "anon={} MB, file={} MB, configured={} MB, physical={}, cgroup={}{}",
                anon_mb,
                file_mb,
                configured_mb,
                display_optional_mebibytes(physical_mb),
                display_optional_mebibytes(cgroup_mb),
                extra,
            );

            if used > effective_limit {
                (
                    DependencyStatus::Unhealthy,
                    format!(
                        "memory exceeded: {} MB / {} MB ({:.0}% effective; {})",
                        used_mb, effective_mb, percent, capacity
                    ),
                )
            } else if used > effective_limit * 9 / 10 {
                (
                    DependencyStatus::Degraded,
                    format!(
                        "memory high: {} MB / {} MB ({:.0}% effective; {})",
                        used_mb, effective_mb, percent, capacity
                    ),
                )
            } else {
                (
                    DependencyStatus::Healthy,
                    format!(
                        "{} MB / {} MB ({:.0}% effective; {})",
                        used_mb, effective_mb, percent, capacity
                    ),
                )
            }
        }
        None => (
            DependencyStatus::Unknown,
            "cannot determine memory usage".to_string(),
        ),
    };

    DependencyHealth {
        name: "memory".to_string(),
        status,
        message,
        latency_ms: None,
        last_check: format!("{:.0}", jiff::Timestamp::now()),
    }
}

fn effective_memory_limit(
    configured_bytes: u64,
    physical_bytes: Option<u64>,
    cgroup_bytes: Option<u64>,
) -> u64 {
    [Some(configured_bytes), physical_bytes, cgroup_bytes]
        .into_iter()
        .flatten()
        .filter(|value| *value > 0)
        .min()
        .unwrap_or(1)
}

fn display_optional_mebibytes(value: Option<u64>) -> String {
    value
        .map(|mebibytes| format!("{mebibytes} MB"))
        .unwrap_or_else(|| "unlimited/unknown".to_string())
}

/// Read current process `VmRSS`, `RssAnon`, `RssFile`, and `RssShmem` from `/proc/self/status`.
pub fn process_memory_breakdown() -> Option<ProcessMemoryBreakdown> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        parse_proc_status_memory(&status)
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_memory(status: &str) -> Option<ProcessMemoryBreakdown> {
    let mut vm_rss_bytes = None;
    let mut rss_anon_bytes = 0u64;
    let mut rss_file_bytes = 0u64;
    let mut rss_shmem_bytes = 0u64;
    for line in status.lines() {
        let parse_kb = |prefix: &str| -> Option<u64> {
            line.strip_prefix(prefix)?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        };
        if let Some(b) = parse_kb("VmRSS:") {
            vm_rss_bytes = Some(b);
        } else if let Some(b) = parse_kb("RssAnon:") {
            rss_anon_bytes = b;
        } else if let Some(b) = parse_kb("RssFile:") {
            rss_file_bytes = b;
        } else if let Some(b) = parse_kb("RssShmem:") {
            rss_shmem_bytes = b;
        }
    }
    Some(ProcessMemoryBreakdown {
        vm_rss_bytes: vm_rss_bytes?,
        rss_anon_bytes,
        rss_file_bytes,
        rss_shmem_bytes,
    })
}

fn get_physical_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        parse_memtotal_bytes(&std::fs::read_to_string("/proc/meminfo").ok()?)
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn get_cgroup_memory_limit_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let rel = parse_proc_self_cgroup_v2_path(&proc_cgroup)?;
        read_effective_cgroup_v2_memory_max(std::path::Path::new("/sys/fs/cgroup"), &rel)
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_self_cgroup_v2_path(proc_cgroup: &str) -> Option<String> {
    proc_cgroup.lines().find_map(|line| {
        let rest = line.strip_prefix("0::")?;
        let trimmed = rest.trim().trim_start_matches('/');
        Some(trimmed.to_string())
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_effective_cgroup_v2_memory_max(
    cgroup_root: &std::path::Path,
    rel_path: &str,
) -> Option<u64> {
    let mut current = if rel_path.is_empty() {
        cgroup_root.to_path_buf()
    } else {
        cgroup_root.join(rel_path)
    };
    let mut min_limit: Option<u64> = None;
    loop {
        if let Ok(value) = std::fs::read_to_string(current.join("memory.max")) {
            if let Some(limit) = parse_cgroup_limit_bytes(&value) {
                min_limit = Some(min_limit.map_or(limit, |m| m.min(limit)));
            }
        }
        if current == cgroup_root {
            break;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if !parent.starts_with(cgroup_root) {
            break;
        }
        current = parent.to_path_buf();
    }
    min_limit
}

fn parse_memtotal_bytes(meminfo: &str) -> Option<u64> {
    let value_kib = meminfo.lines().find_map(|line| {
        line.strip_prefix("MemTotal:")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    })?;
    value_kib.checked_mul(1024)
}

fn parse_cgroup_limit_bytes(value: &str) -> Option<u64> {
    let value = value.trim();
    if value == "max" {
        None
    } else {
        value.parse().ok().filter(|limit| *limit > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_limit_uses_smallest_real_boundary() {
        assert_eq!(
            effective_memory_limit(4_096, Some(2_048), Some(3_072)),
            2_048
        );
        assert_eq!(effective_memory_limit(4_096, Some(8_192), None), 4_096);
    }

    #[test]
    fn parses_linux_memory_boundaries() {
        assert_eq!(
            parse_memtotal_bytes("MemFree: 1 kB\nMemTotal:       2048 kB\n"),
            Some(2 * 1024 * 1024)
        );
        assert_eq!(parse_cgroup_limit_bytes("1073741824\n"), Some(1 << 30));
        assert_eq!(parse_cgroup_limit_bytes("max\n"), None);
        assert_eq!(
            parse_proc_self_cgroup_v2_path("0::/system.slice/wasm-node.service\n"),
            Some("system.slice/wasm-node.service".to_string())
        );

        let root = std::env::temp_dir().join(format!("wcp-cg-test-{}", std::process::id()));
        let child = root.join("system.slice").join("wasm-node.service");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(root.join("memory.max"), "max\n").unwrap();
        std::fs::write(root.join("system.slice").join("memory.max"), "2147483648\n").unwrap();
        std::fs::write(child.join("memory.max"), "1073741824\n").unwrap();
        assert_eq!(
            read_effective_cgroup_v2_memory_max(&root, "system.slice/wasm-node.service"),
            Some(1_073_741_824)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
