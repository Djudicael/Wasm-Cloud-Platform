//! eBPF program loader and attachment.
//!
//! Loads compiled eBPF bytecode, writes the configuration map, and attaches
//! programs to their tracepoint/kprobe hooks. If loading fails (unsupported
//! kernel, missing BTF, insufficient capabilities), returns `None` so the
//! caller can fall back to userspace monitoring.
//!
//! # Loading Strategy
//!
//! The eBPF bytecode can be loaded from two sources:
//! 1. **Compile-time** (`include_bytes_aligned!`): The BPF object is embedded
//!    in the binary. This requires the BPF programs to be built before the
//!    userspace crate (see build commands in the plan).
//! 2. **Runtime** (file path): The BPF object is loaded from a file at runtime.
//!    This is useful during development or when the BPF programs are packaged
//!    separately.
//!
//! # Kernel Requirements
//!
//! - Linux kernel >= 5.8 (for BTF support and ring buffers)
//! - BTF available at `/sys/kernel/btf/vmlinux`
//! - `CAP_BPF` or `CAP_SYS_ADMIN` for loading programs
//! - `CAP_NET_ADMIN` for network tracepoints
//! - `CAP_PERFMON` for perf events

use anyhow::{anyhow, Context, Result};
use aya::{
    maps::{Array, MapData},
    programs::{KProbe, TracePoint},
    Ebpf,
};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

use crate::common::{MonitorConfigMap, NsEnforceConfig, NsEnforceFlags};
use crate::config::MonitorConfig;

type AttachFn = fn(&mut Ebpf) -> Result<()>;
type MonitorRequest = (&'static str, bool, AttachFn);

/// Loaded eBPF programs, maps, and attachment links.
///
/// The `Bpf` object owns the loaded eBPF object (programs + maps).
/// The `links` vector holds the attachment links, which can be detached
/// at runtime to stop monitoring.
pub struct LoadedEbpf {
    /// Independently compiled monitor objects. They must remain owned for as
    /// long as their programs are attached.
    pub monitors: Vec<LoadedMonitor>,
    /// Owned CONFIG map handles used to apply hot-reloaded thresholds.
    config_maps: Vec<Array<MapData, MonitorConfigMap>>,
    /// Optional namespace enforcer eBPF object (separate ELF).
    pub ns_ebpf: Option<Ebpf>,
    /// Attachment links for each loaded program.
    /// Links can be detached to stop a specific monitor.
    pub links: Vec<String>,
    /// Requested monitors that could not be loaded, configured, or attached.
    pub failures: Vec<MonitorLoadFailure>,
}

/// Bounded diagnostic for one unavailable requested monitor.
#[derive(Debug, Clone)]
pub struct MonitorLoadFailure {
    pub monitor: &'static str,
    pub stage: &'static str,
}

fn failure_stage(default_stage: &'static str, error: &str) -> &'static str {
    if error.to_ascii_lowercase().contains("btf") {
        "missing_btf"
    } else {
        default_stage
    }
}

/// One independently compiled monitor object.
pub struct LoadedMonitor {
    pub name: &'static str,
    pub ebpf: Ebpf,
}

impl LoadedEbpf {
    /// Update every independently loaded monitor's kernel CONFIG map.
    pub fn update_config(&mut self, config: &MonitorConfig, node_pid: u32) -> Result<()> {
        let kernel_config = kernel_config(config, node_pid)?;
        for config_map in &mut self.config_maps {
            config_map
                .set(0, &kernel_config, 0)
                .context("failed to hot-reload eBPF CONFIG map")?;
        }
        Ok(())
    }
}

/// Load and attach all eBPF programs.
///
/// Returns `Ok(Some(LoadedEbpf))` if all programs loaded and attached successfully.
/// Returns `Ok(None)` if eBPF is disabled by configuration or the kernel doesn't
/// support it. Returns `Err` if loading fails unexpectedly.
pub async fn load_and_attach(config: &MonitorConfig, node_pid: u32) -> Result<Option<LoadedEbpf>> {
    if !config.enabled {
        info!("eBPF monitor disabled by configuration");
        return Ok(None);
    }

    // Check kernel version and BTF support
    if !is_kernel_supported() {
        warn!(
            "Kernel does not support required eBPF features (need >= 5.8 with BTF) \
             — falling back to userspace"
        );
        return Ok(None);
    }

    info!("Loading independently compiled eBPF monitor objects...");

    let mut monitors = Vec::new();
    let mut config_maps = Vec::new();
    let mut links = Vec::new();
    let mut failures = Vec::new();

    let requested: [MonitorRequest; 6] = [
        (
            "process_tracker",
            config.enable_process_tracker,
            attach_process_tracker,
        ),
        ("tcp_monitor", config.enable_tcp_monitor, attach_tcp_monitor),
        ("fd_watcher", config.enable_fd_watcher, attach_fd_watcher),
        (
            "mem_pressure",
            config.enable_mem_pressure,
            attach_mem_pressure,
        ),
        (
            "disk_monitor",
            config.enable_disk_monitor,
            attach_disk_monitor,
        ),
        (
            "syscall_counter",
            config.enable_syscall_counter,
            attach_syscall_counter,
        ),
    ];

    for (name, enabled, attach) in requested {
        if !enabled {
            continue;
        }
        if std::env::var("WASM_EBPF_TEST_FAULT").as_deref() == Ok("probe_unavailable")
            && name == "disk_monitor"
        {
            warn!(monitor = name, "test fault: required probe is unavailable");
            failures.push(MonitorLoadFailure {
                monitor: name,
                stage: "probe_unavailable",
            });
            continue;
        }
        let mut ebpf = match load_monitor_object(name) {
            Ok(ebpf) => ebpf,
            Err(error) => {
                let error_chain = format!("{error:#}");
                failures.push(MonitorLoadFailure {
                    monitor: name,
                    stage: failure_stage("load", &error_chain),
                });
                warn!(error = %error_chain, monitor = name, "Failed to load eBPF monitor object — skipping");
                continue;
            }
        };
        if let Err(error) = write_config_map(&mut ebpf, config, node_pid) {
            failures.push(MonitorLoadFailure {
                monitor: name,
                stage: "configure",
            });
            let error_chain = format!("{error:#}");
            warn!(error = %error_chain, monitor = name, "Failed to configure eBPF monitor — skipping");
            continue;
        }
        if let Err(error) = attach(&mut ebpf) {
            let error_chain = format!("{error:#}");
            failures.push(MonitorLoadFailure {
                monitor: name,
                stage: failure_stage("attach", &error_chain),
            });
            warn!(error = %error_chain, monitor = name, "Failed to attach eBPF monitor — skipping");
            continue;
        }
        let config_map = match ebpf.take_map("CONFIG") {
            Some(map) => match Array::try_from(map) {
                Ok(map) => map,
                Err(error) => {
                    failures.push(MonitorLoadFailure {
                        monitor: name,
                        stage: "configure",
                    });
                    warn!(error = %error, monitor = name, "CONFIG map has wrong type — skipping");
                    continue;
                }
            },
            None => {
                failures.push(MonitorLoadFailure {
                    monitor: name,
                    stage: "configure",
                });
                warn!(
                    monitor = name,
                    "CONFIG map disappeared after attachment — skipping"
                );
                continue;
            }
        };
        info!(monitor = name, "eBPF monitor attached");
        links.push(name.to_string());
        config_maps.push(config_map);
        monitors.push(LoadedMonitor { name, ebpf });
    }

    let mut ns_ebpf = None;
    if config.enable_namespace_enforcer {
        match load_namespace_enforcer_object() {
            Ok(mut ns_bpf) => match attach_namespace_enforcer(&mut ns_bpf) {
                Ok(()) => {
                    info!("Namespace enforcer attached (tracepoints: sock/inet_sock_set_state, syscalls/sys_enter_sendto)");
                    if let Err(e) = write_ns_enforce_config(&mut ns_bpf, config, node_pid) {
                        failures.push(MonitorLoadFailure {
                            monitor: "namespace_enforcer",
                            stage: "configure",
                        });
                        warn!(error = %e, "Failed to write NS_ENFORCE_CONFIG map — namespace enforcer may not enforce");
                    }
                    links.push("namespace_enforcer".to_string());
                    ns_ebpf = Some(ns_bpf);
                }
                Err(e) => {
                    let error_chain = format!("{e:#}");
                    failures.push(MonitorLoadFailure {
                        monitor: "namespace_enforcer",
                        stage: failure_stage("attach", &error_chain),
                    });
                    warn!(error = %error_chain, "Failed to attach namespace enforcer — skipping");
                }
            },
            Err(e) => {
                let error_chain = format!("{e:#}");
                failures.push(MonitorLoadFailure {
                    monitor: "namespace_enforcer",
                    stage: failure_stage("load", &error_chain),
                });
                warn!(error = %error_chain, "Failed to load namespace enforcer eBPF object — skipping");
            }
        }
    }

    // Attempt to set MONITORED_TIDS map as read-only for eBPF programs.
    // This prevents a compromised eBPF program from modifying the identity map.
    // Requires Linux 5.2+ and aya support for BPF_F_RDONLY_PROG.
    if let Some(ref mut ns_bpf) = ns_ebpf {
        if let Some(map) = ns_bpf.map_mut("MONITORED_TIDS") {
            // Note: aya 0.12 does not expose set_flags directly on MapRefMut.
            // In production, use a build.rs with libbpf or patch aya to support:
            //   map.set_flags(libc::BPF_F_RDONLY_PROG);
            let _ = map;
            tracing::info!("MONITORED_TIDS map loaded — consider applying BPF_F_RDONLY_PROG for defense in depth");
        }
    }

    if links.is_empty() {
        warn!("No eBPF programs attached — falling back to userspace monitoring");
        return Ok(Some(LoadedEbpf {
            monitors,
            config_maps,
            ns_ebpf,
            links,
            failures,
        }));
    }

    info!(
        programs = links.len(),
        "eBPF programs loaded and attached successfully"
    );

    Ok(Some(LoadedEbpf {
        monitors,
        config_maps,
        ns_ebpf,
        links,
        failures,
    }))
}

// ── eBPF Object Loading ──────────────────────────────────────────────────────

/// Resolve candidate filesystem paths for a compiled eBPF ELF object.
///
/// Search priority:
/// 1. Explicit `WASM_NODE_EBPF_DIR` override (`<dir>/<name>` and `<dir>/<name>.o`)
/// 2. Release-bundle layout beside the running binary (`<exe_dir>/ebpf/<name>` and `.o`)
/// 3. Repository / crate development build outputs
/// 4. System install paths (`/opt/wasm-node/ebpf/<name>` and `.o`)
pub(crate) fn resolve_ebpf_object_candidates(
    name: &str,
    env_dir: Option<&Path>,
    exe_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(8);
    if let Some(dir) = env_dir.filter(|d| !d.as_os_str().is_empty()) {
        paths.push(dir.join(name));
        paths.push(dir.join(format!("{name}.o")));
    }
    if let Some(dir) = exe_dir.filter(|d| !d.as_os_str().is_empty()) {
        let sibling_ebpf = dir.join("ebpf");
        paths.push(sibling_ebpf.join(name));
        paths.push(sibling_ebpf.join(format!("{name}.o")));
    }
    paths.push(PathBuf::from(format!(
        "crates/ebpf-monitor/bpf/target/bpfel-unknown-none/release/{name}"
    )));
    paths.push(PathBuf::from(format!(
        "bpf/target/bpfel-unknown-none/release/{name}"
    )));
    paths.push(PathBuf::from(format!("/opt/wasm-node/ebpf/{name}")));
    paths.push(PathBuf::from(format!("/opt/wasm-node/ebpf/{name}.o")));
    paths
}

fn ebpf_object_candidates(name: &str) -> Vec<PathBuf> {
    let env_dir = std::env::var_os("WASM_NODE_EBPF_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    resolve_ebpf_object_candidates(name, env_dir.as_deref(), exe_dir.as_deref())
}

/// Load a compiled eBPF monitor object file.
///
/// Checks `WASM_NODE_EBPF_DIR`, the release-bundle sibling `ebpf/` directory
/// next to `wasm-node`, development build directories, and `/opt/wasm-node/ebpf/`.
fn load_monitor_object(name: &str) -> Result<Ebpf> {
    for path in ebpf_object_candidates(name) {
        if path.exists() {
            info!(path = %path.display(), "Loading eBPF object from file");
            let bytes = std::fs::read(&path).context("failed to read eBPF object file")?;
            let mut bpf = Ebpf::load(&bytes).context("failed to parse eBPF object")?;
            write_pid_namespace(&mut bpf)?;
            return Ok(bpf);
        }
    }

    Err(anyhow!(
        "eBPF object '{name}' not found; set WASM_NODE_EBPF_DIR, place it in <wasm-node-dir>/ebpf/{name}, or install it at /opt/wasm-node/ebpf/{name}"
    ))
}

/// Load the namespace enforcer eBPF object file.
///
/// Uses the same candidate resolution order as [`load_monitor_object`].
fn load_namespace_enforcer_object() -> Result<Ebpf> {
    for path in ebpf_object_candidates("namespace_enforcer") {
        if path.exists() {
            info!(path = %path.display(), "Loading namespace enforcer eBPF object from file");
            let bytes = std::fs::read(&path)
                .context("failed to read namespace enforcer eBPF object file")?;
            let mut bpf =
                Ebpf::load(&bytes).context("failed to parse namespace enforcer eBPF object")?;
            validate_gateway_identity_maps(&bpf)?;
            write_pid_namespace(&mut bpf)?;
            return Ok(bpf);
        }
    }

    Err(anyhow!(
        "Namespace enforcer eBPF object not found. Set WASM_NODE_EBPF_DIR, extract the release bundle so <wasm-node-dir>/ebpf/namespace_enforcer exists, or compile BPF programs with scripts/ebpf/build-ebpf.sh"
    ))
}

// ── Config Map ────────────────────────────────────────────────────────────────

/// Reject older or incompatible enforcers before any program is attached.
/// Authorization must never fall back to the telemetry port cache.
fn validate_gateway_identity_maps(ebpf: &Ebpf) -> Result<()> {
    use crate::common::{GatewayOwnerIdentity, GatewayOwnerRef, GatewayPeerKey, TidIdentity};
    use aya::maps::{HashMap, Map};

    let map = ebpf
        .map("MONITORED_TIDS")
        .context("MONITORED_TIDS missing")?;
    anyhow::ensure!(
        matches!(map, Map::HashMap(_)),
        "MONITORED_TIDS must be a hash map"
    );
    HashMap::<_, u32, TidIdentity>::try_from(map).context("MONITORED_TIDS incompatible ABI")?;
    let map = ebpf
        .map("GATEWAY_PEERS")
        .context("GATEWAY_PEERS missing; rebuild namespace enforcer")?;
    anyhow::ensure!(
        matches!(map, Map::LruHashMap(_)),
        "GATEWAY_PEERS must be an LRU hash map"
    );
    HashMap::<_, GatewayPeerKey, GatewayOwnerRef>::try_from(map)
        .context("GATEWAY_PEERS incompatible ABI")?;
    let map = ebpf
        .map("GATEWAY_OWNERS")
        .context("GATEWAY_OWNERS missing; rebuild namespace enforcer")?;
    anyhow::ensure!(
        matches!(map, Map::HashMap(_)),
        "GATEWAY_OWNERS must be a hash map"
    );
    HashMap::<_, GatewayOwnerRef, GatewayOwnerIdentity>::try_from(map)
        .context("GATEWAY_OWNERS incompatible ABI")?;
    let map = ebpf
        .map("GATEWAY_SOCKETS")
        .context("GATEWAY_SOCKETS missing; rebuild namespace enforcer")?;
    anyhow::ensure!(
        matches!(map, Map::HashMap(_)),
        "GATEWAY_SOCKETS must be a hash map"
    );
    HashMap::<_, u64, GatewayOwnerRef>::try_from(map)
        .context("GATEWAY_SOCKETS incompatible ABI")?;
    Ok(())
}

/// Write the configuration map that eBPF programs read at runtime.
fn write_pid_namespace(ebpf: &mut Ebpf) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let namespace =
        std::fs::metadata("/proc/self/ns/pid").context("read node PID namespace metadata")?;
    let mut map: Array<_, [u64; 2]> = ebpf
        .map_mut("PID_NAMESPACE")
        .ok_or_else(|| anyhow!("PID_NAMESPACE map missing; rebuild all eBPF objects"))?
        .try_into()
        .context("PID_NAMESPACE map has wrong type")?;
    map.set(0, &[namespace.dev(), namespace.ino()], 0)
        .context("write node PID namespace")?;
    Ok(())
}

fn write_config_map(ebpf: &mut Ebpf, config: &MonitorConfig, node_pid: u32) -> Result<()> {
    let mut config_map: Array<_, MonitorConfigMap> = ebpf
        .map_mut("CONFIG")
        .ok_or_else(|| anyhow!("CONFIG map not found in eBPF object"))?
        .try_into()
        .context("CONFIG map has wrong type")?;

    let kernel_config = kernel_config(config, node_pid)?;

    config_map
        .set(0, &kernel_config, 0)
        .context("failed to write CONFIG map")?;

    info!(
        node_pid,
        node_cgroup_id = kernel_config.node_cgroup_id,
        fd_soft_limit = config.fd_soft_limit,
        fd_hard_limit = config.fd_hard_limit,
        mem_low_threshold_pages = config.mem_low_threshold_pages,
        mem_critical_threshold_pages = config.mem_critical_threshold_pages,
        disk_slow_threshold_ns = config.disk_slow_threshold_ns,
        tcp_conn_limit_per_pid = config.tcp_conn_limit_per_pid,
        syscall_rate_limit = config.syscall_rate_limit,
        sampling_period_ns = kernel_config.sampling_period_ns,
        "eBPF config map written"
    );

    Ok(())
}

fn kernel_config(config: &MonitorConfig, node_pid: u32) -> Result<MonitorConfigMap> {
    Ok(MonitorConfigMap {
        node_pid,
        _padding: 0,
        node_cgroup_id: current_cgroup_id()?,
        fd_soft_limit: config.fd_soft_limit,
        fd_hard_limit: config.fd_hard_limit,
        mem_low_threshold_pages: config.mem_low_threshold_pages,
        mem_critical_threshold_pages: config.mem_critical_threshold_pages,
        disk_slow_threshold_ns: config.disk_slow_threshold_ns,
        tcp_conn_limit_per_pid: config.tcp_conn_limit_per_pid,
        syscall_rate_limit: config.syscall_rate_limit,
        sampling_period_ns: config.sampling_period_secs * 1_000_000_000,
    })
}

#[cfg(target_os = "linux")]
fn current_cgroup_id() -> Result<u64> {
    use std::os::unix::fs::MetadataExt;

    if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
        return Err(anyhow!(
            "cgroup v2 is not mounted at /sys/fs/cgroup; cannot scope system-wide eBPF probes"
        ));
    }
    let membership =
        std::fs::read_to_string("/proc/self/cgroup").context("failed to read /proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| anyhow!("cgroup v2 unified membership was not found"))?;
    let cgroup_path = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let id = std::fs::metadata(&cgroup_path)
        .with_context(|| format!("failed to stat node cgroup {}", cgroup_path.display()))?
        .ino();
    if id == 0 {
        return Err(anyhow!("node cgroup ID resolved to zero"));
    }
    Ok(id)
}

#[cfg(not(target_os = "linux"))]
fn current_cgroup_id() -> Result<u64> {
    Err(anyhow!("cgroup v2 identity is available only on Linux"))
}

// ── Program Attachment Helpers ────────────────────────────────────────────────

/// Attach the process tracker (sched_process_exec + sched_process_exit tracepoints).
fn attach_process_tracker(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(ebpf, "monitored_tid_start", "raw_syscalls", "sys_enter")?;
    attach_tracepoint(ebpf, "sched_process_exec", "sched", "sched_process_exec")?;
    attach_tracepoint(ebpf, "sched_process_exit", "sched", "sched_process_exit")?;
    Ok(())
}

/// Attach the TCP connection monitor (inet_sock_set_state tracepoint).
fn attach_tcp_monitor(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(ebpf, "inet_sock_set_state", "sock", "inet_sock_set_state")?;
    attach_tracepoint(ebpf, "sys_exit_accept4", "syscalls", "sys_exit_accept4")?;
    attach_kprobe(ebpf, "inet_csk_accept", "inet_csk_accept")?;
    attach_tracepoint(ebpf, "sys_enter_sendto", "syscalls", "sys_enter_sendto")?;
    attach_tracepoint(ebpf, "sys_enter_recvfrom", "syscalls", "sys_enter_recvfrom")?;
    attach_tracepoint(ebpf, "sys_exit_recvfrom", "syscalls", "sys_exit_recvfrom")?;
    attach_kprobe(ebpf, "tcp_sendmsg", "tcp_sendmsg")?;
    attach_kprobe(ebpf, "tcp_cleanup_rbuf", "tcp_cleanup_rbuf")?;
    Ok(())
}

/// Attach the FD watcher. Linux kernels expose the close hook as either
/// `do_filp_close` or `filp_close`, so try both without reloading the program.
fn attach_fd_watcher(ebpf: &mut Ebpf) -> Result<()> {
    attach_kprobe(ebpf, "fd_install", "fd_install")?;
    attach_kprobe_with_fallback(ebpf, "do_filp_close", "do_filp_close", "filp_close")?;
    attach_tracepoint(ebpf, "sys_enter_close", "syscalls", "sys_enter_close")?;
    Ok(())
}

/// Attach the memory pressure sentinel to both the stable vmscan tracepoint
/// and the legacy reclaim kprobe. The BPF-side rate limit deduplicates them.
fn attach_mem_pressure(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(
        ebpf,
        "direct_reclaim_begin",
        "vmscan",
        "mm_vmscan_direct_reclaim_begin",
    )?;
    attach_kprobe(ebpf, "try_to_free_pages", "try_to_free_pages")
}

/// Attach the disk I/O monitor (block_rq_issue + block_rq_complete tracepoints).
fn attach_disk_monitor(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(ebpf, "block_rq_issue", "block", "block_rq_issue")?;
    attach_tracepoint(ebpf, "block_rq_complete", "block", "block_rq_complete")?;
    Ok(())
}

/// Attach the syscall anomaly counter (raw_syscalls/sys_enter tracepoint).
fn attach_syscall_counter(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(ebpf, "sys_enter", "raw_syscalls", "sys_enter")
}

/// Attach the namespace enforcer programs.
///
/// Attaches `ns_inet_sock_set_state` to the `sock:inet_sock_set_state` tracepoint
/// and `ns_audit_sendto` to the `syscalls:sys_enter_sendto` tracepoint.
fn attach_namespace_enforcer(ebpf: &mut Ebpf) -> Result<()> {
    attach_tracepoint(
        ebpf,
        "ns_inet_sock_set_state",
        "sock",
        "inet_sock_set_state",
    )?;
    attach_tracepoint(ebpf, "ns_audit_sendto", "syscalls", "sys_enter_sendto")?;
    Ok(())
}

/// Write the NS_ENFORCE_CONFIG singleton array map.
fn write_ns_enforce_config(ebpf: &mut Ebpf, config: &MonitorConfig, node_pid: u32) -> Result<()> {
    let mut config_map: Array<_, NsEnforceConfig> = ebpf
        .map_mut("NS_ENFORCE_CONFIG")
        .ok_or_else(|| anyhow!("NS_ENFORCE_CONFIG map not found in eBPF object"))?
        .try_into()
        .context("NS_ENFORCE_CONFIG map has wrong type")?;

    let mut flags = NsEnforceFlags::EnableAudit as u32;
    if config.enable_forged_header_detect {
        flags |= NsEnforceFlags::EnableForgedHeaderDetect as u32;
    }

    let ns_config = NsEnforceConfig {
        gateway_port: config.gateway_port,
        _padding1: 0,
        flags,
        node_pid,
        _reserved: 0,
    };

    config_map
        .set(0, &ns_config, 0)
        .context("failed to write NS_ENFORCE_CONFIG map")?;

    info!(
        gateway_port = config.gateway_port,
        flags, node_pid, "Namespace enforcer config map written"
    );

    Ok(())
}

/// Attach a tracepoint program.
///
/// The program must be defined in the eBPF object with the given `program_name`.
/// It is attached to the tracepoint identified by `category:name`.
fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    name: &str,
) -> Result<()> {
    let program: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program '{}' not found in object", program_name))?
        .try_into()
        .with_context(|| format!("program '{}' is not a TracePoint", program_name))?;

    program
        .load()
        .with_context(|| format!("failed to load TracePoint program '{}'", program_name))?;

    program.attach(category, name).with_context(|| {
        format!(
            "failed to attach TracePoint '{}' to {}:{}",
            program_name, category, name
        )
    })?;

    Ok(())
}

/// Attach a kprobe program.
///
/// The program must be defined in the eBPF object with the given `program_name`.
/// It is attached to the kernel function `symbol`.
fn attach_kprobe(ebpf: &mut Ebpf, program_name: &str, symbol: &str) -> Result<()> {
    let program: &mut KProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program '{}' not found in object", program_name))?
        .try_into()
        .with_context(|| format!("program '{}' is not a KProbe", program_name))?;

    program
        .load()
        .with_context(|| format!("failed to load KProbe program '{}'", program_name))?;

    program
        .attach(symbol, 0)
        .with_context(|| format!("failed to attach KProbe '{}' to '{}'", program_name, symbol))?;

    Ok(())
}

/// Attach one loaded kprobe program to the first symbol available on the
/// running kernel.
fn attach_kprobe_with_fallback(
    ebpf: &mut Ebpf,
    program_name: &str,
    primary_symbol: &str,
    fallback_symbol: &str,
) -> Result<()> {
    let program: &mut KProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("eBPF program '{}' not found in object", program_name))?
        .try_into()
        .with_context(|| format!("program '{}' is not a KProbe", program_name))?;

    program
        .load()
        .with_context(|| format!("failed to load KProbe program '{}'", program_name))?;

    match program.attach(primary_symbol, 0) {
        Ok(_) => Ok(()),
        Err(primary_error) => program
            .attach(fallback_symbol, 0)
            .map(|_| ())
            .with_context(|| {
                format!(
                    "failed to attach KProbe '{}' to '{}' or '{}'; primary error: {}",
                    program_name, primary_symbol, fallback_symbol, primary_error
                )
            }),
    }
}

// ── Kernel Support Check ──────────────────────────────────────────────────────

/// Check if the kernel supports the eBPF features we need.
///
/// Requirements:
/// - Linux kernel >= 5.8 (for BTF support and ring buffers)
/// - BTF data available at `/sys/kernel/btf/vmlinux`
/// - Sufficient capabilities (CAP_BPF or CAP_SYS_ADMIN)
///
/// Returns `true` if all requirements are met, `false` otherwise.
fn is_kernel_supported() -> bool {
    kernel_support_failure_reason().is_none()
}

/// Return a bounded reason when the current process cannot load the required
/// kernel-monitoring programs.
pub(crate) fn kernel_support_failure_reason() -> Option<&'static str> {
    // Check 1: BTF support (required for BTF-enabled eBPF programs)
    let btf_path = Path::new("/sys/kernel/btf/vmlinux");
    if !btf_path.exists() {
        warn!("BTF not available at /sys/kernel/btf/vmlinux — eBPF programs may not load");
        return Some("missing_btf");
    }

    // Check 2: Kernel version >= 5.8
    match get_kernel_version() {
        Some((major, minor, _patch)) => {
            if major < 5 || (major == 5 && minor < 8) {
                warn!(
                    kernel_version = format!("{}.{}.{}", major, minor, _patch),
                    minimum = "5.8.0",
                    "Kernel version too old for eBPF ring buffer support"
                );
                return Some("kernel_too_old");
            }
            info!(
                kernel_version = format!("{}.{}.{}", major, minor, _patch),
                "Kernel version check passed"
            );
        }
        None => {
            warn!("Could not determine kernel version — proceeding optimistically");
            // Don't fail here — the version check is a heuristic. If BTF is available,
            // the kernel likely supports ring buffers too.
        }
    }

    // Check 3: We are running on Linux (the cfg check is done at compile time,
    // but we also verify at runtime for the WSL case)
    #[cfg(not(target_os = "linux"))]
    {
        warn!("Not running on Linux — eBPF is not available");
        return Some("unsupported_operating_system");
    }

    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(raw) = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:\t"))
        {
            if let Ok(capabilities) = u64::from_str_radix(raw.trim(), 16) {
                const CAP_NET_ADMIN: u32 = 12;
                const CAP_SYS_ADMIN: u32 = 21;
                const CAP_PERFMON: u32 = 38;
                const CAP_BPF: u32 = 39;
                let has = |capability: u32| capabilities & (1_u64 << capability) != 0;
                if !has(CAP_BPF) && !has(CAP_SYS_ADMIN) {
                    warn!("CAP_BPF or CAP_SYS_ADMIN is required for eBPF loading");
                    return Some("missing_capability");
                }
                if !has(CAP_SYS_ADMIN) && (!has(CAP_PERFMON) || !has(CAP_NET_ADMIN)) {
                    warn!("CAP_PERFMON and CAP_NET_ADMIN are required for eBPF monitoring");
                    return Some("insufficient_privileges");
                }
            }
        }
    }

    None
}

/// Parse the kernel version from `/proc/version` or `uname()`.
///
/// Returns `(major, minor, patch)` as numbers.
fn get_kernel_version() -> Option<(u32, u32, u32)> {
    // Try reading /proc/version_signature first (Ubuntu/Debian)
    if let Ok(content) = std::fs::read_to_string("/proc/version_signature") {
        if let Some(version) = parse_version_string(&content) {
            return Some(version);
        }
    }

    // Try uname
    let info = unsafe {
        let mut uts = std::mem::MaybeUninit::<libc::utsname>::uninit();
        if libc::uname(uts.as_mut_ptr()) == -1 {
            return None;
        }
        let uts = uts.assume_init();
        // Convert C string to Rust String
        std::ffi::CStr::from_ptr(uts.release.as_ptr())
            .to_string_lossy()
            .into_owned()
    };

    parse_version_string(&info)
}

/// Parse a version string like "5.15.0-56-generic" into (5, 15, 0).
fn parse_version_string(s: &str) -> Option<(u32, u32, u32)> {
    // Find the first occurrence of a version pattern (X.Y.Z)
    for word in s.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if word.contains('.') {
            let parts: Vec<&str> = word.split('.').collect();
            if parts.len() >= 2 {
                let major = parts[0].parse().ok()?;
                let minor = parts[1].parse().ok()?;
                let patch = if parts.len() >= 3 {
                    // Handle "0-56-generic" by taking only the numeric prefix
                    parts[2]
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0)
                } else {
                    0
                };
                return Some((major, minor, patch));
            }
        }
    }
    None
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version_string_standard() {
        assert_eq!(
            parse_version_string("Linux version 5.15.0-56-generic"),
            Some((5, 15, 0))
        );
        assert_eq!(parse_version_string("5.8.0-63-generic"), Some((5, 8, 0)));
        assert_eq!(parse_version_string("6.1.0"), Some((6, 1, 0)));
    }

    #[test]
    fn test_parse_version_string_two_part() {
        assert_eq!(parse_version_string("5.8"), Some((5, 8, 0)));
    }

    #[test]
    fn test_parse_version_string_with_extra() {
        assert_eq!(
            parse_version_string("5.15.0-56-generic #62-Ubuntu SMP"),
            Some((5, 15, 0))
        );
    }

    #[test]
    fn test_parse_version_string_empty() {
        assert_eq!(parse_version_string(""), None);
    }

    #[test]
    fn test_parse_version_string_no_version() {
        assert_eq!(parse_version_string("hello world"), None);
    }

    #[test]
    fn test_kernel_version_check() {
        // This test verifies the version parsing logic, not the actual kernel.
        // On WSL, this should return a valid version.
        if cfg!(target_os = "linux") {
            let version = get_kernel_version();
            // On Linux, we should be able to get the version
            // (but don't assert it's >= 5.8 since CI might run on older kernels)
            if let Some((major, minor, _patch)) = version {
                assert!(major >= 3, "Kernel major version should be at least 3");
                assert!(minor <= 100, "Kernel minor version should be reasonable");
            }
        }
    }

    #[test]
    fn test_failure_stage_classifies_btf_errors() {
        assert_eq!(
            failure_stage("attach", "verifier rejected malformed in-kernel BTF"),
            "missing_btf"
        );
        assert_eq!(
            failure_stage("attach", "tracepoint is unavailable"),
            "attach"
        );
    }

    #[test]
    fn test_is_kernel_supported_on_linux() {
        // This test just verifies the function doesn't panic.
        // The result depends on the actual kernel.
        if cfg!(target_os = "linux") {
            let _ = is_kernel_supported();
        }
    }

    #[test]
    fn test_monitor_config_map_serialization() {
        let config = MonitorConfig::default();
        let kernel_config = MonitorConfigMap {
            node_pid: 1234,
            _padding: 0,
            node_cgroup_id: 5678,
            fd_soft_limit: config.fd_soft_limit,
            fd_hard_limit: config.fd_hard_limit,
            mem_low_threshold_pages: config.mem_low_threshold_pages,
            mem_critical_threshold_pages: config.mem_critical_threshold_pages,
            disk_slow_threshold_ns: config.disk_slow_threshold_ns,
            tcp_conn_limit_per_pid: config.tcp_conn_limit_per_pid,
            syscall_rate_limit: config.syscall_rate_limit,
            sampling_period_ns: config.sampling_period_secs * 1_000_000_000,
        };

        // Verify the config map values are reasonable
        assert_eq!(kernel_config.node_pid, 1234);
        assert_eq!(kernel_config.node_cgroup_id, 5678);
        assert_eq!(kernel_config.fd_soft_limit, 8192);
        assert_eq!(kernel_config.fd_hard_limit, 9728);
        assert_eq!(kernel_config.mem_low_threshold_pages, 65536);
        assert_eq!(kernel_config.mem_critical_threshold_pages, 16384);
        assert_eq!(kernel_config.disk_slow_threshold_ns, 50_000_000);
        assert_eq!(kernel_config.tcp_conn_limit_per_pid, 10000);
        assert_eq!(kernel_config.syscall_rate_limit, 100_000);
        assert_eq!(kernel_config.sampling_period_ns, 10_000_000_000); // 10s in ns
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_current_cgroup_id_is_nonzero() {
        assert!(current_cgroup_id().expect("cgroup v2 identity") > 0);
    }

    #[test]
    fn test_load_and_attach_disabled() {
        let config = MonitorConfig {
            enabled: false,
            ..MonitorConfig::default()
        };

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(load_and_attach(&config, 1));
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_resolve_ebpf_object_candidates_prefers_env_then_exe_sibling_then_repo_and_install() {
        let candidates = resolve_ebpf_object_candidates(
            "namespace_enforcer",
            Some(Path::new("/custom/ebpf")),
            Some(Path::new("/opt/release")),
        );
        assert_eq!(
            candidates[0],
            PathBuf::from("/custom/ebpf/namespace_enforcer")
        );
        assert_eq!(
            candidates[1],
            PathBuf::from("/custom/ebpf/namespace_enforcer.o")
        );
        assert_eq!(
            candidates[2],
            PathBuf::from("/opt/release/ebpf/namespace_enforcer")
        );
        assert_eq!(
            candidates[3],
            PathBuf::from("/opt/release/ebpf/namespace_enforcer.o")
        );
        assert_eq!(
            candidates[4],
            PathBuf::from(
                "crates/ebpf-monitor/bpf/target/bpfel-unknown-none/release/namespace_enforcer"
            )
        );
        assert_eq!(
            candidates[5],
            PathBuf::from("bpf/target/bpfel-unknown-none/release/namespace_enforcer")
        );
        assert_eq!(
            candidates[6],
            PathBuf::from("/opt/wasm-node/ebpf/namespace_enforcer")
        );
        assert_eq!(
            candidates[7],
            PathBuf::from("/opt/wasm-node/ebpf/namespace_enforcer.o")
        );
    }

    #[test]
    fn test_load_and_attach_no_bpf_object() {
        // With default config (enabled=true), but no BPF object available,
        // should return Ok(None) (graceful fallback)
        let config = MonitorConfig::default();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(load_and_attach(&config, 1));
        assert!(result.is_ok());
        // On a system without BTF or without compiled BPF programs,
        // this should return None gracefully
        if cfg!(target_os = "linux") {
            // Might be Some or None depending on kernel support and BPF object availability
            let _ = result.unwrap();
        } else {
            assert!(result.unwrap().is_none());
        }
    }
}
