use std::sync::{Arc, Mutex};
use std::time::Instant;
use sysinfo::{Disks, Networks, Pid, System};

use crate::protocol::{
    AgentHealthPayload, CpuMetricsPayload, DiskIoMetricsPayload, DiskMetricsPayload,
    MemoryMetricsPayload, NetworkMetricsPayload, ProcessInfoPayload, SystemInfoPayload,
    TelemetryLivePayload, TelemetrySnapshotPayload,
};

/// Holds previous disk I/O counters for diff-based rate calculation.
#[derive(Debug)]
struct PreviousIoState {
    read_sectors: u64,
    write_sectors: u64,
    read_count: u64,
    write_count: u64,
    read_ticks: u64,
    write_ticks: u64,
    timestamp: Instant,
}

/// Thread-safe telemetry collector.
pub struct TelemetryCollector {
    /// Previous disk I/O counters, keyed by device name.
    prev_disk_io: Arc<Mutex<std::collections::HashMap<String, PreviousIoState>>>,
    /// Persistent System for CPU sampling: sysinfo derives usage from the
    /// delta between refreshes, so a fresh System::new_all() per tick returns
    /// a meaningless constant (observed: every live tick reporting 18.7%).
    live_sys: Mutex<System>,
    /// Agent process start time for uptime calculation.
    agent_start: Instant,
    /// Reconnect counter (incremented externally by conn module).
    pub reconnect_count: Arc<std::sync::atomic::AtomicU32>,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        Self {
            prev_disk_io: Arc::new(Mutex::new(std::collections::HashMap::new())),
            live_sys: Mutex::new(System::new_all()),
            agent_start: Instant::now(),
            reconnect_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        }
    }

    /// Collect a full snapshot (every 60s).
    pub fn collect_snapshot(&self) -> TelemetrySnapshotPayload {
        let mut sys = System::new_all();
        sys.refresh_all();

        TelemetrySnapshotPayload {
            timestamp: chrono::Utc::now().timestamp(),
            system: self.collect_system_info(),
            cpu: self.collect_cpu(&sys),
            memory: self.collect_memory(&sys),
            disk: self.collect_disk(&Disks::new_with_refreshed_list()),
            disk_io: self.collect_disk_io(),
            network: self.collect_network(&Networks::new_with_refreshed_list()),
            top_cpu: self.collect_top_processes(&sys, SortBy::Cpu, 10),
            top_memory: self.collect_top_processes(&sys, SortBy::Memory, 10),
            agent_health: self.collect_agent_health(),
        }
    }

    /// Collect a lightweight live snapshot (every 1s).
    pub fn collect_live(&self) -> TelemetryLivePayload {
        let disks = Disks::new_with_refreshed_list();

        // Persistent System + refresh-per-tick: usage = delta since the last
        // refresh. The first tick after start reads ~0 (no prior interval) and
        // self-corrects on the next.
        let (cpu_percent, memory_percent, memory_used) = {
            let mut sys = self.live_sys.lock().unwrap();
            sys.refresh_cpu_usage();
            sys.refresh_memory();

            // sysinfo's global_cpu_usage() is ALREADY 0-100 percent — the old
            // `* 100.0` produced readings like 1873% once consumers existed.
            let cpu = sys.global_cpu_usage() as f64;
            let total = sys.total_memory() as f64;
            let mem_pct = if total > 0.0 {
                sys.used_memory() as f64 / total * 100.0
            } else {
                0.0
            };
            (cpu, mem_pct, sys.used_memory())
        };
        let load_avg = System::load_average();

        let disk_used_percent = disks
            .iter()
            .find(|d| d.mount_point().to_str() == Some("/"))
            .map(|d| {
                let total = d.total_space();
                if total > 0 {
                    (total - d.available_space()) as f64 / total as f64 * 100.0
                } else {
                    0.0
                }
            })
            .unwrap_or(0.0);

        TelemetryLivePayload {
            timestamp: chrono::Utc::now().timestamp(),
            cpu_percent: round2(cpu_percent),
            memory_percent: round2(memory_percent),
            memory_used_bytes: memory_used,
            load_1m: load_avg.one,
            disk_used_percent: round2(disk_used_percent),
        }
    }

    fn collect_system_info(&self) -> SystemInfoPayload {
        SystemInfoPayload {
            hostname: System::host_name().unwrap_or_else(|| "unknown".into()),
            os_version: System::long_os_version()
                .unwrap_or_else(|| System::name().unwrap_or_else(|| "Linux".into())),
            uptime_secs: System::uptime(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    fn collect_cpu(&self, sys: &System) -> CpuMetricsPayload {
        let load = System::load_average();
        CpuMetricsPayload {
            percent: round2((sys.global_cpu_usage() * 100.0).into()),
            load_1m: round2(load.one * 100.0),
            load_5m: round2(load.five * 100.0),
            load_15m: round2(load.fifteen * 100.0),
        }
    }

    fn collect_memory(&self, sys: &System) -> MemoryMetricsPayload {
        MemoryMetricsPayload {
            total_bytes: sys.total_memory(),
            used_bytes: sys.used_memory(),
            free_bytes: sys.free_memory(),
            swap_total_bytes: sys.total_swap(),
            swap_used_bytes: sys.used_swap(),
            percent: round2(sys.used_memory() as f64 / sys.total_memory() as f64 * 100.0),
        }
    }

    fn collect_disk(&self, disks: &Disks) -> Vec<DiskMetricsPayload> {
        disks
            .iter()
            .filter(|d| {
                let fs = d.file_system().to_str().unwrap_or("");
                !matches!(fs, "squashfs" | "tmpfs" | "devtmpfs" | "overlay")
            })
            .map(|d| {
                let total = d.total_space();
                let available = d.available_space();
                let used = total - available;
                DiskMetricsPayload {
                    device: d.name().to_str().unwrap_or("unknown").into(),
                    mountpoint: d.mount_point().to_str().unwrap_or("unknown").into(),
                    fstype: d.file_system().to_str().unwrap_or("unknown").into(),
                    total_bytes: total,
                    used_bytes: used,
                    free_bytes: available,
                    percent: if total > 0 { round2(used as f64 / total as f64 * 100.0) } else { 0.0 },
                }
            })
            .collect()
    }

    fn collect_disk_io(&self) -> std::collections::HashMap<String, DiskIoMetricsPayload> {
        let mut result = std::collections::HashMap::new();
        let mut prev_map = self.prev_disk_io.lock().unwrap();
        let now = Instant::now();

        // Read /proc/diskstats on Linux for per-disk I/O
        let content = match std::fs::read_to_string("/proc/diskstats") {
            Ok(c) => c,
            Err(_) => return result,
        };

        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 14 {
                continue;
            }

            let device = parts[2].to_string();
            let read_count: u64 = parts[3].parse().unwrap_or(0);
            // parts[4] = reads merged
            let read_sectors: u64 = parts[5].parse().unwrap_or(0);
            // parts[6] = read ticks (ms)
            let write_count: u64 = parts[7].parse().unwrap_or(0);
            // parts[8] = writes merged
            let write_sectors: u64 = parts[9].parse().unwrap_or(0);
            // parts[10] = write ticks (ms)
            // parts[11] = in-flight
            // parts[12] = io ticks
            // parts[13] = time in queue

            // Read ticks and write ticks may be at different positions depending on kernel version
            let read_ticks: u64 = parts.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);
            let write_ticks: u64 = parts.get(10).and_then(|s| s.parse().ok()).unwrap_or(0);

            let prev = prev_map.entry(device.clone()).or_insert_with(|| PreviousIoState {
                read_sectors,
                write_sectors,
                read_count,
                write_count,
                read_ticks,
                write_ticks,
                timestamp: now,
            });

            let elapsed = now.duration_since(prev.timestamp).as_secs_f64();
            if elapsed < 0.001 {
                continue;
            }

            let r_count_delta = read_count.saturating_sub(prev.read_count) as f64;
            let w_count_delta = write_count.saturating_sub(prev.write_count) as f64;
            let r_sectors_delta = read_sectors.saturating_sub(prev.read_sectors) as f64;
            let w_sectors_delta = write_sectors.saturating_sub(prev.write_sectors) as f64;
            let r_ticks_delta = read_ticks.saturating_sub(prev.read_ticks) as f64;
            let w_ticks_delta = write_ticks.saturating_sub(prev.write_ticks) as f64;

            let reads_per_sec = r_count_delta / elapsed;
            let writes_per_sec = w_count_delta / elapsed;
            // Each sector is 512 bytes
            let read_kb_per_sec = (r_sectors_delta * 512.0) / 1024.0 / elapsed;
            let write_kb_per_sec = (w_sectors_delta * 512.0) / 1024.0 / elapsed;

            let read_await_ms = if r_count_delta > 0.0 { r_ticks_delta / r_count_delta } else { 0.0 };
            let write_await_ms = if w_count_delta > 0.0 { w_ticks_delta / w_count_delta } else { 0.0 };

            result.insert(device.clone(), DiskIoMetricsPayload {
                reads_per_sec: round2(reads_per_sec),
                writes_per_sec: round2(writes_per_sec),
                read_kb_per_sec: round2(read_kb_per_sec),
                write_kb_per_sec: round2(write_kb_per_sec),
                read_await_ms: round2(read_await_ms),
                write_await_ms: round2(write_await_ms),
            });

            prev.read_sectors = read_sectors;
            prev.write_sectors = write_sectors;
            prev.read_count = read_count;
            prev.write_count = write_count;
            prev.read_ticks = read_ticks;
            prev.write_ticks = write_ticks;
            prev.timestamp = now;
        }

        result
    }

    fn collect_network(
        &self,
        networks: &Networks,
    ) -> std::collections::HashMap<String, NetworkMetricsPayload> {
        networks
            .iter()
            .filter(|(name, _)| *name != "lo" && !name.contains("loopback"))
            .map(|(name, data)| {
                (
                    name.clone(),
                    NetworkMetricsPayload {
                        bytes_sent: data.total_transmitted(),
                        bytes_recv: data.total_received(),
                        packets_sent: data.total_packets_transmitted(),
                        packets_recv: data.total_packets_received(),
                    },
                )
            })
            .collect()
    }

    fn collect_top_processes(
        &self,
        sys: &System,
        sort_by: SortBy,
        count: usize,
    ) -> Vec<ProcessInfoPayload> {
        let mut procs: Vec<(&sysinfo::Pid, &sysinfo::Process)> =
            sys.processes().iter().collect();

        match sort_by {
            SortBy::Cpu => {
                procs.sort_by(|(_, a), (_, b)| {
                    b.cpu_usage()
                        .partial_cmp(&a.cpu_usage())
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            SortBy::Memory => {
                procs.sort_by_key(|(_, p)| std::cmp::Reverse(p.memory()));
            }
        }

        let total_memory = sys.total_memory() as f64;
        procs
            .into_iter()
            .take(count)
            .map(|(pid, proc)| ProcessInfoPayload {
                pid: pid.as_u32(),
                name: proc.name().to_str().unwrap_or("unknown").into(),
                cpu_percent: round2(proc.cpu_usage() as f64 * 100.0),
                memory_percent: if total_memory > 0.0 {
                    round2(proc.memory() as f64 / total_memory * 100.0)
                } else {
                    0.0
                },
            })
            .collect()
    }

    fn collect_agent_health(&self) -> AgentHealthPayload {
        let rss_bytes = {
            let pid = std::process::id();
            let mut sys = System::new();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[Pid::from(pid as usize)]), true);
            sys.process(Pid::from(pid as usize))
                .map(|p| p.memory())
                .unwrap_or(0)
        };

        AgentHealthPayload {
            rss_bytes,
            event_loop_lag_ms: 0,
            reconnect_count: self.reconnect_count.load(std::sync::atomic::Ordering::Relaxed),
            uptime_secs: self.agent_start.elapsed().as_secs(),
        }
    }
}

enum SortBy {
    Cpu,
    Memory,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_live() {
        let collector = TelemetryCollector::new();
        let live = collector.collect_live();
        assert!(live.timestamp > 0);
        assert!(live.memory_percent > 0.0);
    }

    #[test]
    fn test_collect_snapshot() {
        let collector = TelemetryCollector::new();
        let snap = collector.collect_snapshot();
        assert!(!snap.system.hostname.is_empty());
        assert!(snap.memory.total_bytes > 0);
        assert!(snap.system.uptime_secs > 0);
    }

    #[test]
    fn test_collect_snapshot_agent_health() {
        let collector = TelemetryCollector::new();
        let snap = collector.collect_snapshot();
        assert!(snap.agent_health.rss_bytes > 0);
        assert!(snap.agent_health.uptime_secs < 10);
    }

    #[test]
    fn test_disk_filters_virtual_fs() {
        let disks = Disks::new_with_refreshed_list();
        let collector = TelemetryCollector::new();
        let disk_metrics = collector.collect_disk(&disks);
        for dm in &disk_metrics {
            assert!(!matches!(dm.fstype.as_str(), "squashfs" | "tmpfs" | "devtmpfs"));
        }
    }
}
