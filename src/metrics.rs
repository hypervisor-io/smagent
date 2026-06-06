
use crate::protocol::{
    TelemetrySnapshotPayload, TelemetryLivePayload,
};

/// Builds Prometheus exposition format metrics from telemetry data.
/// VictoriaMetrics ingests this via /api/v1/import/prometheus.
#[derive(Clone)]
pub struct MetricsBuilder {
    hostname: String,
    agent_id: String,
    tags: Vec<String>,
}

impl MetricsBuilder {
    pub fn new(hostname: String, agent_id: String, tags: Vec<String>) -> Self {
        Self { hostname, agent_id, tags }
    }

    fn base_labels(&self) -> String {
        let mut labels = format!(
            r#"hostname="{}",agent_id="{}""#,
            self.hostname, self.agent_id
        );
        for (i, tag) in self.tags.iter().enumerate() {
            labels.push_str(&format!(r#",tag_{i}="{tag}""#));
        }
        labels
    }

    /// Build Prometheus text from a snapshot.
    pub fn build_snapshot(&self, snap: &TelemetrySnapshotPayload) -> String {
        let labels = self.base_labels();
        let ts = snap.timestamp;
        let mut out = String::with_capacity(4096);

        // System
        out.push_str(&format!("# HELP sm_system_uptime_seconds System uptime in seconds\n"));
        out.push_str(&format!("# TYPE sm_system_uptime_seconds gauge\n"));
        out.push_str(&format!("sm_system_uptime_seconds{{{labels}}} {} {ts}\n", snap.system.uptime_secs));

        out.push_str(&format!("# HELP sm_system_info Agent version info\n"));
        out.push_str(&format!("# TYPE sm_system_info gauge\n"));
        out.push_str(&format!("sm_system_info{{version=\"{}\",os_version=\"{}\",{labels}}} 1 {ts}\n",
            snap.system.agent_version, snap.system.os_version, labels = labels));

        // CPU
        let cpu = &snap.cpu;
        out.push_str(&format!("# HELP sm_cpu_usage_percent CPU usage percentage\n"));
        out.push_str(&format!("# TYPE sm_cpu_usage_percent gauge\n"));
        out.push_str(&format!("sm_cpu_usage_percent{{{labels}}} {} {ts}\n", cpu.percent));

        out.push_str(&format!("# HELP sm_cpu_load_1m Load average 1 minute\n"));
        out.push_str(&format!("# TYPE sm_cpu_load_1m gauge\n"));
        out.push_str(&format!("sm_cpu_load_1m{{{labels}}} {} {ts}\n", cpu.load_1m));

        out.push_str(&format!("# HELP sm_cpu_load_5m Load average 5 minute\n"));
        out.push_str(&format!("# TYPE sm_cpu_load_5m gauge\n"));
        out.push_str(&format!("sm_cpu_load_5m{{{labels}}} {} {ts}\n", cpu.load_5m));

        out.push_str(&format!("# HELP sm_cpu_load_15m Load average 15 minute\n"));
        out.push_str(&format!("# TYPE sm_cpu_load_15m gauge\n"));
        out.push_str(&format!("sm_cpu_load_15m{{{labels}}} {} {ts}\n", cpu.load_15m));

        // Memory
        let mem = &snap.memory;
        out.push_str(&format!("# HELP sm_memory_total_bytes Total memory in bytes\n"));
        out.push_str(&format!("# TYPE sm_memory_total_bytes gauge\n"));
        out.push_str(&format!("sm_memory_total_bytes{{{labels}}} {} {ts}\n", mem.total_bytes));

        out.push_str(&format!("# HELP sm_memory_used_bytes Used memory in bytes\n"));
        out.push_str(&format!("# TYPE sm_memory_used_bytes gauge\n"));
        out.push_str(&format!("sm_memory_used_bytes{{{labels}}} {} {ts}\n", mem.used_bytes));

        out.push_str(&format!("# HELP sm_memory_free_bytes Free memory in bytes\n"));
        out.push_str(&format!("# TYPE sm_memory_free_bytes gauge\n"));
        out.push_str(&format!("sm_memory_free_bytes{{{labels}}} {} {ts}\n", mem.free_bytes));

        out.push_str(&format!("# HELP sm_memory_usage_percent Memory usage percentage\n"));
        out.push_str(&format!("# TYPE sm_memory_usage_percent gauge\n"));
        out.push_str(&format!("sm_memory_usage_percent{{{labels}}} {} {ts}\n", mem.percent));

        out.push_str(&format!("# HELP sm_swap_total_bytes Swap total in bytes\n"));
        out.push_str(&format!("# TYPE sm_swap_total_bytes gauge\n"));
        out.push_str(&format!("sm_swap_total_bytes{{{labels}}} {} {ts}\n", mem.swap_total_bytes));

        out.push_str(&format!("# HELP sm_swap_used_bytes Swap used in bytes\n"));
        out.push_str(&format!("# TYPE sm_swap_used_bytes gauge\n"));
        out.push_str(&format!("sm_swap_used_bytes{{{labels}}} {} {ts}\n", mem.swap_used_bytes));

        // Disks
        for disk in &snap.disk {
            let dl = format!(r#"device="{}",mountpoint="{}",fstype="{}",{labels}"#,
                disk.device, disk.mountpoint, disk.fstype);
            out.push_str(&format!("# HELP sm_disk_total_bytes Disk total bytes\n"));
            out.push_str(&format!("# TYPE sm_disk_total_bytes gauge\n"));
            out.push_str(&format!("sm_disk_total_bytes{{{dl}}} {} {ts}\n", disk.total_bytes));
            out.push_str(&format!("# HELP sm_disk_used_bytes Disk used bytes\n"));
            out.push_str(&format!("# TYPE sm_disk_used_bytes gauge\n"));
            out.push_str(&format!("sm_disk_used_bytes{{{dl}}} {} {ts}\n", disk.used_bytes));
            out.push_str(&format!("# HELP sm_disk_usage_percent Disk usage percentage\n"));
            out.push_str(&format!("# TYPE sm_disk_usage_percent gauge\n"));
            out.push_str(&format!("sm_disk_usage_percent{{{dl}}} {} {ts}\n", disk.percent));
        }

        // Disk I/O
        for (dev, io) in &snap.disk_io {
            let dl = format!(r#"device="{dev}",{labels}"#);
            out.push_str(&format!("# HELP sm_disk_reads_per_sec Disk reads per second\n"));
            out.push_str(&format!("# TYPE sm_disk_reads_per_sec gauge\n"));
            out.push_str(&format!("sm_disk_reads_per_sec{{{dl}}} {} {ts}\n", io.reads_per_sec));
            out.push_str(&format!("# HELP sm_disk_writes_per_sec Disk writes per second\n"));
            out.push_str(&format!("# TYPE sm_disk_writes_per_sec gauge\n"));
            out.push_str(&format!("sm_disk_writes_per_sec{{{dl}}} {} {ts}\n", io.writes_per_sec));
            out.push_str(&format!("# HELP sm_disk_read_kb_per_sec Disk read KB/s\n"));
            out.push_str(&format!("# TYPE sm_disk_read_kb_per_sec gauge\n"));
            out.push_str(&format!("sm_disk_read_kb_per_sec{{{dl}}} {} {ts}\n", io.read_kb_per_sec));
            out.push_str(&format!("# HELP sm_disk_write_kb_per_sec Disk write KB/s\n"));
            out.push_str(&format!("# TYPE sm_disk_write_kb_per_sec gauge\n"));
            out.push_str(&format!("sm_disk_write_kb_per_sec{{{dl}}} {} {ts}\n", io.write_kb_per_sec));
        }

        // Network
        for (iface, net) in &snap.network {
            let nl = format!(r#"interface="{iface}",{labels}"#);
            out.push_str(&format!("# HELP sm_network_bytes_sent_total Network bytes sent total\n"));
            out.push_str(&format!("# TYPE sm_network_bytes_sent_total counter\n"));
            out.push_str(&format!("sm_network_bytes_sent_total{{{nl}}} {} {ts}\n", net.bytes_sent));
            out.push_str(&format!("# HELP sm_network_bytes_recv_total Network bytes received total\n"));
            out.push_str(&format!("# TYPE sm_network_bytes_recv_total counter\n"));
            out.push_str(&format!("sm_network_bytes_recv_total{{{nl}}} {} {ts}\n", net.bytes_recv));
        }

        // Top processes
        for (i, proc) in snap.top_cpu.iter().enumerate() {
            let pl = format!(r#"pid="{}",name="{}",rank="{i}",{labels}"#, proc.pid, proc.name);
            out.push_str(&format!("# HELP sm_process_cpu_percent Process CPU usage\n"));
            out.push_str(&format!("# TYPE sm_process_cpu_percent gauge\n"));
            out.push_str(&format!("sm_process_cpu_percent{{{pl}}} {} {ts}\n", proc.cpu_percent));
        }
        for (i, proc) in snap.top_memory.iter().enumerate() {
            let pl = format!(r#"pid="{}",name="{}",rank="{i}",{labels}"#, proc.pid, proc.name);
            out.push_str(&format!("# HELP sm_process_memory_percent Process memory usage\n"));
            out.push_str(&format!("# TYPE sm_process_memory_percent gauge\n"));
            out.push_str(&format!("sm_process_memory_percent{{{pl}}} {} {ts}\n", proc.memory_percent));
        }

        // Agent health
        let health = &snap.agent_health;
        out.push_str(&format!("# HELP sm_agent_rss_bytes Agent RSS memory bytes\n"));
        out.push_str(&format!("# TYPE sm_agent_rss_bytes gauge\n"));
        out.push_str(&format!("sm_agent_rss_bytes{{{labels}}} {} {ts}\n", health.rss_bytes));
        out.push_str(&format!("# HELP sm_agent_uptime_seconds Agent process uptime\n"));
        out.push_str(&format!("# TYPE sm_agent_uptime_seconds gauge\n"));
        out.push_str(&format!("sm_agent_uptime_seconds{{{labels}}} {} {ts}\n", health.uptime_secs));
        out.push_str(&format!("# HELP sm_agent_reconnect_count Agent reconnect count\n"));
        out.push_str(&format!("# TYPE sm_agent_reconnect_count counter\n"));
        out.push_str(&format!("sm_agent_reconnect_count{{{labels}}} {} {ts}\n", health.reconnect_count));

        out
    }

    /// Build Prometheus text from a live tick.
    pub fn build_live(&self, live: &TelemetryLivePayload) -> String {
        let labels = self.base_labels();
        let ts = live.timestamp;
        let mut out = String::with_capacity(512);

        out.push_str(&format!("sm_cpu_usage_percent{{{labels}}} {} {ts}\n", live.cpu_percent));
        out.push_str(&format!("sm_memory_usage_percent{{{labels}}} {} {ts}\n", live.memory_percent));
        out.push_str(&format!("sm_cpu_load_1m{{{labels}}} {} {ts}\n", live.load_1m));
        out.push_str(&format!("sm_disk_usage_percent{{mountpoint=\"/\",{labels}}} {} {ts}\n", live.disk_used_percent));

        out
    }

    /// Build Prometheus text for one monitoring-check result.
    /// `sm_check_exit_code` and `sm_check_duration_ms` are always emitted;
    /// `sm_check_value` only when `value` is `Some` AND finite (no fake zero; a
    /// non-finite NaN/Inf would be invalid exposition and could make
    /// VictoriaMetrics reject the whole push). `org_id` is stamped by vmauth on
    /// write, not here.
    pub fn build_check(
        &self,
        metric_name: &str,
        exit_code: i32,
        value: Option<f64>,
        duration_ms: u64,
    ) -> String {
        let labels = self.base_labels();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "sm_check_exit_code{{check=\"{metric_name}\",{labels}}} {exit_code} {ts}\n"
        ));
        out.push_str(&format!(
            "sm_check_duration_ms{{check=\"{metric_name}\",{labels}}} {duration_ms} {ts}\n"
        ));
        if let Some(v) = value.filter(|v| v.is_finite()) {
            out.push_str(&format!(
                "sm_check_value{{check=\"{metric_name}\",{labels}}} {v} {ts}\n"
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::*;
    use std::collections::HashMap;

    fn dummy_snapshot() -> TelemetrySnapshotPayload {
        TelemetrySnapshotPayload {
            timestamp: 1234567890,
            system: SystemInfoPayload {
                hostname: "testhost".into(),
                os_version: "Linux 5.15".into(),
                uptime_secs: 86400,
                agent_version: "2026.6.0".into(),
            },
            cpu: CpuMetricsPayload { percent: 23.5, load_1m: 1.2, load_5m: 0.9, load_15m: 0.7 },
            memory: MemoryMetricsPayload {
                total_bytes: 8589934592, used_bytes: 4294967296, free_bytes: 4294967296,
                swap_total_bytes: 2147483648, swap_used_bytes: 0, percent: 50.0,
            },
            disk: vec![DiskMetricsPayload {
                device: "sda1".into(), mountpoint: "/".into(), fstype: "ext4".into(),
                total_bytes: 100000000000, used_bytes: 45000000000, free_bytes: 55000000000, percent: 45.0,
            }],
            disk_io: {
                let mut m = HashMap::new();
                m.insert("sda".into(), DiskIoMetricsPayload {
                    reads_per_sec: 10.5, writes_per_sec: 5.2,
                    read_kb_per_sec: 512.0, write_kb_per_sec: 256.0,
                    read_await_ms: 1.5, write_await_ms: 2.0,
                });
                m
            },
            network: {
                let mut m = HashMap::new();
                m.insert("eth0".into(), NetworkMetricsPayload {
                    bytes_sent: 1000000, bytes_recv: 2000000,
                    packets_sent: 5000, packets_recv: 8000,
                });
                m
            },
            top_cpu: vec![ProcessInfoPayload { pid: 1000, name: "nginx".into(), cpu_percent: 5.0, memory_percent: 2.0 }],
            top_memory: vec![ProcessInfoPayload { pid: 2000, name: "postgres".into(), cpu_percent: 3.0, memory_percent: 10.0 }],
            agent_health: AgentHealthPayload { rss_bytes: 10485760, event_loop_lag_ms: 0, reconnect_count: 0, uptime_secs: 3600 },
        }
    }

    #[test]
    fn test_snapshot_prometheus_format() {
        let builder = MetricsBuilder::new("testhost".into(), "abc123".into(), vec![]);
        let text = builder.build_snapshot(&dummy_snapshot());

        assert!(text.contains("sm_cpu_usage_percent"));
        assert!(text.contains(r#"hostname="testhost""#));
        assert!(text.contains(r#"agent_id="abc123""#));
        assert!(text.contains("1234567890")); // timestamp
    }

    #[test]
    fn test_live_prometheus_format() {
        let builder = MetricsBuilder::new("testhost".into(), "abc123".into(), vec![]);
        let live = TelemetryLivePayload {
            timestamp: 1234567890,
            cpu_percent: 12.5, memory_percent: 34.0,
            memory_used_bytes: 2_147_483_648,
            load_1m: 0.5, disk_used_percent: 45.0,
        };
        let text = builder.build_live(&live);
        assert!(text.contains("sm_cpu_usage_percent"));
        assert!(!text.contains("# HELP")); // live doesn't include HELP lines
    }

    #[test]
    fn test_tags_in_labels() {
        let builder = MetricsBuilder::new("testhost".into(), "abc123".into(), vec!["prod".into(), "web".into()]);
        let text = builder.build_snapshot(&dummy_snapshot());
        assert!(text.contains(r#"tag_0="prod""#));
        assert!(text.contains(r#"tag_1="web""#));
    }

    #[test]
    fn test_build_check_always_emits_exit_and_duration() {
        let b = MetricsBuilder::new("h1".into(), "agent-1".into(), vec!["prod".into()]);
        let text = b.build_check("disk_root_free_pct", 0, Some(42.5), 17);
        assert!(text.contains("sm_check_exit_code{check=\"disk_root_free_pct\""));
        assert!(text.contains("sm_check_duration_ms{check=\"disk_root_free_pct\""));
        assert!(text.contains("sm_check_value{check=\"disk_root_free_pct\""));
        assert!(text.contains("42.5"));
        assert!(text.contains(r#"agent_id="agent-1""#));
        assert!(text.contains(r#"tag_0="prod""#));
    }

    #[test]
    fn test_build_check_omits_value_when_none() {
        let b = MetricsBuilder::new("h1".into(), "agent-1".into(), vec![]);
        let text = b.build_check("svc_up", 1, None, 5);
        assert!(text.contains("sm_check_exit_code"));
        assert!(text.contains("sm_check_duration_ms"));
        assert!(!text.contains("sm_check_value"));
    }

    #[test]
    fn test_build_check_omits_nonfinite_value() {
        // NaN/Inf are invalid Prometheus exposition and could make VM reject the
        // whole push — they must be dropped like a missing value, not emitted.
        let b = MetricsBuilder::new("h1".into(), "agent-1".into(), vec![]);
        for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let text = b.build_check("m", 0, Some(v), 1);
            assert!(text.contains("sm_check_exit_code"));
            assert!(!text.contains("sm_check_value"), "non-finite {v} must be omitted");
        }
    }
}
