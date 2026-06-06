use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::error::Result;
use crate::protocol::{ConnectionEntry, DiscoveryResultPayload, ListeningEntry};

/// Network discovery runner that scans /proc for active connections.
pub struct DiscoveryRunner;

impl DiscoveryRunner {
    pub fn new() -> Self {
        Self
    }

    /// Run a full discovery scan. Returns structured results including
    /// all TCP/TCP6 connections and listening sockets found via /proc/net.
    pub fn scan(&self) -> Result<DiscoveryResultPayload> {
        let hostname = gethostname::gethostname()
            .to_string_lossy()
            .to_string();

        let primary_ip = Self::primary_ip().unwrap_or_else(|| "127.0.0.1".to_string());

        let mut connections = Vec::new();
        let mut listening = Vec::new();

        for proto in &["tcp", "tcp6"] {
            if let Ok(entries) = Self::parse_proc_net(proto) {
                for (conn, is_listen) in entries {
                    if is_listen {
                        listening.push(ListeningEntry {
                            ip: conn.local_ip,
                            port: conn.local_port,
                            pid: conn.pid,
                            process_name: conn.process_name,
                        });
                    } else {
                        connections.push(conn);
                    }
                }
            }
        }

        Ok(DiscoveryResultPayload {
            hostname,
            primary_ip,
            connections,
            listening,
        })
    }

    /// Get the primary IP by running `hostname -I`.
    /// Returns the first non-loopback IP, or `None`.
    fn primary_ip() -> Option<String> {
        let output = Command::new("hostname").arg("-I").output().ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .split_whitespace()
            .find(|ip| !ip.starts_with("127.") && ip.contains('.'))
            .map(|s| s.to_string())
    }

    /// Parse /proc/net/{proto}, returning connection entries paired with a
    /// boolean flag indicating whether the entry is a listening socket
    /// (status == "listen").
    fn parse_proc_net(proto: &str) -> Result<Vec<(ConnectionEntry, bool)>> {
        let path = format!("/proc/net/{}", proto);
        let content = fs::read_to_string(&path)?;

        let inode_map = Self::build_inode_pid_map();
        let mut results = Vec::new();

        for line in content.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 10 {
                continue;
            }

            let (local_ip, local_port) = Self::decode_hex_addr(parts[1]);
            let (remote_ip, remote_port) = Self::decode_hex_addr(parts[2]);

            let st_byte = u8::from_str_radix(parts[3], 16).unwrap_or(0);
            let status = state_to_string(st_byte);

            let inode: u64 = match parts[9].parse() {
                Ok(n) => n,
                Err(_) => 0,
            };

            let (pid, process_name) = if inode > 0 {
                inode_map
                    .get(&inode)
                    .map(|(p, n)| (Some(*p), Some(n.clone())))
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };

            let conn_type = match proto {
                "tcp6" => "tcp6".to_string(),
                _ => "tcp".to_string(),
            };

            let is_listen = status == "listen";

            let entry = ConnectionEntry {
                conn_type,
                status,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                pid,
                process_name,
            };

            results.push((entry, is_listen));
        }

        Ok(results)
    }

    /// Decode a hex address string such as `"0100007F:0050"` into a
    /// human-readable IP address string and port number.
    ///
    /// IPv4 (8 hex chars): bytes are stored in little-endian order; the
    /// implementation reverses the byte sequence to produce the canonical
    /// dotted-decimal representation.
    ///
    /// IPv6 (32 hex chars): the raw hex string is split into 8 groups of 4
    /// hex digits and joined with colons.
    fn decode_hex_addr(hex: &str) -> (String, u16) {
        let colon_pos = hex.find(':').unwrap_or(hex.len());
        let ip_hex = &hex[..colon_pos];
        let port_str = if colon_pos < hex.len() {
            &hex[colon_pos + 1..]
        } else {
            "0"
        };

        let port = u16::from_str_radix(port_str, 16).unwrap_or(0);

        if ip_hex.len() == 8 {
            // IPv4: little-endian bytes; reverse byte order to get canonical IP.
            let b0 = u8::from_str_radix(&ip_hex[6..8], 16).unwrap_or(0);
            let b1 = u8::from_str_radix(&ip_hex[4..6], 16).unwrap_or(0);
            let b2 = u8::from_str_radix(&ip_hex[2..4], 16).unwrap_or(0);
            let b3 = u8::from_str_radix(&ip_hex[0..2], 16).unwrap_or(0);
            (format!("{b0}.{b1}.{b2}.{b3}"), port)
        } else if ip_hex.len() == 32 {
            // IPv6: 8 groups of 4 hex digits, colon-separated.
            let groups: Vec<String> = (0..8)
                .map(|i| ip_hex[i * 4..(i + 1) * 4].to_string())
                .collect();
            (groups.join(":"), port)
        } else {
            ("0.0.0.0".to_string(), port)
        }
    }

    /// Build a map from socket inode number to (PID, process name) by
    /// scanning `/proc/*/fd/` for socket symlinks and reading `/proc/*/comm`.
    ///
    /// Only the first occurrence of each inode is retained.
    fn build_inode_pid_map() -> HashMap<u64, (u32, String)> {
        let mut map = HashMap::new();
        let proc_dir = PathBuf::from("/proc");

        let proc_entries = match fs::read_dir(&proc_dir) {
            Ok(e) => e,
            Err(_) => return map,
        };

        for entry in proc_entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let dirname = match path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name.to_string(),
                None => continue,
            };

            // Only process numeric directory names (PIDs)
            let pid: u32 = match dirname.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            let process_name = match fs::read_to_string(path.join("comm")) {
                Ok(name) => name.trim().to_string(),
                Err(_) => continue,
            };

            let fd_dir = path.join("fd");
            let fd_entries = match fs::read_dir(&fd_dir) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for fd_entry in fd_entries.flatten() {
                let fd_path = fd_entry.path();
                let target = match fs::read_link(&fd_path) {
                    Ok(t) => t,
                    Err(_) => continue,
                };

                let target_str = match target.to_str() {
                    Some(s) => s.to_string(),
                    None => continue,
                };

                // Symlink target format: "socket:[INODE]"
                if let Some(inode_str) = target_str.strip_prefix("socket:[") {
                    if let Some(inode_str) = inode_str.strip_suffix(']') {
                        if let Ok(inode) = inode_str.parse::<u64>() {
                            map.entry(inode)
                                .or_insert_with(|| (pid, process_name.clone()));
                        }
                    }
                }
            }
        }

        map
    }
}

/// Map a TCP state byte to its human-readable string representation.
fn state_to_string(st: u8) -> String {
    match st {
        0x01 => "established",
        0x02 => "syn_sent",
        0x03 => "syn_recv",
        0x04 => "fin_wait1",
        0x05 => "fin_wait2",
        0x06 => "time_wait",
        0x07 => "close",
        0x08 => "close_wait",
        0x09 => "last_ack",
        0x0A => "listen",
        0x0B => "closing",
        _ => "unknown",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_hex_addr_ipv4_loopback() {
        let (ip, port) = DiscoveryRunner::decode_hex_addr("0100007F:0050");
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_decode_hex_addr_ipv4_all_zeros() {
        let (ip, port) = DiscoveryRunner::decode_hex_addr("00000000:0016");
        assert_eq!(ip, "0.0.0.0");
        assert_eq!(port, 22);
    }

    #[test]
    fn test_decode_hex_addr_ipv4_byte_reversal() {
        // "C0A80001" after byte reversal yields "1.0.168.192"
        let (ip, port) = DiscoveryRunner::decode_hex_addr("C0A80001:01BB");
        assert_eq!(ip, "1.0.168.192");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_decode_hex_addr_ipv6() {
        let (ip, port) =
            DiscoveryRunner::decode_hex_addr("00000000000000000000000000000001:0019");
        assert_eq!(ip, "0000:0000:0000:0000:0000:0000:0000:0001");
        assert_eq!(port, 25);
    }

    #[test]
    fn test_decode_hex_addr_no_port() {
        let (ip, port) = DiscoveryRunner::decode_hex_addr("0100007F");
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 0);
    }

    #[test]
    fn test_state_to_string_all_states() {
        assert_eq!(state_to_string(0x01), "established");
        assert_eq!(state_to_string(0x02), "syn_sent");
        assert_eq!(state_to_string(0x03), "syn_recv");
        assert_eq!(state_to_string(0x04), "fin_wait1");
        assert_eq!(state_to_string(0x05), "fin_wait2");
        assert_eq!(state_to_string(0x06), "time_wait");
        assert_eq!(state_to_string(0x07), "close");
        assert_eq!(state_to_string(0x08), "close_wait");
        assert_eq!(state_to_string(0x09), "last_ack");
        assert_eq!(state_to_string(0x0A), "listen");
        assert_eq!(state_to_string(0x0B), "closing");
        assert_eq!(state_to_string(0xFF), "unknown");
    }

    #[test]
    fn test_scan_basic() {
        let runner = DiscoveryRunner::new();
        let result = runner.scan().expect("scan should succeed");
        assert!(
            !result.hostname.is_empty(),
            "hostname should not be empty"
        );
        assert!(
            !result.primary_ip.is_empty(),
            "primary_ip should not be empty"
        );
        // Vectors are returned even if empty (no crash on systems without networking)
        let _ = result.connections;
        let _ = result.listening;
    }
}
