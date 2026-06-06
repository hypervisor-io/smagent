//! Pending-OS-update inventory: detect the package manager, collect pending
//! updates (security-flagged where the PM supports it), and report them to the
//! manager via a signed `inventory.report` WS message. Mirrors checks.rs:
//! independent tokio task, decoupled from the WebSocket connection.

use std::time::Duration;

use serde::Serialize;

/// Hard ceiling on any collector command.
const COLLECT_TIMEOUT: Duration = Duration::from_secs(120);

/// Which package manager is present on this host (first match wins).
pub fn detect_manager() -> &'static str {
    for (bin, name) in [("apt-get", "apt"), ("dnf", "dnf"), ("zypper", "zypper")] {
        let found = std::process::Command::new("sh")
            .args(["-c", &format!("command -v {bin}")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if found {
            return name;
        }
    }
    "unsupported"
}

/// Run one command with a timeout, returning stdout on success.
/// dnf exit code 100 means "updates available" — success for our purposes.
async fn run_collect(cmd: &str, args: &[&str]) -> Result<String, String> {
    let fut = tokio::process::Command::new(cmd)
        .args(args)
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(COLLECT_TIMEOUT, fut)
        .await
        .map_err(|_| format!("{cmd} timed out after {}s", COLLECT_TIMEOUT.as_secs()))?
        .map_err(|e| format!("{cmd} failed to spawn: {e}"))?;
    let code = out.status.code().unwrap_or(-1);
    // dnf check-update: 0 = none, 100 = updates pending, anything else = error.
    if !out.status.success() && !(cmd == "dnf" && code == 100) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{cmd} exited {code}: {}", stderr.chars().take(300).collect::<String>()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Collect pending updates for the detected package manager.
pub async fn collect(manager: &str) -> Result<Vec<PendingUpdate>, String> {
    match manager {
        "apt" => {
            // Refresh metadata best-effort (needs root on most hosts; ignore failure
            // and parse against the existing cache — stale data beats no data).
            let _ = run_collect("apt-get", &["update", "-qq"]).await;
            let out = run_collect("apt", &["list", "--upgradable"]).await?;
            Ok(parse_apt_upgradable(&out))
        }
        "dnf" => {
            let pending = run_collect("dnf", &["-q", "check-update"]).await?;
            // Security list failure must not kill the report — degrade to unflagged.
            let security = run_collect("dnf", &["-q", "updateinfo", "list", "security"])
                .await
                .unwrap_or_default();
            Ok(parse_dnf(&pending, &security))
        }
        "zypper" => {
            let out = run_collect("zypper", &["--non-interactive", "-x", "list-updates"]).await?;
            Ok(parse_zypper(&out))
        }
        _ => Ok(Vec::new()),
    }
}

/// Assemble the final report from a collect outcome.
pub fn build_report(manager: &str, collected: Result<Vec<PendingUpdate>, String>) -> InventoryReport {
    let (updates, error) = match collected {
        Ok(u) => (cap_updates(u), None),
        Err(e) => (Vec::new(), Some(e)),
    };
    InventoryReport {
        manager: manager.to_string(),
        collected_at: chrono::Utc::now(),
        error,
        updates,
    }
}

use crate::conn::ConnCommand;
use crate::protocol::{Message, MessageType};

/// Build the signed-envelope message and queue it on the connection.
/// (The conn layer signs on send, same as telemetry.)
pub async fn send_report(cmd_tx: &tokio::sync::mpsc::Sender<ConnCommand>, report: InventoryReport) {
    let msg = Message::new(
        MessageType::InventoryReport,
        serde_json::to_value(&report).unwrap_or_default(),
    );
    if cmd_tx.send(ConnCommand::Send(msg)).await.is_err() {
        tracing::warn!("inventory report dropped: connection channel closed");
    }
}

/// Independent task: collect at startup (after a short delay) then on interval.
/// Mirrors CheckScheduler: survives reconnects, shuts down on the watch flag.
pub struct InventoryScheduler {
    cmd_tx: tokio::sync::mpsc::Sender<ConnCommand>,
    interval_secs: u64,
}

impl InventoryScheduler {
    pub fn new(cmd_tx: tokio::sync::mpsc::Sender<ConnCommand>, interval_secs: u64) -> Self {
        // Guard against a 0 interval hot-loop (same hazard noted in checks.rs).
        Self { cmd_tx, interval_secs: interval_secs.max(60) }
    }

    pub async fn run(self, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        // Startup delay: let the WS connection establish first.
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(120)) => {}
            _ = shutdown_rx.changed() => return,
        }

        let mut timer = tokio::time::interval(Duration::from_secs(self.interval_secs));
        // First tick fires immediately → that is the startup collection.
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    let manager = detect_manager();
                    let report = build_report(manager, collect(manager).await);
                    tracing::info!(
                        manager,
                        updates = report.updates.len(),
                        error = report.error.is_some(),
                        "inventory report collected"
                    );
                    send_report(&self.cmd_tx, report).await;
                }
                _ = shutdown_rx.changed() => {
                    tracing::info!("inventory scheduler shutting down");
                    break;
                }
            }
        }
    }
}

/// One pending package update.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PendingUpdate {
    pub package: String,
    pub current: String,
    pub candidate: String,
    pub is_security: bool,
    pub source: String,
}

/// The full report payload sent as `inventory.report`.
#[derive(Debug, Clone, Serialize)]
pub struct InventoryReport {
    /// "apt" | "dnf" | "zypper" | "unsupported"
    pub manager: String,
    pub collected_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub updates: Vec<PendingUpdate>,
}

/// Reports are capped to this many rows, security-first.
pub const MAX_UPDATES: usize = 2_000;

/// Sort security-first then alphabetically, truncate to MAX_UPDATES.
pub fn cap_updates(mut updates: Vec<PendingUpdate>) -> Vec<PendingUpdate> {
    updates.sort_by(|a, b| {
        b.is_security
            .cmp(&a.is_security)
            .then_with(|| a.package.cmp(&b.package))
    });
    updates.truncate(MAX_UPDATES);
    updates
}

/// Parse `apt list --upgradable` output. Lines look like:
/// `openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]`
/// Security flag = source pocket contains "-security".
pub fn parse_apt_upgradable(stdout: &str) -> Vec<PendingUpdate> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            // Skip the "Listing..." header, warnings, blanks.
            // Debian package names cannot contain '/', so the first slash is
            // always the name/source separator.
            let (name, rest) = line.split_once('/')?;
            let mut fields = rest.split_whitespace();
            let source = fields.next()?;
            let candidate = fields.next()?;
            // current version sits inside "[upgradable from: X]"
            let current = line
                .split_once("upgradable from:")
                .map(|(_, c)| c.trim_end_matches(']').trim().to_string())
                .unwrap_or_default();
            if name.is_empty() || candidate.is_empty() {
                return None;
            }
            Some(PendingUpdate {
                package: name.to_string(),
                current,
                candidate: candidate.to_string(),
                is_security: source.contains("-security"),
                source: source.to_string(),
            })
        })
        .collect()
}

/// Parse `dnf -q check-update` + `dnf -q updateinfo list security` output.
/// check-update lines: `name.arch  version  repo` — stop at "Obsoleting Packages".
/// Security flag: any security-list NEVRA starts with `{name}-`.
/// dnf check-update does not print the installed version → `current` is empty.
pub fn parse_dnf(check_update: &str, security_list: &str) -> Vec<PendingUpdate> {
    let security_nevras: Vec<&str> = security_list
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .collect();

    let mut updates = Vec::new();
    for line in check_update.lines() {
        let line = line.trim();
        if line.eq_ignore_ascii_case("Obsoleting Packages") {
            break;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 {
            continue;
        }
        // name.arch → name (arch is the suffix after the LAST dot)
        let name = match fields[0].rsplit_once('.') {
            Some((n, _arch)) if !n.is_empty() => n,
            _ => continue,
        };
        let prefix = format!("{name}-");
        updates.push(PendingUpdate {
            package: name.to_string(),
            current: String::new(),
            candidate: fields[1].to_string(),
            is_security: security_nevras.iter().any(|n| n.starts_with(&prefix)),
            source: fields[2].to_string(),
        });
    }
    updates
}

/// Parse `zypper --non-interactive -x list-updates` XML without an XML crate:
/// scan `<update ...>` elements for name/edition/edition-old, and the following
/// `<source ... alias="..."/>` for the repo. Attribute extraction by simple
/// string search — zypper emits one attribute spelling, fixtures lock it in.
/// Phase-1 limitation: zypper rows are never security-flagged (per-patch
/// package mapping needs N× `zypper info -t patch`, deferred).
pub fn parse_zypper(xml: &str) -> Vec<PendingUpdate> {
    fn attr(tag: &str, name: &str) -> Option<String> {
        let needle = format!("{name}=\"");
        let start = tag.find(&needle)? + needle.len();
        let end = tag[start..].find('"')? + start;
        Some(tag[start..end].to_string())
    }

    let mut updates = Vec::new();
    for raw in xml.split('<') {
        if raw.starts_with("source") {
            if let Some(alias) = attr(raw, "alias") {
                // Patch the most recent update row (source follows its update tag).
                if let Some(u) = updates.last_mut() {
                    let u: &mut PendingUpdate = u;
                    if u.source.is_empty() {
                        u.source = alias;
                    }
                }
            }
        } else if raw.starts_with("update ") {
            if attr(raw, "kind").as_deref() != Some("package") {
                continue;
            }
            let (Some(name), Some(edition)) = (attr(raw, "name"), attr(raw, "edition")) else {
                continue;
            };
            updates.push(PendingUpdate {
                package: name,
                current: attr(raw, "edition-old").unwrap_or_default(),
                candidate: edition,
                is_security: false,
                source: String::new(),
            });
        }
    }
    updates
}

#[cfg(test)]
mod tests {
    use super::*;

    const APT_FIXTURE: &str = "\
Listing... Done
openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
nginx/jammy-updates 1.18.0-6ubuntu14.6 amd64 [upgradable from: 1.18.0-6ubuntu14.4]
libssl3/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]

WARNING: apt does not have a stable CLI interface. Use with caution in scripts.
";

    #[test]
    fn test_parse_apt_upgradable() {
        let updates = parse_apt_upgradable(APT_FIXTURE);
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[0].package, "openssl");
        assert_eq!(updates[0].current, "3.0.2-0ubuntu1.15");
        assert_eq!(updates[0].candidate, "3.0.2-0ubuntu1.18");
        assert!(updates[0].is_security);
        assert_eq!(updates[0].source, "jammy-security");
        assert_eq!(updates[1].package, "nginx");
        assert!(!updates[1].is_security);
    }

    #[test]
    fn test_parse_apt_empty_and_garbage() {
        assert!(parse_apt_upgradable("").is_empty());
        assert!(parse_apt_upgradable("Listing... Done\n\n").is_empty());
    }

    #[test]
    fn test_cap_updates_security_first() {
        let mk = |name: &str, sec: bool| PendingUpdate {
            package: name.into(),
            current: "1".into(),
            candidate: "2".into(),
            is_security: sec,
            source: "s".into(),
        };
        let capped = cap_updates(vec![mk("zz", false), mk("aa", true), mk("mm", false)]);
        assert_eq!(capped[0].package, "aa"); // security first
        assert_eq!(capped[1].package, "mm"); // then alpha
    }

    const DNF_CHECK_UPDATE_FIXTURE: &str = "\
curl.x86_64                          7.76.1-26.el9_3.2                 baseos
kernel.x86_64                        5.14.0-362.18.1.el9_3             baseos
nginx.x86_64                         1:1.20.1-14.el9_2.1               appstream
Obsoleting Packages
old-pkg.x86_64                       1.0-1.el9                         baseos
";

    const DNF_SECURITY_FIXTURE: &str = "\
RHSA-2024:0042 Important/Sec. curl-7.76.1-26.el9_3.2.x86_64
RHSA-2024:0099 Moderate/Sec.  kernel-5.14.0-362.18.1.el9_3.x86_64
";

    #[test]
    fn test_parse_dnf_check_update() {
        let updates = parse_dnf(DNF_CHECK_UPDATE_FIXTURE, DNF_SECURITY_FIXTURE);
        // Obsoleting Packages section excluded
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[0].package, "curl");
        assert_eq!(updates[0].candidate, "7.76.1-26.el9_3.2");
        assert_eq!(updates[0].source, "baseos");
        assert!(updates[0].is_security);
        assert!(updates[1].is_security); // kernel in security list
        assert!(!updates[2].is_security); // nginx not in security list
        // dnf check-update doesn't expose the installed version
        assert_eq!(updates[0].current, "");
    }

    const ZYPPER_XML_FIXTURE: &str = r#"<?xml version='1.0'?>
<stream>
<update-status version="0.6">
<update-list>
<update name="curl" edition="8.0.1-150600.4.6.1" edition-old="8.0.1-150600.4.3.1" arch="x86_64" kind="package">
<source url="http://download.opensuse.org" alias="repo-sle-update"/>
</update>
<update name="vim" edition="9.1.0-150600.1.1" edition-old="9.0.0-150500.1.1" arch="x86_64" kind="package">
<source url="http://download.opensuse.org" alias="repo-oss"/>
</update>
</update-list>
</update-status>
</stream>"#;

    #[test]
    fn test_parse_zypper_updates() {
        let updates = parse_zypper(ZYPPER_XML_FIXTURE);
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].package, "curl");
        assert_eq!(updates[0].current, "8.0.1-150600.4.3.1");
        assert_eq!(updates[0].candidate, "8.0.1-150600.4.6.1");
        assert_eq!(updates[0].source, "repo-sle-update");
        // Accepted phase-1 limitation: zypper rows are never security-flagged.
        assert!(!updates[0].is_security);
    }

    #[test]
    fn test_parse_apt_line_with_extra_slash_in_remainder() {
        // A '/' later in the line (e.g. in the bracket text) must not break parsing.
        let out = parse_apt_upgradable(
            "weird/pocket-security 2.0 amd64 [upgradable from: 1.0/beta]\n",
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].package, "weird");
        assert_eq!(out[0].current, "1.0/beta");
        assert!(out[0].is_security);
    }

    #[test]
    fn test_parse_zypper_malformed_xml_is_safe() {
        // Unterminated attribute quote and stray tags: no panic, no bogus rows.
        // The broken <update name="broken edition="1.0 row has no kind attribute,
        // so attr(raw, "kind") returns None (≠ Some("package")) and is skipped
        // immediately — the attr helper never touches name/edition on that segment.
        // The well-formed "ok" row is still parsed and source is applied normally.
        let malformed = r#"<stream><update-list>
<update name="broken edition="1.0
<update name="ok" edition="2.0" edition-old="1.9" kind="package">
<source alias="repo-x"/>
</update-list>"#;
        let out = parse_zypper(malformed);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].package, "ok");
        assert_eq!(out[0].source, "repo-x");
    }

    #[test]
    fn test_build_report_unsupported() {
        let report = build_report("unsupported", Ok(Vec::new()));
        assert_eq!(report.manager, "unsupported");
        assert!(report.updates.is_empty());
        assert!(report.error.is_none());
    }

    #[test]
    fn test_build_report_error() {
        let report = build_report("apt", Err("apt-get exploded".into()));
        assert_eq!(report.manager, "apt");
        assert_eq!(report.error.as_deref(), Some("apt-get exploded"));
        assert!(report.updates.is_empty());
    }

    #[test]
    fn test_build_report_caps() {
        let many: Vec<PendingUpdate> = (0..3000)
            .map(|i| PendingUpdate {
                package: format!("pkg{i}"),
                current: "1".into(),
                candidate: "2".into(),
                is_security: i % 2 == 0,
                source: "s".into(),
            })
            .collect();
        let report = build_report("apt", Ok(many));
        assert_eq!(report.updates.len(), MAX_UPDATES);
        assert!(report.updates[0].is_security); // security sorted first
    }

    #[tokio::test]
    async fn test_report_message_lands_on_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let report = build_report("apt", Ok(vec![]));
        send_report(&tx, report).await;
        match rx.recv().await {
            Some(crate::conn::ConnCommand::Send(msg)) => {
                assert_eq!(msg.msg_type, crate::protocol::MessageType::InventoryReport);
                assert_eq!(msg.payload["manager"], "apt");
            }
            _ => panic!("expected ConnCommand::Send"),
        }
    }
}
