//! Monitoring-check executor: poll definitions from the manager, run them on a
//! per-interval schedule, push `sm_check_*` results to VictoriaMetrics.
//! Runs as an independent task, decoupled from the WebSocket connection.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::watch;
use uuid::Uuid;

use crate::error::{AgentError, Result};
use crate::exec::{self, Interpreter};
use crate::metrics::MetricsBuilder;
use crate::victoria::VictoriaClient;

/// A monitoring-check definition as served by `GET /api/agent/checks`.
#[derive(Debug, Clone, Deserialize)]
pub struct CheckDef {
    pub id: Uuid,
    pub metric_name: String,
    pub check_type: Interpreter,
    pub script: String,
    pub interval_secs: u64,
}

/// Poll the manager for the checks that apply to this agent.
pub async fn poll_checks(
    client: &reqwest::Client,
    manager_base: &str,
    api_token: &str,
) -> Result<Vec<CheckDef>> {
    #[derive(Deserialize)]
    struct Wrapper {
        checks: Vec<CheckDef>,
    }

    let url = format!("{}/api/agent/checks", manager_base.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .bearer_auth(api_token)
        .send()
        .await
        .map_err(|e| AgentError::Connection(format!("check poll request failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(AgentError::Connection(format!(
            "check poll failed: HTTP {status}"
        )));
    }

    let wrapper: Wrapper = resp
        .json()
        .await
        .map_err(|e| AgentError::Protocol(format!("invalid checks response: {e}")))?;
    Ok(wrapper.checks)
}

/// Pure: which checks are due to run now (never-run, or interval elapsed).
pub fn due_checks<'a>(
    defs: &'a [CheckDef],
    last_run: &HashMap<Uuid, Instant>,
    now: Instant,
) -> Vec<&'a CheckDef> {
    defs.iter()
        .filter(|d| match last_run.get(&d.id) {
            None => true,
            Some(&t) => now.saturating_duration_since(t) >= Duration::from_secs(d.interval_secs),
        })
        .collect()
}

/// Pure: parse the last non-empty stdout line as f64 (None if not numeric).
pub fn parse_value(stdout: &str) -> Option<f64> {
    stdout
        .lines()
        .map(|l| l.trim())
        .rev()
        .find(|l| !l.is_empty())
        .and_then(|l| l.parse::<f64>().ok())
}

/// Execute one check and push its result metrics to VictoriaMetrics.
pub async fn run_check(
    def: &CheckDef,
    timeout_secs: u64,
    vm: &VictoriaClient,
    mb: &MetricsBuilder,
) {
    let env = HashMap::new();
    let result = exec::execute_script(&def.script, def.check_type, timeout_secs, &env).await;
    let value = parse_value(&result.stdout);
    let text = mb.build_check(&def.metric_name, result.exit_code, value, result.duration_ms);
    vm.push(&text).await;
}

/// Removes a check id from the in-flight set when dropped, so a check task that
/// panics can't leave its id stuck (which would permanently skip that check).
struct InflightGuard {
    set: Arc<Mutex<HashSet<Uuid>>>,
    id: Uuid,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        // Never unwrap() a poisoned lock in Drop — a panic-in-drop would abort.
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.id);
        }
    }
}

/// Independent scheduler task: refresh definitions, dispatch due checks.
pub struct CheckScheduler {
    client: reqwest::Client,
    manager_base: String,
    api_token: String,
    vm: VictoriaClient,
    mb: MetricsBuilder,
    poll_interval_secs: u64,
    command_timeout_secs: u64,
}

impl CheckScheduler {
    pub fn new(
        manager_base: String,
        api_token: String,
        vm: VictoriaClient,
        mb: MetricsBuilder,
        poll_interval_secs: u64,
        command_timeout_secs: u64,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client build");
        Self {
            client,
            manager_base,
            api_token,
            vm,
            mb,
            poll_interval_secs,
            command_timeout_secs,
        }
    }

    /// Run until `shutdown_rx` flips. Retains last-known defs across poll errors.
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut defs = match poll_checks(&self.client, &self.manager_base, &self.api_token).await {
            Ok(d) => {
                tracing::info!("loaded {} monitoring checks", d.len());
                d
            }
            Err(e) => {
                tracing::warn!("initial check poll failed: {e}");
                Vec::new()
            }
        };

        let mut poll_timer = tokio::time::interval(Duration::from_secs(self.poll_interval_secs));
        let mut tick_timer = tokio::time::interval(Duration::from_secs(1));
        poll_timer.tick().await; // consume immediate tick
        tick_timer.tick().await;

        let mut last_run: HashMap<Uuid, Instant> = HashMap::new();
        let inflight: Arc<Mutex<HashSet<Uuid>>> = Arc::new(Mutex::new(HashSet::new()));

        loop {
            tokio::select! {
                _ = poll_timer.tick() => {
                    match poll_checks(&self.client, &self.manager_base, &self.api_token).await {
                        Ok(d) => {
                            defs = d;
                            // Drop schedule state for checks that no longer exist
                            // server-side so `last_run` can't grow unbounded.
                            last_run.retain(|id, _| defs.iter().any(|d| &d.id == id));
                        }
                        Err(e) => tracing::warn!(
                            "check poll failed, retaining {} defs: {e}", defs.len()
                        ),
                    }
                }
                _ = tick_timer.tick() => {
                    let now = Instant::now();
                    for def in due_checks(&defs, &last_run, now) {
                        let guard = {
                            let mut set = inflight.lock().unwrap();
                            if set.contains(&def.id) {
                                tracing::debug!("check {} still running, skipping", def.metric_name);
                                continue;
                            }
                            set.insert(def.id);
                            InflightGuard { set: inflight.clone(), id: def.id }
                        };
                        last_run.insert(def.id, now);
                        let timeout_secs =
                            self.command_timeout_secs.min(def.interval_secs).max(1);
                        let def = def.clone();
                        let vm = self.vm.clone();
                        let mb = self.mb.clone();
                        tokio::spawn(async move {
                            // Held for the task's lifetime; drops the id from `inflight`
                            // on completion OR panic.
                            let _guard = guard;
                            run_check(&def, timeout_secs, &vm, &mb).await;
                        });
                    }
                }
                _ = shutdown_rx.changed() => {
                    tracing::info!("check scheduler shutting down");
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(id: u128, interval: u64) -> CheckDef {
        CheckDef {
            id: Uuid::from_u128(id),
            metric_name: format!("m{id}"),
            check_type: Interpreter::Bash,
            script: "echo 1".into(),
            interval_secs: interval,
        }
    }

    #[test]
    fn test_due_never_run_is_due() {
        let defs = vec![def(1, 60)];
        let due = due_checks(&defs, &HashMap::new(), Instant::now());
        assert_eq!(due.len(), 1);
    }

    #[test]
    fn test_due_not_elapsed_is_skipped() {
        let defs = vec![def(1, 300)];
        let now = Instant::now();
        let mut last = HashMap::new();
        last.insert(Uuid::from_u128(1), now);
        assert!(due_checks(&defs, &last, now).is_empty());
    }

    #[test]
    fn test_due_elapsed_is_due() {
        let defs = vec![def(1, 1)];
        let now = Instant::now();
        let mut last = HashMap::new();
        last.insert(Uuid::from_u128(1), now - Duration::from_secs(2));
        assert_eq!(due_checks(&defs, &last, now).len(), 1);
    }

    #[test]
    fn test_parse_value_variants() {
        assert_eq!(parse_value("42"), Some(42.0));
        assert_eq!(parse_value("3.14\n"), Some(3.14));
        assert_eq!(parse_value("  7.5  \n"), Some(7.5));
        assert_eq!(parse_value("line1\nline2\n88"), Some(88.0));
        assert_eq!(parse_value("not a number"), None);
        assert_eq!(parse_value(""), None);
        assert_eq!(parse_value("\n\n"), None);
    }

    #[test]
    fn test_check_def_deserializes() {
        let json = r#"{"id":"00000000-0000-0000-0000-000000000001",
            "metric_name":"disk_pct","check_type":"python",
            "script":"print(1)","interval_secs":120}"#;
        let d: CheckDef = serde_json::from_str(json).unwrap();
        assert_eq!(d.metric_name, "disk_pct");
        assert_eq!(d.check_type, Interpreter::Python3);
        assert_eq!(d.interval_secs, 120);
    }
}
