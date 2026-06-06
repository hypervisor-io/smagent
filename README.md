# smagent

The ServerManager.ai host agent. A single static-ish Rust binary that sits on a
server, keeps a WebSocket open to the gateway, and does what the control plane
tells it to, within limits it enforces itself.

The agent never listens on a port. All traffic is outbound: one WebSocket to
the gateway, HTTPS to the manager API for enrollment and check definitions,
and an optional metrics push to VictoriaMetrics. If the gateway goes away the
agent keeps running, keeps collecting, and reconnects with backoff.

## What it actually does

- **Telemetry.** A full system snapshot every 60s and a lightweight live tick
  every second (CPU, memory, disk, network). CPU is sampled from a persistent
  sysinfo handle, not a fresh one per tick. Fresh handles have no delta and
  report garbage. Learned that the hard way.
- **Command execution.** Runs commands dispatched from the dashboard, subject
  to the allowlist/blocklist regexes in config. Results stream back with exit
  code, stdout, stderr.
- **Monitoring checks.** Polls the manager for check definitions (bash or
  python3), runs them on their own schedule, pushes `sm_check_*` series to
  VictoriaMetrics. This runs in its own task, deliberately decoupled from the
  WebSocket. A gateway outage must not stop monitoring.
- **Package inventory.** Every 12 hours, collects pending OS updates
  (apt, dnf, zypper) with a security flag and reports them for the patch
  compliance dashboard. Read-only queries; the agent never installs anything
  on its own.
- **Remote shell.** PTY sessions for the dashboard terminal. Idle sessions
  are reaped after 30 minutes.
- **Self-update.** Downloads a new binary, verifies the checksum, atomically
  swaps it, keeps the previous one for rollback.
- **Network discovery.** On request, reports established connections and
  listening sockets so the manager can draw the topology map.

Every message in either direction is a signed envelope: Ed25519 over the
canonical JSON of `{id, ts, type, payload}`. Messages older than 30 seconds
are rejected. The agent ignores anything that doesn't parse as a properly
signed protocol message.

## Install

The normal path is the one-line installer from the dashboard (Fleet >
Generate Installer Command). It downloads the binary, writes a systemd unit,
and enrolls with a one-time token. You don't need anything below unless
you're doing it by hand or developing.

Manual enrollment:

```
smagent enroll --token <one-time-token> --manager-url https://manager.example.com
```

This generates an Ed25519 keypair, registers with the manager, and writes two
files:

- `~/.local/share/servermanager/config.toml` (or `/var/lib/servermanager/` as
  root) with routing and tunables, plaintext
- `credentials` next to it: session token, keys, metrics token. Encrypted,
  chmod 0600.

Then run it:

```
smagent run
# or with an explicit config:
smagent run --config /var/lib/servermanager/config.toml
```

Note for systemd units: `run` does *not* read `SM_CONFIG_PATH`. Pass
`--config` explicitly in `ExecStart` or the daemon will look at the default
path and possibly find a stale file.

## Configuration

Everything lives in `config.toml`. All keys have defaults; an empty file is
valid. The ones you're most likely to touch:

| key | default | |
|---|---|---|
| `manager_url` | `ws://localhost:8787` | gateway WebSocket. `wss://` in production, obviously |
| `telemetry_interval_secs` | 60 | full snapshot cadence |
| `live_interval_secs` | 1 | live tick cadence |
| `command_timeout_secs` | 300 | per-command ceiling |
| `allowlist_patterns` | `[]` | regexes; empty = allow all |
| `blocklist_patterns` | `[]` | regexes; checked even when allowlist is empty |
| `check_poll_interval_secs` | 60 | how often to re-fetch check definitions |
| `inventory_interval_secs` | 43200 | pending-updates collection (floor 60) |
| `update_check_interval_secs` | 300 | self-update poll |
| `victoria_metrics_url` | unset | metrics push target; unset disables push |
| `tags` | `[]` | freeform labels, e.g. `["prod", "web"]` |

Secrets (session token, signing keys, `victoria_metrics_token`) are *not* in
config.toml. They live in the encrypted credentials file, and the enroll
command actively strips them from config if they end up there.

Logging is controlled by `RUST_LOG` (default `info`). `RUST_LOG=debug` is
noisy but tells you exactly what the scheduler tasks are doing.

## Building

```
cargo build --release
```

Produces `target/release/smagent`. Tests:

```
cargo test
```

Unit tests plus wiremock-based integration tests for enrollment and the check
poller. No network access needed; nothing touches a real manager.

## Operational notes

- Agents enrolled before the metrics-token cutover need to re-enroll to get a
  `victoria_metrics_token` and an API token for check polling. The agent
  degrades gracefully without them (logs a warning, disables those tasks) but
  it won't monitor anything.
- Enrolling over plain `http://` works and only warns. Fine for docker-compose
  on a laptop, a terrible idea anywhere else.
- The inventory collector runs `apt-get update -qq` best-effort before
  listing upgrades. Without root that fails silently and it parses the
  existing cache instead, so counts may lag the mirror until something else
  refreshes it.
- zypper hosts report pending updates but not the security flag (patch to
  package mapping needs per-patch queries; not worth N round trips yet).
- One agent process per host. It refuses nothing if you run two, but they'll
  fight over the WebSocket session and you'll see flapping.

## Layout

```
src/
  main.rs        CLI (run / enroll / version)
  nexus.rs       event loop, task supervision
  conn.rs        WebSocket connection, signing, reconnect
  protocol.rs    message envelope + types
  enroll.rs      enrollment flow
  exec.rs        command/script execution
  checks.rs      monitoring check scheduler
  inventory.rs   pending-OS-update collection
  telemetry.rs   system metrics collection
  metrics.rs     VictoriaMetrics line building
  victoria.rs    metrics push client
  shell.rs       PTY session management
  update.rs      self-update with rollback
  discovery.rs   network topology scan
  crypto.rs      keypair + credentials encryption
```
