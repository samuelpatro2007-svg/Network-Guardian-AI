# Network Guardian AI - detailed usage

> Commands, run files, live view, enforced blocking, API and demo script. Overview: [README](../README.md).

A host-based intrusion detection prototype for macOS. A Random Forest trained on
**CIC-IDS2017** scores live network flows captured with Scapy, groups alerts into
incidents, decides what to do (show / notify / recommend a block), and shows everything
on a local dashboard. Student project, VIT Vellore.

> **Safety:** attack test traffic may only target machines you own (your Mac, a VM on a
> host-only network, your own devices on a private hotspot). Capture is non-promiscuous
> (own traffic only). Blocking is a **dry run by default**: proposed `pf` rules are printed and
> logged. Real blocking needs `response/enforcer.py --enforce`, and is limited to the VM network
> with confirmation and expiry.

## Pipeline

```
packets (Scapy, en0 / bridge100)
  -> packet_parser -> flow_table (CICFlowMeter conventions, 120 s timeout, wall-clock age sweep)
  -> flow_features (53 features, hand-verified) -> Preprocessor (signed log + scaler)
  -> detector RF (p >= 0.3 low, >= 0.5 urgent) -> classifier RF (attack family)
  -> incidents (per remote, 300 s inactivity gap) -> decision engine
     (SHOW / NOTIFY / RECOMMEND_BLOCK; protected gateway, DNS, own IP never blocked)
  -> CSV + JSON run files -> SQLite -> Flask API -> dashboard
```

## Setup

```bash
cd network-guardian-ai
python3.13 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

Packet capture needs BPF permissions (Wireshark's ChmodBPF). The trained models are in
`models/` (`detection_rf.joblib`, `classifier_rf.joblib`, `scaler.joblib`,
`benign_profile.json`). Run every command from the project root, with `python -m`.

## Run

| What | Command |
|---|---|
| **Everything at once: detector + live dashboard** | `python -m guardian --iface en0 --duration 900` (`--iface bridge100` for VM tests; `--stop-dashboard`, `--no-browser`, `--port`). The dashboard keeps running after the capture so it can show the final run; Ctrl+C stops it |
| All self-tests (one PASS/FAIL table) | `python -m tests.run_all` |
| Dashboard browser check (headless Chrome) | `python -m tests.check_dashboard` |
| Interactive live dashboard test (real time, CDP) | `python -m tests.check_live_ui` |
| Performance test (writes `docs/performance.md`) | `python -m tests.performance` |
| Live detection, normal traffic | `python -m inference.live_detect --duration 300 --scope own` |
| Live detection, VM attack tests | `python -m inference.live_detect --iface bridge100 --scope own --duration 600` |
| Check a run's files (W-2) | `python -m risk.pipeline --check <stamp>` |
| Dashboard + API | `python -m api.app`, then open http://127.0.0.1:8050 (dark theme by default; the sun/moon button toggles light; `?run=<stamp>`, `?alert=<row>`, `?theme=light` options) |
| Import runs into SQLite only | `python -m db.store` |
| Proposed blocks for a run (dry run: exactly the enforcer's pfctl commands) | `python -m response.blocker <stamp>` |
| Account for every probe of a scan run | `python -m risk.account_scan <stamp>` |
| **Enforced** block of the VM (root, typed `yes`, expires) | `sudo venv/bin/python -m response.enforcer --enforce --ip 192.168.128.2 --ttl 600` |
| Clear leftovers of a killed enforcer run | `sudo venv/bin/python -m response.enforcer --cleanup` |
| pf status and the guardian anchor | `python -m response.enforcer --status` |
| Show the protected list | `python -m risk.decide --show-protected en0` |
| destination_port reliance test | `python -m explain.port_reliance` (writes `docs/port_reliance.md`) |

Each live run writes these files to `data/live/`:
- `live_<stamp>.csv`: every scored flow;
- `decisions_<stamp>.csv` and `incidents_<stamp>.csv`;
- `runinfo_<stamp>.json`: interface, IPs, gateway, DNS and settings.

**Live view:** while `live_detect` runs, it also writes `livestate_<stamp>.json` after every
1 s batch. With **Auto refresh** on (header switch; 2, 3 or 5 s; "Updated N s ago"), the dashboard
checks `/api/live`:
- KPIs count up in place; the charts add points without being redrawn; the filter, sort, scroll
  position and selected alert are kept. New alert rows and new or escalated incidents fade in,
  with "+N new" chips on the panel titles.
- Clicking a live alert computes its Model contribution from the live CSV.
- Pausing keeps the view; resuming refreshes at once. After 3 failed polls the page stops polling
  and offers **Reconnect**.
- A red **LIVE** badge appears, and the dashboard switches to the running capture unless you
  picked another run yourself.
- KPIs, chart, incidents (marked open or final), proposed blocks, the latest 200 alerts and
  decisions update live.
- When the capture ends, the run is imported automatically and its full view, with
  explanations, appears, with a "Capture ended" banner showing the final counts.
- If the dashboard server stops (or cannot be reached), a warning banner says so: the
  numbers on screen are then the last live update, not the final results.
- Each run-info file records the git commit the capture ran with, and whether there were
  uncommitted changes.

`data/live/` holds your own network endpoints, so keep it private (it is in `.gitignore`).

Settings are in `config.yaml`: threshold 0.3, urgent 0.5, N 10, gap 300 s, margin 2 s and
notification cap 5 per minute, block expiry 600 s (used by both the dry-run proposal and the enforcer). The defaults are the validated values. `live_detect` warns
and records it if any setting is changed.

The dashboard's read-only **Settings** panel shows each value three ways: in `config.yaml`
(used by the next capture), the validated value, and the value the selected run actually
used (from its run-info file).

## Enforced blocking (Phase 12)

Blocking is a dry run by default. `response/enforcer.py --enforce` really blocks, within
hard limits that are checked in code and in the self-test:
- **Scope:** only `192.168.128.0/24`, the VM host-only network. Protected addresses are
  always refused: own IPs, gateway, DNS, broadcast, multicast, loopback and link-local.
- **Confirmation:** every block needs a typed `yes`.
- **Expiry:** every block expires (default 600 s).
- **Cleanup:** on exit, Ctrl+C, SIGTERM or a closed terminal (SIGHUP), every guardian entry
  is removed and pf goes back to its original state. If pf was disabled before, the tool
  releases the reference token it took with `pfctl -E`.
- **Runs as root:** the enforcer runs as root, so this cleanup works even after the terminal
  is gone.
- **Start-up check:** every start first clears leftovers of an earlier run that died without
  cleanup (logged as `stale_cleanup`). Expiry times are kept in `data/live/blocks_state.json`.
- **Limitation:** SIGKILL, a crash or a power loss cannot be caught. A block then stays until
  the next start or `--cleanup`.
- **pf use:** only the anchor `com.apple/guardian` is touched. The main ruleset and
  `/etc/pf.conf` are never flushed, reloaded or edited, and `-F all` is never used.
- **Audit:** every action goes to `data/live/blocks_audit.csv`.

Live test procedure (B-1 to B-4): `blocking_test.md`.

**Emergency cleanup** (empties only the guardian anchor):
`sudo pfctl -a com.apple/guardian -F rules; sudo pfctl -a com.apple/guardian -F Tables`.
Prefer `sudo venv/bin/python -m response.enforcer --cleanup`, which also logs the clean-up
and releases a dead run's pf token.

## API

`GET /api/runs`, `/api/runs/<stamp>/summary` (includes the code commit), `/timeline`, `/incidents`,
`/decisions`, `/alerts`, `/alerts/<row_id>/explain`, `/blocks`; `GET /api/live` (includes the code commit),
`/api/live/<stamp>/alerts/<row_id>/contrib|explain`; `POST /api/reimport`.

**Charts:**
- **Alert trend:** urgent and low lines per time bucket (5 s for runs under 5 min, 15 s under
  20 min, otherwise 1 min), zero-filled, by flow end time, with a linear / log toggle.
- **Spike marker (visual aid only, not a detection rule):** a bucket with at least 5 alerts and
  at least 3× the median of the previous 10 buckets.
- **Traffic:** flows scored per bucket, on the same time axis.

## Key results

- **Offline (CIC-IDS2017 test set):** two-stage macro F1 0.938. The detector at threshold
  0.3 has 329 false alarms and 72 missed attacks in 499,352 test flows.
- **Live false alarms on normal browsing:** 0.11 to 0.36% of own flows, all low tier. They
  are mostly LAN discovery traffic (mDNS, DHCP), which barely appears in the 2017 data:
  dataset shift.
- **nmap SYN scan of the Mac from a VM:** 1,000 of 1,000 scan flows urgent PortScan, one
  incident, final decision RECOMMEND_BLOCK. Decision latency 122.9 s (limit 125 s).
- **Slow connect scan (`nmap -sT -T2`, about 7 minutes):** stayed **one** incident,
  RECOMMEND_BLOCK, latency 121.2 s.
- **Run 5 (15 min browsing, hostel Wi-Fi):** 0 RECOMMEND_BLOCK (pass). One NOTIFY: a LAN host
  repeatedly sent SYNs to the Mac's closed port 8002 (8 urgent alerts, possible probe, not
  confirmable). With one port it stays below N = 10, so no block was recommended. False alarms: 0.86% counting
  every alert, 0.29% without the possible probes (`python -m risk.evaluate_run5`).
- **Benign-only anomaly detection (Isolation Forest, autoencoder):** tested with rules set
  in advance. It added no coverage at a 0.05% false-alarm budget, so it was not kept.

## Performance (`performance.md`)

Full scoring path plus the incident/decision pipeline, single process (`n_jobs=1`, as in
live capture):

| Batch size | Flows/s | Slowest batch |
|---:|---:|---:|
| 1 | 262 | 28.9 ms |
| 100 | 11,146 | 10.2 ms |
| 1,000 | 23,697 | 43.0 ms |
| 10,000 | 27,147 | 373 ms |

Peak memory is 407 MB. Both targets, set before the run, pass: at least 5,000 flows/s at
batch 1,000, and each batch of 1,000 in under 1 s.

## Known limitations

- **Stealth mode blind spot:** with the macOS firewall's stealth mode on, dropped probes
  become 1-packet flows, which are skipped.
- **IPv6 is not parsed.** On a phone hotspot about a third of own traffic is IPv6, so it is
  invisible to the detector.
- **IP fragments** are skipped, not inspected.
- **Capture drops under load:** a 1,000-probe scan burst lost 58 probes with the dashboard open, and 0
  without it (one A/B pair, `docs/capture_drops.md`); the kernel dropped 116 packets (5.10%). The
  dropped-packet counter is now recorded for every run (yellow dashboard banner if > 0), and the capture
  buffer was raised from 64 KB to 512 KB. Re-test run 20261030_004404: 1,000 / 1,000 scored, 0 dropped
  with the dashboard open -> mitigation works (step (b) PASS).
- **Capture failure is loud:** any exception in the capture loop -> `CAPTURE FAILED: <reason>`, exit
  code 2, live state `capture_state "failed"`, red dashboard banner; guardian keeps the dashboard up.
- **Detection delay:** short scan flows are scored about 122 s after their probe, because
  of the 120 s flow timeout.
- **Explanations:** the "Model contribution" tab uses the Random Forest's own decision
  paths (tree-path/Saabas method, p = bias + contributions, exact). These are not Shapley
  values. The "Distance from benign" tab is not model attribution.
- **Reliance on `destination_port`:** the detector relies heavily on it. Shuffling the port
  across validation rows raised missed attacks from 6 to 312 (+5,103%) and false alarms
  from 81 to 3,315, mostly in DoS (see `docs/port_reliance.md`). Attackers can choose
  ports, so this is a weakness.
  With a model trained on the fit part only (held-out validation), shuffling the port
  raised missed attacks from 29 to 392. Retraining without the port gave 53 missed (+83%)
  and 181 false alarms (+46%), so this model needs the port (pre-set limit: +20%).
- **Generalisation:** the random train/test split is optimistic. Evaluating on
  CSE-CIC-IDS2018 is future work.

## 5-minute demo script

1. **Tests (2 min):** `python -m tests.run_all`. Show the 22 / 22 PASS table.
2. **Dashboard (1 min):** `python -m api.app`, then open http://127.0.0.1:8050.
   - Select run `20261027_161038` (SYN scan).
   - Show the tiles: 1,000 alerts, 1 incident, RECOMMEND_BLOCK.
   - Show the chart and the incident row (993 inbound ports).
   - Show the **Proposed blocks** panel with the pf rule and its expiry. Point out that it
     is a dry run, never executed.
   - Click an alert to show the top-5 explanation.
3. **Slow scan run (30 s):** select `20261027_170042`.
   - About 7 minutes of probes form **one** incident.
   - The decisions table shows NOTIFY first, then RECOMMEND_BLOCK 4 s later.
4. **Live (2.5 min):**
   - Terminal 1: `python -m guardian --iface bridge100 --duration 240`. This starts the
     detector and opens the dashboard, which switches to the capture with a red **LIVE** badge.
   - Then, in the VM (host-only, target the Mac only):
     `nmap -sS -Pn 192.168.128.1`.
   - While waiting about 2 minutes for the 120 s flow timeout, explain the pipeline and
     the safety rules. Then the urgent alerts and a `[DECISION] RECOMMEND_BLOCK` line appear.
5. **Wrap-up (30 s):** when the capture ends, the dashboard imports the run by itself and shows
   the full view with explanations. Show the Settings panel.
   Close with the limitations above.

## Project layout

```
inference/  live capture, flow table, 53 features, scoring, live_detect
risk/       incidents, decision engine, pipeline, evaluations (Q1, Q2, E-3)
db/         SQLite event database      api/      Flask API + dashboard (static/index.html)
response/   dry-run pf blocker         explain/  benign-distance explanations
models/     trained models + training scripts     anomaly/  Phase 9 (not kept)
tests/      run_all.py                 config.yaml, guardian_config.py
docs/DECISION_RECORD.md   full decision log with the evidence and the rules set before each test
```
