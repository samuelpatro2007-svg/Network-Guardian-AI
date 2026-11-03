# Network Guardian AI  | | |
|---|---|
| **Student** | Thanuku Samuel Gullison Kishore Patro |
| **Registration No.** | 24BCE0867 |
| **Course** | BCSE308L / BCSE308P — Project (Fall Semester 2026-27) |
| **Guide** | Santhi H |
| **Project type** | Individual project — runs on **live network traffic** |
| **Live website** | https://samuelpatro2007-svg.github.io/Network-Guardian-AI/ |
| **Demo video** | [network_guardian_demo.mov](docs/network_guardian_demo.mov) |

**Machine-learning intrusion detection and prevention on live network traffic: a Random Forest trained
on CIC-IDS2017 scores real flows captured with Scapy, groups alerts into incidents, decides what to do,
and shows it all on a live dashboard.**

![Python 3.13](https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9-F7931E?logo=scikitlearn&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.7-2C3E50)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Tests 22/22](https://img.shields.io/badge/tests-22%2F22%20suites-brightgreen)

> **Individual project — runs on LIVE network traffic, not just an offline dataset.**

![Dashboard: a live nmap scan of the Mac from a host-only VM - 1,000 alerts, 1 incident, RECOMMEND BLOCK after 123 s](docs/images/dashboard.png)

<sub>Dashboard after a real capture (run `20261030_004404`): an nmap SYN scan from a host-only VM
(192.168.128.2) against the Mac (192.168.128.1). Every probe is detected, grouped into one incident,
and a block is recommended (dry run). The gateway/DNS fields of the capture's network are hidden for
privacy. [Full page](docs/images/dashboard_full.png).</sub>

## Demo

<!-- SHORT CLIP: on github.com, edit this README and drag the video file onto the next line. -->
**Short clip:** _(video to be added)_

**Full demo video (12 min):**

<!-- FULL VIDEO: replace PASTE_YOUTUBE_URL_HERE below with the YouTube link (keep the brackets). -->
[![Full demo video (12 min) - Network Guardian AI on live traffic](docs/images/dashboard.png)](PASTE_YOUTUBE_URL_HERE)

Step-by-step script of the demonstration: [Live Demonstration (PDF)](reports/Network_Guardian_AI_Live_Demonstration.pdf).

## Key results

| Area | Result | Source |
|---|---|---|
| Offline detector (CIC-IDS2017 test set, 499,352 flows) | recall **0.999**, false alarms **0.08%** (329 of 414,347 benign flows) | `models/detection_rf.json`, decision record |
| Two-stage detection + attack family | macro F1 **0.938** | decision record (Phase 7) |
| Live false alarms, normal browsing (own flows) | **0.36%** hostel Wi-Fi (run 3; runs 3–5: 0.11–0.86%), **0.08%** phone hotspot (run 6) | `risk/evaluate_q2.py`, `risk/evaluate_run5.py` |
| Live nmap SYN scan of the Mac (host-only VM) | **1,000 / 1,000** probes detected, **1** incident, **RECOMMEND_BLOCK** after **~123 s** | decision record (W-3), `risk/account_scan.py` |
| Slow connect scan (`nmap -sT -T2`, ~7 min) | stayed **1** incident, RECOMMEND_BLOCK, latency 121.2 s | `risk/evaluate_e3.py` |
| Enforced blocking (pf, VM only) | **B-1** (VM ports filtered while blocked) and **B-3** (own traffic unaffected) pass; **B-2** (unblock) and **B-4** (clean exit) to be re-run | `docs/blocking_test.md`, decision record |
| Throughput (full scoring + decision path, 1 process) | **23,697 flows/s** at batch 1,000 (slowest batch 43 ms) | `docs/performance.md` |
| Automated tests | **22 / 22** suites pass | `python -m tests.run_all` |

Every pass/fail rule was written down **before** its test was run; the evidence for each decision is in
[`docs/DECISION_RECORD.md`](docs/DECISION_RECORD.md).

## Project Reports

| Report | Contents |
|---|---|
| [Review 1](reports/Network_Guardian_AI_Review_1.pdf) | Problem, evidence, 15-article literature survey, proposal, plan |
| [Review 2](reports/Network_Guardian_AI_Review_2.pdf) | Data pipeline, cleaning, model training and comparison (Phases 1–7) |
| [Review 3](reports/Network_Guardian_AI_Review_3.pdf) | Live system, testing, feasibility, viva (Phases 8–21) |
| [Live Demonstration](reports/Network_Guardian_AI_Live_Demonstration.pdf) | Step-by-step demo on live traffic |

## Architecture

```mermaid
flowchart LR
    A["Live capture<br/>Scapy BPF, own traffic only"] --> B["Flow table<br/>CICFlowMeter rules,<br/>120 s timeout"]
    B --> C["53 flow features<br/>hand-verified"]
    C --> D["RF detector<br/>p ≥ 0.3 low · ≥ 0.5 urgent"]
    D --> E["RF classifier<br/>attack family"]
    E --> F["Incidents<br/>per remote host,<br/>300 s gap"]
    F --> G["Decision engine<br/>SHOW · NOTIFY ·<br/>RECOMMEND_BLOCK"]
    G --> H["Enforcer<br/>pf anchor,<br/>dry run by default"]
    G --> I["Run files → SQLite<br/>→ Flask API → dashboard"]
```

## How it works

- **Features that match the training data.** Live flows become the same 53 features the model was
  trained on. Eight CICFlowMeter behaviours (A–H) were reproduced from the tool's source and checked
  against the dataset, e.g. a FIN that ends a flow does not update active/idle times, RST never ends a
  flow, the first payload is counted twice in packet-length statistics, a 120 s cut keeps the old
  direction. Ethernet padding counts as payload. Each rule has a test (`inference/check_*.py`).
- **Two-stage model with tiers.** A Random Forest detector flags a flow at p ≥ 0.3 (chosen on the
  validation split, never on the test set); p ≥ 0.5 is *urgent*. A second Random Forest, trained on
  attacks only, names the family (DoS, DDoS, PortScan, Brute Force, Web Attack, Bot, Infiltration).
- **Incident grouping.** Alerts are grouped per remote host with a 300 s inactivity gap, so a
  1,000-probe scan becomes one incident. Grouping never hides or drops an alert.
- **Decision rules.** Low tier → SHOW (dashboard only). Urgent → NOTIFY (once per incident, at most 5
  per minute). RECOMMEND_BLOCK only if urgent **and** the remote opened connections to at least 10
  distinct ports on this machine **and** it is not protected (own IPs, gateway, DNS, broadcast,
  multicast, loopback, link-local). Every decision carries a reason string with its numbers.
- **Explanations.** "Model contribution" splits an alert's probability into per-feature contributions
  along the Random Forest's own decision paths (tree-path / Saabas method; bias + contributions = p,
  exactly). "Distance from benign" shows the features furthest from typical benign traffic.
- **Fails loudly.** If the capture dies, the detector prints `CAPTURE FAILED: <reason>`, exits non-zero,
  and the dashboard shows a red banner. Kernel packet drops are measured and shown.

## Development Progress

**Review 1 – proposal:** problem statement, evidence, 15-article literature survey, design and plan.

**Review 2 – offline system (Phases 1–7)**

| Phase | What was built | Key result | Status |
|---:|---|---|---|
| 1 | Environment: Python 3.13, Scapy, Wireshark/ChmodBPF | packets captured without root | Done |
| 2 | Packet capture test (`test_capture.py`, `feature_extraction.py`) | 10-packet test passed, packet-level CSV | Done |
| 3 | First flow prototype (`flow_feature_engine.py`, 13 features) | 100 packets grouped into 24 flows | Done |
| 4 | Streaming CIC-IDS2017 loader, inspector, quality checks | 2,830,743 rows streamed in ~11 s; 2,867 NaN/Inf rows, 308,381 duplicates, 7,020 label conflicts found | Done |
| 5 | Cleaning, EDA, feature engineering | 2,519,404 clean rows; 9 copy features dropped; stratified 80/20 split, scaler fit on training data only | Done |
| 6 | Two-stage Random Forest (detector + 7-family classifier) | threshold 0.3 chosen on validation: missed attacks −70%, Bot detection 73% → 93% | Done |
| 7 | Comparison with Logistic Regression and Gradient Boosting | at equal false alarms RF missed 34 vs 64 (HGB) and 15,045 (LR); two-stage macro F1 0.938 | Done |

**Review 3 – live system (Phases 8–21)**

| Phase | What was built | Key result | Status |
|---:|---|---|---|
| 8 | Real-time inference: packet parser, flow table, 53 features, scorer, `live_detect` | 8 CICFlowMeter behaviours matched; live false alarms 0.36% (run 3); nmap scan 993 / 993 scored flows alerted | Done |
| 9 | Anomaly detection (Isolation Forest, autoencoder) | 0 of 29 missed attacks caught at a 0.05% budget → not kept (negative result) | Done |
| 10 | Risk scoring and incident grouping | anomaly score added nothing (2 vs 12 catches) → risk = probability + tier; 993 scan alerts → 1 incident | Done |
| 11 | Decision engine (SHOW / NOTIFY / RECOMMEND_BLOCK) | slow 7-min scan: 1 incident, RECOMMEND_BLOCK in 121.2 s; benign run 5: 0 RECOMMEND_BLOCK | Done |
| 12 | Response: pf enforcer (own anchor, typed confirmation, 600 s expiry) | B-1 and B-3 pass; B-2 and B-4 to be re-run | In progress |
| 13 | Event database (SQLite) | flows, incidents, decisions, run info; self-test pass | Done |
| 14 | REST API (Flask) | 100 concurrent requests, 0 failures | Done |
| 15 | Live dashboard (charts, auto refresh, alerts, incidents, proposed blocks) | demo scan: 922 alerts → 1 incident, RECOMMEND_BLOCK 123.0 s after the first alert | Done |
| 16 | Explainable AI (tree-path contributions) + port-reliance test | bias + contributions = p exactly (max error 3.3e-16); without the port: +83% missed attacks | Done |
| 17 | Admin settings (`config.yaml`, read-only panel) | validated defaults; any change warned and recorded per run | Done |
| 18 | Automated tests (`tests/run_all.py`) | 22 / 22 suites pass | Done |
| 19 | Performance | 23,697 flows/s at batch 1,000; peak memory 407 MB | Done |
| 20 | Integration (`python -m guardian`), capture hardening | 512 KB capture buffer: 1,000 / 1,000 probes, 0 kernel drops with the dashboard open | Done |
| 21 | Documentation | README, decision record, test procedures, reports | Done |

## Quick start

Tested on macOS with Python 3.13. Live capture needs BPF access (e.g. Wireshark's ChmodBPF).

```bash
git clone https://github.com/samuelpatro2007-svg/network-guardian-ai.git
cd network-guardian-ai
python3.13 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

**Trained models are included** in `models/`, so live detection works without the dataset.

**Retraining (optional).** CIC-IDS2017 is not redistributed here. Download `MachineLearningCSV.zip`
from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html), put
the 8 `*.pcap_ISCX.csv` files in `data/raw/`, then run (each step writes the next one's input):

```bash
python -m data_processing.data_cleaning      # -> data/processed/cicids2017_clean.csv
python -m features.feature_engineering       # -> train/test parquet (80/20 stratified) + scaler
python -m models.train_detection             # -> models/detection_rf.joblib (threshold 0.3)
python -m models.train_classifier            # -> models/classifier_rf.joblib
python -m models.evaluate_final              # test-set report (used once, for the final numbers)
```

A missing dataset file or model stops with a message naming the file and how to create it.

**Run it on live traffic:**

```bash
python -m guardian --iface en0 --duration 300
```

This starts the detector and the dashboard at **http://127.0.0.1:8050** (not port 5000, which macOS
AirPlay uses). The dashboard keeps running after the capture so it can show the final run; press
Ctrl+C to stop it. Run files go to `data/live/`, which is git-ignored because it holds real network
endpoints. All commands and options: [`docs/USAGE.md`](docs/USAGE.md).

**Tests:**

```bash
python -m tests.run_all
```

All 22 suites pass on the author's machine. 13 of them replay the author's private live captures or
the derived dataset; on a fresh clone those are reported as **SKIP** (never as PASS) and the others run.

## Safe testing

- **Only attack machines you own.** All attack tests here ran from a Debian VM on a **host-only**
  network (no internet: `ping 8.8.8.8` fails) against the author's own Mac
  (`nmap -sS -Pn 192.168.128.1`). Never scan a campus, hostel, company or public network: scanning
  networks without permission is illegal in many countries and breaks most network policies.
- **Capture is non-promiscuous:** only this machine's own traffic is analysed.
- **Blocking is a dry run by default.** The dashboard shows exactly the `pfctl` commands the enforcer
  would run. Real blocking (`sudo venv/bin/python -m response.enforcer --enforce --ip <vm-ip>`) has hard
  limits, checked in code and in the self-test:
  - a typed **`yes`** confirmation for every block;
  - only the VM subnet **192.168.128.0/24**; protected addresses are always refused;
  - every block **expires** (600 s, from `config.yaml`);
  - only its **own pf anchor** (`com.apple/guardian`) is touched; the main ruleset and
    **`/etc/pf.conf` are never flushed, reloaded or edited**;
  - cleanup on exit, Ctrl+C, SIGTERM or a closed terminal, and an audit log.
- Emergency cleanup: `sudo pfctl -a com.apple/guardian -F rules; sudo pfctl -a com.apple/guardian -F Tables`.

## Project structure

```
network-guardian-ai/
├── guardian.py              one command: live detector + dashboard
├── config.yaml              threshold, tiers, N, gaps, block TTL (validated defaults)
├── data_processing/         loading, quality checks, cleaning, EDA (CIC-IDS2017)
├── features/                feature engineering, train/test split, scaler
├── models/                  training + evaluation scripts, trained models (included)
├── inference/               packet parser, flow table, 53 features, scorer, live_detect
├── anomaly/                 Isolation Forest / autoencoder study (negative result, not deployed)
├── risk/                    incidents, decision engine, live pipeline, evaluations
├── response/                dry-run blocker, pf enforcer
├── explain/                 tree-path contributions, benign distance, port reliance
├── db/                      SQLite event store
├── api/                     Flask REST API + dashboard (static/index.html)
├── tests/                   run_all.py, headless-Chrome dashboard tests, capture-failure test
├── docs/                    decision record, usage, logs, test procedures, images
└── reports/figures/         confusion matrix, threshold trade-off, feature importance
```

## Limitations

- **IPv6 is not parsed.** On a phone hotspot about half of the machine's own traffic was IPv6 (47% in
  run 6) and is invisible to the detector.
- **Attacks tested live: nmap only** (SYN and connect scans). CIC-IDS2017's PortScan traffic was also
  made with nmap, so these are in-distribution checks, not proof of generalisation. Stealth probes
  that get no reply become 1-packet flows, which are skipped.
- **About 2 minutes of latency** for short flows: a scan probe is scored when its flow times out
  (120 s), so a block recommendation comes ~122 s after the probes.
- **2017 dataset, random split.** The test set comes from the same capture days as the training data,
  so offline scores are optimistic. Live false alarms are mostly LAN discovery traffic (mDNS, DHCP)
  that barely appears in the 2017 data. Evaluating on CSE-CIC-IDS2018 is future work.
- The detector relies heavily on `destination_port`, which an attacker can choose
  ([`docs/port_reliance.md`](docs/port_reliance.md)). IP fragments are skipped, not inspected.

## Documentation

Project reports: see [Project Reports](#project-reports).

- [`docs/DECISION_RECORD.md`](docs/DECISION_RECORD.md) – every design decision, its evidence, and the
  rules fixed before each test
- [`docs/USAGE.md`](docs/USAGE.md) – all commands, run files, live view, enforcer, API, demo script
- [`docs/phase8_log.md`](docs/phase8_log.md) – real-time inference: CICFlowMeter conventions, live checks
- [`docs/capture_drops.md`](docs/capture_drops.md) – capture drops under load: A/B test, buffer fix, fail-loud
- [`docs/blocking_test.md`](docs/blocking_test.md) – enforced blocking test procedure (B-1 … B-7)
- [`docs/port_reliance.md`](docs/port_reliance.md) – how much the model relies on the destination port
- [`docs/performance.md`](docs/performance.md) – throughput and memory

## Author

**Thanuku Samuel Gullison Kishore Patro**, VIT Vellore. Guide: **Santhi H**.

## License

[MIT](LICENSE)
