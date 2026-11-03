# Network Guardian AI - decision record

> The project's working log, kept verbatim: every design decision, the evidence behind it, and the
> decision rules fixed BEFORE each test was run. It was written during development as CLAUDE.md
> (the instruction file for the AI pair-programming assistant), so it also contains working
> conventions. Addresses of real hosts on the capture networks are redacted in the public copy.


AI-based network intrusion detection/prevention system. Student project (Samuel, VIT Vellore).
Trained on CIC-IDS2017; live traffic captured with Scapy on macOS.

## How Samuel wants to work (important)
- **Step by step, one small step at a time.** Never generate many files at once.
- For each step: explain *why*, give the code, have him run it, read the output, then decide the next step.
- Prefer verifiable steps: hand-calculated expected values, row-count checks, "leftover bad rows: 0"-style assertions.
- Set decision rules BEFORE seeing results (e.g. "drop if missed attacks rise by <= 10").
- He must be able to defend every decision in a viva, so state the evidence behind each choice.
- Larger chunks are OK for low-risk code (charts, API boilerplate); keep data/ML/live-capture steps small.

## Environment
- macOS, project root `~/SmartNetworkAI`, Python 3.13 venv: `source venv/bin/activate`
- Run modules from the project root with `-m`, e.g. `python -m models.train_detection`
- Packages: scapy, pandas, numpy, scikit-learn, matplotlib, seaborn, joblib, psutil, pyarrow
- Packet capture permissions configured (Wireshark/tshark + ChmodBPF)
- Known gotcha: files edited but not saved caused confusing errors. Verify with grep when in doubt.
- Not a git repo. If git is ever initialised, add `data/live/` to .gitignore (holds browsing endpoints).

## Rules that must never be broken
- Attack test traffic may target ONLY machines Samuel owns (his Mac, a VM, his own devices on a private
  hotspot). Never the campus or hostel network. Live capture is non-promiscuous (own traffic only).
- `data/raw/` is read-only. Never modify it.
- Never tune anything (threshold, model choice, design) on the test set. Use the validation split:
  10% of train, `stratify=attack_family`, `random_state=42`. Test set is used once, for final reporting.
- Live features must match training features exactly (training/serving skew). Any change to
  inference/flow_features.py or flow_table.py must re-run their self-tests and scorer.py.

## Project structure and status
```
data_processing/  data_loader, data_inspector, data_quality, data_cleaning, eda      DONE (Phases 4-5)
features/         feature_engineering.py                                              DONE (Phase 5)
models/           features.py (single source of truth for feature list)
                  train_detection.py, train_classifier.py                              DONE (Phase 6)
                  compare_models.py, evaluate_final.py, ablation.py                    DONE (Phase 7/8)
                  scaler.joblib, feature_metadata.json (60 features, scaler order)
                  detection_rf.joblib/.json, classifier_rf.joblib/.json (53 features)
inference/        flow_features.py (53-feature math, hand-verified)                    DONE (Phase 8 steps 1-4)
                  check_training_semantics.py                                          DONE
                  preprocess.py (Preprocessor), check_preprocess_real.py              DONE (Step 6)
                  packet_parser.py, flow_table.py, scorer.py, live_detect.py          DONE (Phase 8)
                  check_flowmeter_conventions.py, check_live_vs_training.py            DONE (Phase 8)
anomaly/          eval_sets.py, isolation_forest.py, r3_bound.py, autoencoder.py,
                  sensitivity.py (IF/AE not kept)                                      DONE (Phase 9)
risk/             prepare_scores.py, evaluate_q1.py, evaluate_q2.py, incidents.py      DONE (Phase 10)
                  decide.py, pipeline.py, evaluate_e3.py                               DONE (Phase 11)
db/ api/ response/ explain/ tests/ config.yaml guardian_config.py README.md       PROTOTYPES (Phases 12-21)
docs/             phase8_log.md (full Phase 8 evidence trail)
data/processed/   cicids2017_clean.csv, features/train.parquet, features/test.parquet
reports/figures/  class_distribution, correlation_heatmap, confusion_matrix_two_stage,
                  threshold_tradeoff, feature_importance_detector
test_capture.py, feature_extraction.py, flow_feature_engine.py  (early live prototypes)
```

## Key numbers
- Raw: 2,830,743 rows x 79 cols, 15 labels. Clean: 2,519,404 x 70.
- Feature engineering: 9 copy columns dropped -> 60 features; 22,647 float32 duplicates/conflicts removed
  -> 2,496,757 rows. Split 80/20 stratified: 1,997,405 train / 499,352 test.
- Transform: signed log `sign(x)*log1p(|x|)` then StandardScaler fit on train only.
- Targets: `is_attack` (binary), `attack_family` (8: BENIGN, DoS incl. Heartbleed, DDoS, PortScan,
  Brute Force, Web Attack, Bot, Infiltration), plus original `label`.

## Models (current, 53 features)
- Two-stage design: detector (all flows) -> classifier (flagged flows only, trained on attacks only).
- Detector: RandomForest(n_estimators=100, max_samples=0.3, random_state=42), threshold 0.3
  (chosen on validation). Test: 329 false alarms, 72 missed, Bot 92.6%.
- Classifier: RandomForest(n_estimators=100, random_state=42), no class weights (tie on validation).
- Two-stage test macro F1: 0.9382.
- Alert tiers on test: urgent (p >= 0.5) 99.8% real, 132 false alarms; low (0.3-0.5) 147 real + 197 false.
- Speed: n_jobs=1 -> 3.66 ms per single flow (n_jobs=-1 is 7.5x slower for single flows);
  batch prediction ~1.5M flows/s.
- Top features: packet-size statistics (bwd_packet_length_std, packet_length_std, ...).

## Key decisions and evidence
- NaN/Inf rows dropped (2,867, 0.1%); invalid negatives set to 0 instead (dropping would lose 4 of 11
  Heartbleed rows); init_win -1 kept (valid "no window info").
- Random Forest chosen over Logistic Regression and HistGradientBoosting: at equal false alarms (123 on
  validation) RF missed 34 vs HGB 64 vs LR 15,045.
- Classifier design A (attack-only) kept; design B (8-class veto) was dominated by just raising the threshold.
- 7 flag features dropped (fwd_psh_flags, fwd_urg_flags, fin/rst/psh/ack/urg flag counts): CICFlowMeter
  semantics unknown (ACK present in only 35% of TCP flows); ablation showed zero cost.
- Header features kept (removing them cost +11 missed attacks). TCP: real TCP header length.
  UDP: fixed substitute 20 (`UDP_HEADER_SUBSTITUTE`), since training UDP values (20/32/40) match no real header.
- Zero-duration flows are not scored (training removed them as Inf rows).
- KNIME: decided not to use. Everything stays in Python.

## CICFlowMeter conventions used in inference/flow_features.py
- "Packet length" = TCP/UDP payload bytes. Forward = direction of the flow's first packet.
- Times in whole microseconds. Sample std (ddof=1). Flag-free.
- Ethernet padding counts as payload (CICFlowMeter captured on the wire). Evidence: min packet length
  of 6 is 18-61x more common than each of 1-5 (fwd_min 6: 12.7% vs 1-5: 3.3% total; bwd_min 11.0% vs
  0.9%; min_packet_length 11.9% vs 3.3%). Live rule (inference/packet_parser.py):
  payload = (ip.len - ihl*4 - transport_header) + max(0, 46 - ip.len), from ip.len, NOT the captured
  frame, because macOS captures outgoing packets before padding and Wi-Fi has none. Bare ACK -> 6.
  UDP gets the same rule: unverified assumption (no protocol column) - open item.
- Active/idle: a gap > 5 s (`ACTIVITY_TIMEOUT_US`) ends an active period. A FIN that ends the flow
  does not update active/idle (A). The final active period is never added (data: 100%).
- CICFlowMeter quirks reproduced (source eaa853d + inference/check_flowmeter_conventions.py):
  F first payload counted twice in packet_length_* and the average_packet_size sum;
  H act_data_pkt_fwd excludes the first packet; G init_win_bytes_backward = LAST bwd window;
  C RST never ends a flow; D a 120 s cut keeps the old direction/ports; first packet always fwd.
- `compute_features(packets, destination_port)` returns all 53 features; `PacketInfo` dataclass holds
  timestamp, direction, payload_len, header_len, flags, window, protocol.

## Phase 8 (real-time inference) - DONE 2026-10-09. Full evidence log: docs/phase8_log.md
Built (all in inference/): flow_features.py (53 features), preprocess.py (Preprocessor; float32 mean/scale
-> bit-identical to Phase 5), packet_parser.py, flow_table.py, scorer.py (FlowScorer, is_scorable),
live_detect.py (`--scope own|all`, 1 s micro-batches, CSV per run in data/live/).
Checks: check_preprocess_real.py (2,000 rows: feature and proba diff exactly 0), check_flowmeter_conventions.py,
check_live_vs_training.py; self-tests flow_features 37 + names, flow_table 17, scorer 8, packet_parser 15.
Flow rules: timeout 120 s (data max 119,999,998 us), cut when t - start > 120 s (same '>' as source);
age sweep on the packet clock; zero-duration flows skipped.

CICFlowMeter conventions reproduced. Source = oldest public FlowGenerator/BasicFlow.java (commit eaa853d,
2018-02-13); capture was July 2017, so closest available, not guaranteed identical (master differs).
- A FIN that ends a flow does not update active/idle - source (FIN branch skips updateActiveIdleTime).
- B FIN ends only a flow the packet JOINS - source + data: 165,965 appendix-shaped rows (rule >= 10,000).
- C RST never ends a flow - source (no RST branch).
- D 120 s cut: new flow keeps old direction/ports; first packet always forward - source.
- E timeout path emits a flow only if packetCount() > 1 - source; consistent with skipping 1-packet flows.
- F first payload counted twice in packet_length_* and the average_packet_size sum - data: 100% of
  274,062 train 1+1 rows (once: 0%).
- G init_win_bytes_backward = LAST backward window - source only (not testable on aggregates).
- H act_data_pkt_fwd excludes the first packet - data: 100% of 331,333 rows.
- Also data-confirmed: final active period never added (100% of 1,494,004 rows); fwd/bwd stats count each
  packet once (100% / 99.99%); UDP init_win -1 both directions (99.98% of 687,820 dport-53 rows; Step 3a
  100% of 876,884); Ethernet padding counted as payload (min length 6 is 18-61x more common than 1-5).

Live results. Main metric = own traffic excl. shutdown flows; bands <= 0.1% / 0.1-1% inspect / > 1% skew.
- Run 2 (old features, 900 s, scope own): 21 / 1,325 = 1.58% false alarms, plus 1 genuine probe reported
  separately (LAN SYN -> Mac:8002 -> RST, p 0.89, intent unknown). All alerts 2-packet flows: retransmitted
  FIN pairs (idle from FIN gap = A), late packet -> RST pairs (C), unicast mDNS replies.
- Run 3 (fixed features, 900 s, scope all): 4 / 1,124 = 0.36% (exact 95% CI ~0.10-0.91%); overall
  33 / 4,556 = 0.72%. Own TCP 0 / 326. All 33 alerts UDP LAN discovery (mDNS, DHCP, 9999/2200 broadcast),
  'DoS' via idle > 0 -> SHIFT, not skew. Different traffic from run 2, so not a controlled comparison.
- Slowest batch 69 ms. Long-gap DoS rows in training are slow-DoS fragments, not label noise (no relabel).

Open items / known limitations:
- UDP padding assumption unverified (affects UDP payloads < 18 B only).
- Shutdown flows are scored; end-of-capture handling in CICFlowMeter not checked; they alert more
  (2.9% in run 3), so they are excluded from the main metric.
- 3-8 packet alerts not analysed (only 2-packet flows were); the only own alert in that group is a
  4-packet mDNS reply, the same type as the analysed ones.
- IPv6 not parsed; own IPv6 share 0.2-0.8% measured on ONE network only (hostel Wi-Fi, link-local only).
- C means port-scan flows (SYN -> RST) wait for the 120 s age sweep before they are scored.

## Phase 9 (anomaly detection) - DONE 2026-10-12 (9a negative result; 9b dropped: no model kept to adapt)
Design cautions carried over from Phase 8 (apply to Phases 9-11):
- Benign-only models: the remaining live false alarms are shift (LAN discovery traffic barely present
  in 2017 benign data). A benign-only model trained only on CIC-IDS2017 benign will likely repeat this;
  if deployment-network benign traffic is used, it is unlabelled ("assumed benign": own traffic, no attack
  tests running), must be kept separate from the CIC-IDS2017 test set, and evaluated with rules set first.
- No simple port/multicast allow-list (e.g. 5353, 224.0.0.0/4) without its own evaluation: attackers can
  use those ports/destinations. Any suppression rule needs a pre-set decision rule and an evaluation.

Phase 9 plan and rules (agreed 2026-10-12, BEFORE any training):
- 9a: Isolation Forest on CIC-IDS2017 BENIGN rows of the FIT part only (53 scaled features).
  Fixed: n_estimators=200, max_samples=256 (default), random_state=42; no hyperparameter tuning.
  Autoencoder only if IF fails R3 (once, same rules). 9b (later): adapt to own captured traffic.
- Sets: fit/val split as train_detection.py (test_size=0.1, stratify=attack_family, rs=42).
  Benign val split into calibration half (sets threshold) and evaluation half (measures false alarms).
  RF baseline = RF retrained on the FIT part only (deployed RF saw validation). Test set untouched.
- R1 budget: IF's EXTRA false alarms (benign flagged by IF, not by fit-RF @0.3) <= 0.05% of eval half.
- R2: val attacks missed by fit-RF and caught by IF, by family - counts, supporting evidence only.
- R3 (main): leave-one-family-out RF; added catch = share of the family's TRAIN rows missed by LOFO-RF
  but caught by IF. Pass: >= 20 points for >= 2 families with >= 30 rows. Infiltration (29 rows) is
  outside the rule: report its count separately, labelled too small to decide on.
- R4 (acceptance only, never tuning): IF's extra flags on run 3 own flows excl. shutdown (1,124) <= 1%.
- Keep IF if R1 and R3 pass; deploy in live_detect only if R4 also passes (else 9b needed).
- 9a.1 DONE (anomaly/eval_sets.py -> data/processed/anomaly/eval_sets.parquet): fit 1,797,664 /
  val 199,741; benign val -> calib 82,869 / eval 82,870 (R1 budget = 41 rows). fit-RF @0.3 on val:
  124 false alarms, 29 missed (Bot 18, DoS 6, DDoS 3, Web 1, Infiltration 1 of 3); Bot 88.5%.
- 9a.2 method (set before running): threshold so IF's extra alarms on calib = 0.035% (~29 rows), not
  0.05%: calibrating at the budget would fail R1 on eval ~50% of the time by noise (41 +- ~6).
- 9a.2 DONE (anomaly/isolation_forest.py -> models/anomaly_if.joblib/.json): threshold 0.6571;
  calib extra 29; R1 PASS: eval extra false alarms 38 / 82,870 (0.046%, budget 41); RF+IF 110 (0.133%).
  R2: IF caught 0 of the 29 fit-RF misses. IF flag rate on val attacks: DoS 1.43%, all others 0.00%.
- 9a.3 rule (set before running): R3 added catch <= IF flag rate on the family (IF is benign-only, same in
  every LOFO run). If every family with >= 30 rows has IF flag rate on its TRAIN rows < 20%, R3 fails by
  this bound and LOFO retraining is skipped; families >= 20% get the real LOFO test. Per-family ROC AUC
  of the IF score vs benign eval: info only, cannot change any rule.
- 9a.3 DONE (anomaly/r3_bound.py): IF flag rate on TRAIN rows: DoS 1.44%, DDoS 0, PortScan 0.00
  (1 row), Brute Force 0, Web 0, Bot 0 -> R3 FAILS by the exact bound; IF NOT KEPT. Infiltration 3 / 29
  (count only, too small). AUC (info): DDoS 0.928, DoS 0.917, Web 0.857, Brute 0.804, Bot 0.701,
  PortScan 0.539, Infiltration 0.941 -> IF ranks attacks above typical benign, but the 0.05% budget puts
  the threshold inside benign's own extreme tail. Next: one autoencoder attempt (design to agree first).
- 9a.4 autoencoder design FIXED (approved 2026-10-12, no tuning): MLPRegressor 53-32-8-32-53 ReLU, Adam,
  batch 1024, lr 1e-3, max_iter 10, rs 42, no early stopping; random 300k fit-benign rows (seed 42);
  score = mean squared reconstruction error; same threshold/R1/R2/R3-bound procedure as the IF.
  Script: anomaly/autoencoder.py.
- 9a.4 DONE: trained in 2 s, final loss 0.0159. R1 PASS (eval extra 24 / 82,870 = 0.029%, budget 41).
  R2: 0 of 29 fit-RF misses caught. R3 FAILS by exact bound (flag rate on TRAIN rows: DoS 0.02%,
  PortScan 0.01%, DDoS 0.00%, others 0) -> AE NOT KEPT. Infiltration 8 / 29 (count only, too small).
  AUC IF -> AE: DoS 0.917->0.975, DDoS 0.928->0.982, PortScan 0.539->0.843, Brute 0.804->0.947,
  Web 0.857->0.688, Bot 0.701->0.710, Infiltration 0.941->0.942 (IF column reproduced 9a.3 exactly).
- 9a CONCLUSION (negative result): at a 0.05% extra-false-alarm budget, benign-only anomaly detection
  (IF and AE) adds no measurable coverage - 0 of 29 RF misses, no family near 20 points. The scores DO
  rank attacks above typical benign (AE AUC up to 0.98) but not above benign's extreme tail, where the
  budget puts the threshold. Recorded idea for Phase 10 (not tested): an anomaly score may still help as
  ONE INPUT to the risk score, combined with the detector probability - needs its own evaluation there.
  Main motivation for that Phase 10 test: the AE flagged 8 of 29 Infiltration train rows (28%; exact 95%
  CI 13%-47%) at 0.029% extra false alarms on eval (IF: 3 / 29). Excluded from R3 by the pre-set
  >= 30 rows rule, so it does NOT change the 9a decision - motivation only, not evidence of value.
- Sensitivity analysis (anomaly/sensitivity.py; INFORMATION ONLY, for the report and as a Phase 10
  starting point; thresholds calibrated AT each budget on the calib pool, FA measured on eval):
    budget  model  eval FA   DoS     DDoS    PortScan  Bot    Web/Brute  Infiltr.  RF misses caught
    0.05%   IF     0.046%    1.44%   0.00%   0.00%     0.00%  0 / 0      3 / 29    0 / 29
    1.00%   IF     0.998%    2.22%   0.00%   0.27%     0.26%  0 / 0      9 / 29    1 / 29
    0.05%   AE     0.037%    0.02%   0.01%   0.01%     0.00%  0 / 0      8 / 29    0 / 29
    0.10%   AE     0.089%    0.07%   0.40%   0.01%     0.00%  0 / 0     10 / 29    0 / 29
    0.50%   AE     0.491%   18.42%  16.32%   0.10%     0.64%  0 / 0.01  15 / 29    2 / 29
    1.00%   AE     0.913%   28.04%  42.55%   0.29%     0.90%  0 / 0.33  20 / 29    2 / 29
  Reading: even at 1% extra false alarms (~12x the RF's own ~0.08%), the AE adds only 2 of the 29 RF
  misses; its loose-budget catches are DoS/DDoS, which the RF already detects. PortScan, Bot, Web and
  Brute Force stay ~invisible to both models. The non-redundant signal is Infiltration (AE 20 / 29 at
  1%; small n). The IF barely improves with budget. Shares rose monotonically (sanity check OK).

## Phase 10 (risk scoring) - DONE 2026-10-13. Detailed log below the summary.
SUMMARY
- NO new combined risk score: an alert's risk = detector probability + tier (low 0.3-0.5, urgent >= 0.5,
  unchanged from Phase 6). Q1 tested the only candidate input (the Phase 9 AE score, as a band gate C2)
  and it added nothing: lowering the RF threshold beat it (M1 C0 12 / 29 vs C2 2 / 29; M2 +2 < 5).
  Side finding not adopted: threshold 0.22 catches 12 of 29 val misses for 22 extra eval false alarms.
- Q2 live tests (scan of the Mac from a host-only UTM VM; fresh browsing run 4):
  D1 PASS (993 / 993 scan flows urgent, PortScan; in-distribution: CIC-IDS2017 PortScan was nmap too);
  D2 PASS trivially (8 ms burst, one IP); stealth ON = blind spot (2 of ~2,000 probe flows scored, still
  1 urgent incident via open ports 5000/7000); run 4 main metric 0.114% (CI 0.01-0.41%), all low tier.
  G1 (hide lone low-tier alerts) INCONCLUSIVE (3 < 4 false alarms) -> NOT deployed.
- Incident grouping: risk/incidents.py (own alerted flows, all tiers, shutdown included; key = remote
  endpoint; inactivity gap <= 300 s on flow end time; order-independent; display only - never hides or
  drops an alert). Rules R-I1..R-I4 set before code; VERIFIED 2026-10-13: 12 / 12 self-tests (8 hand cases
  + 4 known answers: Part 3 1 incident of 993, Part 4 1 of 2, run 4 3, run 3 5), confirmed by Samuel.
- Code: risk/prepare_scores.py, evaluate_q1.py, evaluate_q2.py, incidents.py.
- Open items carried to Phases 11-12:
  1. Alert latency: packet-clock age sweep never fires on a quiet interface -> unbounded (scan flows were
     scored only at shutdown); busy interface ~120 s + gap to next packet + <= 1 s.
  2. IP fragments skipped, not reassembled or inspected (0.2-0.4% of packets) -> possible evasion.
  3. Stealth-ON blind spot; idea: rule-based counter of skipped single-SYN flows per remote per window
     (needs its own pre-set rule and test).
  4. G1 not deployed (inconclusive); incident grouping across all tiers is the deployed display instead.
  5. Wire risk/incidents.py into live_detect (Phase 11; the incremental version must equal the batch result).
  6. (added 2026-10-27) IPv6 not parsed: own IPv6 share 0.2-3% on hostel Wi-Fi but 36.2% on the iPhone
     hotspot (skip_ipv6 76.4% of packets, W-5 run 20261027_155523) -> ~1/3 of own traffic invisible there.

DETAILED LOG
Two open questions carried over (decision rules to be set before any run):
1. Does an anomaly score (IF or AE, saved in models/) help as ONE INPUT to the risk score, combined with
   the detector probability? Motivation: AE Infiltration 8 / 29; see the Phase 9 sensitivity analysis.
2. How to handle the live LAN-discovery false alarms (Phase 8 run 3: slow UDP mDNS/DHCP/broadcast, 'DoS'):
   grouping alerts by source IP, tiers; no port/multicast allow-list without its own evaluation.

Phase 10 Q1 plan and rules (agreed 2026-10-12, BEFORE any run). Data: validation only; test untouched.
- C0 baseline: RF >= t_low (lower the RF threshold). C1 (RF>=0.3 OR AE) cited from 9a: 0 / 29.
  C2 band gate: RF >= 0.3 OR (0.1 <= RF < 0.3 AND AE >= t_ae). C3 (LR on both scores) dropped. AE only
  (sensitivity analysis on validation showed AE ahead of IF; a validation-based choice, stated in report).
- t_low, t_ae calibrated on the benign CALIB half (0.035% target, as Phase 9); budget: <= 41 extra
  false alarms (0.05%) on the EVAL half beyond the RF at 0.3.
- M1: of the fit-RF's 29 val misses, catches by C2 vs C0 (Bot reported separately).
  M2: RF retrained on fit part WITHOUT Infiltration; catches of all 29 Infiltration rows, C2 vs C0
  (C0/C2 recalibrated for this RF, same budget). M2 is the cleaner test.
- Keep C2 if it catches >= 5 more than C0 on M1 OR M2, and net gain >= 0 on the other; report
  discordant counts both ways. Caveat: band edge 0.1 was chosen knowing 23 of the 29 misses lie in
  0.1-0.3, so M1 slightly favours C2; if C2 passes only on M1, the report must say so.
- R4 (acceptance only): extra flags on run 3 own flows excl. shutdown (1,124) <= 1% (11). Uses the
  DEPLOYED RF (fit + val) while thresholds come from the fit-RF, so probabilities differ slightly.
- Deploy C2 in live_detect only if kept AND R4 passes.
- 10.1 DONE (risk/prepare_scores.py -> data/processed/risk/scores.parquet, run3_own.parquet): 7/7 checks.
  AE reproduces Phase 9 (24 extra on eval). No-Infiltration RF: 0 / 29 Infiltration at 0.3, 68 false
  alarms on eval. Run 3 own flows 1,124, deployed RF reproduces the CSV probabilities and 4 alerts.
- 10.2 tie rule (set before running): RF probabilities are discrete, so C0 gets the threshold whose calib
  count is the SMALLEST count >= the 29-row target (baseline spends at least as many alarms as C2).
- 10.2 DONE (risk/evaluate_q1.py): C2 NOT KEPT.
  M1 (fit-RF): C0 t_low 0.22 catches 12 / 29 (eval extra 22) vs C2 2 / 29 (eval extra 15); gain -10
  (C2 only 1, C0 only 11). Bot: C0 6 / 18, C2 0. M2 (no-Infiltration RF): C0 0 / 29, C2 2 / 29, gain +2
  (< 5): Infiltration's RF probabilities sit mostly below the 0.1 band edge. R4 (info): C2 would add
  29 / 1,124 live own flags (2.6%, limit 11) -> live shift again.
  Not in the candidate set but fixed by known numbers: C1 (AE as standalone OR) would gain about +8 on
  M2 (AE flags 8 / 29 Infiltration at 0.05%) but catches 0 of the M1 misses vs C0's 12 -> fails the
  "net gain >= 0 on the other" condition too.
- Q1 ANSWER: at a 0.05% extra-false-alarm budget the AE score adds nothing beyond lowering the RF
  threshold for known families; it only helps unseen Infiltration as a standalone alarm, which costs
  the known-family catches at the same budget and flags live LAN traffic. Side finding (no change made):
  RF threshold 0.22 catches 12 of the 29 val misses for 22 extra eval false alarms - input for Q2 tiers;
  the 0.3 threshold stays (Phase 6 decision) unless Q2 changes the tiers under its own rule.
- Q2 step 1-2 (run 3 CSV): own excl. shutdown 4 alerts, overall 33 - ALL low tier, 0 urgent (two at
  p 0.48, thin margin to 0.5; one 15-min run). Grouping per 5-min window barely helps: own 4 -> 4 groups
  by remote endpoint (4 distinct hosts, 1 alert each); overall 33 -> 29. Group by REMOTE endpoint, not
  forward src (forward src of the mDNS-reply alerts is the Mac itself). Idea G1 (from run 3, so it must be
  judged on a FRESH run 4): show low-tier alerts only if the same remote has >= 2 in 5 min; urgent always.
- Q2 step 3 plan issues: scan must target the Mac (host IDS), from own phone on private hotspot or a VM on
  host-only network; macOS firewall stealth mode would make probes 1-packet flows (skipped); capture >= 3
  min after the scan (C: SYN->RST flows wait for the 120 s age sweep); G1's cost on single-flow attacks
  cannot be measured offline (CIC data has no IPs) - report as limitation. Option A (GeneratedLabelledFlows)
  optional: CIC-IDS2017 external attacks may arrive via NAT from very few IPs (to check before use).
- Q2 step 3 rules (agreed 2026-10-12, before any scan). Scanner: Linux VM in UTM, HOST-ONLY network,
  scanning ONLY the Mac's bridge IP (live_detect --iface <bridge> so --scope own uses the bridge IP).
  Fallback: own phone on private hotspot (non-rooted -> nmap -sT only; report must state the scan type).
  Stealth mode OFF = the D1/D2 test; stealth ON = info only (expect 0: dropped probes -> 1-packet flows,
  skipped) -> recorded as a known blind spot.
  D1: >= 50% of scored scan flows (remote = VM, during the scan) alerted at 0.3; report their tiers.
  D2: the scan's alerts form one incident per 5-min window for the scanner IP (grouped by remote).
  G1 (show low-tier only if same remote has >= 2 alerts in 5 min; urgent always): judged on FRESH run 4
  (15 min browsing, en0, scope own, VM off) + the scan: hides >= 75% of run 4's own low-tier false alarms
  AND the scan incident stays visible. If run 4 has < 4 own low-tier false alarms: counts only, inconclusive.
- Q2 step 3 sitting 1 DONE 2026-10-12 (setup, no scan yet). UTM VM "attacker-vm": Debian 13 arm64,
  Host Only, nmap installed. VM_IP 192.168.128.2; isolation check: ping 8.8.8.8 -> Network is unreachable.
  Mac bridge100, MAC_BRIDGE_IP 192.168.128.1; VM -> Mac ping 5/5. 60 s check (live_detect --iface
  bridge100 --scope own): first line IPv4 192.168.128.1 (scope own uses the bridge IP, as required);
  Packets 45, skip_other_ipv4_proto 10 (the pings), 0 flows, 0 alerts (expected: ICMP is not scored).
  NEXT, sitting 2 Part 3: nmap -sS -Pn from the VM against 192.168.128.1 ONLY, firewall OFF, stealth OFF
  (the D1/D2 test). No analysis code until the scan outputs are in.
- Q2 step 3 sitting 2 Part 3 DONE 2026-10-12 (firewall OFF, stealth OFF). VOID earlier attempt 16:16 UTC:
  typo 192.268.128.1 -> "Failed to resolve", 0 hosts scanned, nothing sent, no capture running.
  Scan: nmap -sS -Pn 192.168.128.1 from the VM, 16:24:04 -> 16:24:17 UTC (13.16 s); 1000 ports: 998
  closed (RST), 5000 + 7000 open (macOS AirPlay Receiver). Capture: live_detect --iface bridge100 --scope own
  --duration 300 -> data/live/live_20261012_215023.csv (Mac clock +0530: 21:54 local = 16:24 UTC).
  Packets 2,215; flows 1,000 (one per port), ALL end_reason shutdown; 7 skipped (zero duration); 993 scored.
  CSV checks: all 993 remote = 192.168.128.2 (src; dst 192.168.128.1); 993 distinct dports, sport 47815;
  first flag S; flow starts 16:24:17.693 -> 16:24:17.701 UTC (all probes in 8 ms, inside the scan window;
  nmap's other ~13 s were before the probes - not investigated). 991 two-packet (SYN->RST), 2 three-packet
  (open 5000/7000: SYN, SYN-ACK, RST; p 0.66 / 0.73). p_attack min 0.61, median 1.00.
  D1 PASS: 993 / 993 scored scan flows alerted (100%, rule >= 50%); tiers: urgent 993, low 0; family
  PortScan 993. D2 PASS: all alerts one remote (192.168.128.2), all within 8 ms -> 1 incident in one 5-min window.
  Over-claim guard: CIC-IDS2017 PortScan was also generated with nmap, so this is an IN-DISTRIBUTION
  check (pipeline + features work end-to-end on a real scan), not evidence of generalisation to other scanners.
  7 zero-duration skips: not scored, not logged (skipped flows are not written to the CSV). nmap reported
  0 filtered ports, so every probe got a reply -> most likely SYN and reply within the same whole microsecond
  (scored durations go down to 6 us). Unverified; 7 / 1,000 = 0.7% of probes invisible by design.
  Alert latency (analysis of flow_table.py, no code change): expire() compares flow age with clock_us =
  latest PACKET timestamp. On a quiet interface the clock stops with the last packet, so the age sweep never
  fires; RST never ends a flow (C) and no FIN came, so scan flows wait for a packet >= 120 s after their
  start, or for shutdown. Here: scan ended 66 s before stop -> scored at shutdown. Worst case on a quiet
  interface: UNBOUNDED (until the next packet or shutdown). On a busy interface: ~120 s + gap to the next
  packet + <= 1 s batch. Open item for Phase 11/12 (prevention needs timely alerts); any fix must keep the
  training-consistent features (the clock source changes WHEN a flow is scored, not its packets) and needs
  its own check.
  Side finding (NOT a rule change; for a later pre-registered design): G1 always shows urgent, so this scan
  would show 993 urgent alerts; grouping by remote endpoint per 5 min would give 1 incident. Idea to
  pre-register later: incident grouping across ALL tiers (urgent included), with its own rule and evaluation.
  Notes (information only, agreed 2026-10-12):
  - 13 s nmap runtime vs 8 ms of probes: probably nmap's reverse-DNS lookup timing out (VM has no DNS).
    Hypothesis only; -n would confirm it. Part 4 keeps the identical command for comparability.
  - Zero-duration skip matches training: such flows give flow_bytes_per_s = Inf in CIC-IDS2017, and those
    rows were dropped in cleaning (2,867 NaN/Inf rows), so the model never saw them.
  - D2 caveat: the scan lasted 8 ms from one IP, so D2 passed trivially. It does NOT test grouping across
    5-minute windows (e.g. slow scans).
- Q2 step 3 sitting 2 Part 4 DONE 2026-10-12 (firewall ON, stealth ON; INFORMATION ONLY). Restored to
  OFF afterwards. VOID attempt first: typo "-ss" -> "Scantype s not supported", nothing sent; its capture
  (Ctrl+C) = data/live/live_20261012_222620.csv (0 bytes; identified by time, 16:56 UTC).
  Scan: same command (nmap -sS -Pn 192.168.128.1), 17:05:45 -> 17:06:15 UTC (29.54 s); 998 filtered
  (no-response), 5000 + 7000 open. Capture: --iface bridge100 --scope own --duration 600 ->
  data/live/live_20261012_223403.csv. Packets 2,395; flows 1,999 (age 1, shutdown 1,998); zero-duration
  skipped 1,996; scored 3; alerts urgent 2, low 0 (both PortScan); slowest batch 45.6 ms.
  CSV: the 2 alerts = 192.168.128.2:36103 -> 192.168.128.1:7000 (p 0.79) and :5000 (p 0.68), TCP, 3 packets
  (2 fwd + 1 bwd, SYN-first, no FIN), shutdown, starts 17:06:14.46 / 17:06:15.08 UTC (inside the scan).
  3rd scored flow (not a probe): UDP 192.168.128.2:68 -> 192.168.128.1:67 (the VM's DHCP to the Mac's
  bridge DHCP server), 2 packets, 17:04:05 UTC (100 s BEFORE the scan), p 0.13, tier none, end 'age'.
  Interpretation (UNCONFIRMED): 1,996 = 998 x 2 -> each filtered port got a SYN and one retry from a NEW
  source port, each a 1-packet flow, skipped as zero duration (consistent with training: Inf rows dropped).
  Skipped flows are not logged, so this cannot be verified from the CSV.
  FINDING: with stealth ON the scan is mostly invisible to the flow model (2 of ~2,000 probe flows scored),
  but still raises 1 urgent incident (one remote, ~0.6 s apart) via the open ports 5000/7000. Known blind
  spot recorded. Idea for a later phase, NOT now: rule-based counter of skipped single-SYN flows per remote
  IP per time window, with its own rule fixed before testing.
- Run 4 DONE 2026-10-12 (VM off; firewall/stealth OFF; VPN/Private Relay off; en0 [Mac IP, hostel 1], scope own,
  900 s, normal browsing) -> data/live/live_20261012_224746.csv. Analysis: risk/evaluate_q2.py.
  Main metric: 2 / 1,762 = 0.114% (exact 95% CI 0.01-0.41%) -> "inspect" band, just above 0.1%;
  overall incl. shutdown 3 / 1,841 = 0.163%. Own TCP: 1 / 807 (excl. shutdown 1 / 784). QUIC 0 / 255.
  Alerts: ALL low tier, all DoS, 0 urgent: 2 unicast mDNS (Mac:5353 -> LAN host :5353, p 0.30 / 0.30;
  one end=age, one shutdown) + 1 TCP (Mac:59486 -> [HTTPS server F]:443, p 0.35, age).
  TCP alert check (hypothesis set before running: abandoned connection resembling slow DoS):
  3 fwd + 0 bwd packets, first flag A (mid-connection), no FIN, no reply; two packets 13 us apart, then one
  28.7 s later. 13 timing features outside BENIGN 1-99% of the 3+0 split (31,827 rows; e.g. duration 28.7 s
  vs benign p99 20.0 s; idle 28.7 s vs p99 16.5 s). 20-NN: BENIGN 16, DDoS 4, slow DoS 0 (although slowloris
  is 1,315 of the split's 1,925 attack rows). Criteria a (no FIN, <= 3 pkts) and b (timing out of range)
  hold (descriptive, seen before the rule), c (slow-DoS neighbours, the only real test) fails ->
  "resembling slow DoS" NOT SUPPORTED. Untested note (changes nothing): first packet a plain ACK with no
  reply -> possibly a stale HTTPS connection after a Wi-Fi/NAT timeout. Reading: an abandoned/
  unanswered connection with a longer idle gap than benign training rows of its shape = shift on timing
  features (cause of the gap unknown); the classifier says "DoS" only because it is trained on attacks only.
  G1: run 4 own low-tier false alarms 3 (excl. shutdown 2) < 4 -> COUNTS ONLY, INCONCLUSIVE.
  Counts: G1 would hide 3 / 3 (each a different remote, 1 alert each). Scan incidents stay visible:
  Part 3 1 incident (993 urgent), Part 4 1 incident (2 urgent) -> 2 / 2 visible (urgent always shown).
  Info only (skip shares, % of all packets): run 3 (scope all) skip_non_ip 7.7%, skip_fragment 0.2%;
  run 2 (scope own) 18.7% / 0.4%; run 4 (scope own) 19.2% (67,257) / 0.3% (1,187). LIMITATION: IP fragments
  are skipped, not reassembled or inspected -> fragmented attack traffic is invisible (possible evasion).
- Q2 CONCLUSION (2026-10-13; no rule changes). Q2 CLOSED:
  - D1 PASS: an nmap SYN scan of the Mac (stealth OFF) -> 993 / 993 scored scan flows alerted, all urgent,
    all PortScan. In-distribution (CIC-IDS2017 PortScan was also nmap), not proof of generalisation.
  - D2 PASS, but trivially: the probes were an 8 ms burst from one IP; grouping across 5-min windows
    (slow scans) is untested.
  - Stealth ON = known blind spot: dropped probes become 1-packet flows (skipped, as in training), so
    2 of ~2,000 probe flows were scored; still 1 urgent incident via the open ports 5000/7000.
  - G1 INCONCLUSIVE: too few false alarms in run 4 (3 < 4); counts favourable (hides 3 / 3, scans visible).
  - Live false alarms on browsing: run 4 0.114% (run 3 0.36%), all low tier; mDNS shift as in run 3 plus
    one unanswered TCP connection (timing shift).
  - Open for Phases 11-12: alert latency (packet clock; unbounded on a quiet interface; scans scored at
    shutdown in both parts); fragments not inspected.
  - Ideas logged for later, each needing its own pre-set rule: incident grouping across ALL tiers (993 urgent
    alerts -> 1 incident); counter of skipped single-SYN flows per remote per time window (stealth scans).
- Phase 10 closing plan (agreed 2026-10-13): tiers unchanged (0.3 low / 0.5 urgent); G1 NOT deployed.
  Phase 10 produces NO new combined risk score: an alert's risk stays detector p + tier, because Q1 tested
  the only candidate input (AE score) and it added nothing. Last design: incident grouping (display only).
  Latency, fragments, skipped-SYN counter -> Phase 11/12 open items.
- Incident grouping design (agreed 2026-10-13, BEFORE code). risk/incidents.py (pure function + CLI over
  run CSVs); live_detect wiring in Phase 11 (live code unchanged in Phase 10).
  - HARD RULE: grouping never hides or drops an alert; every alerted flow stays in the CSV and belongs to
    exactly one incident (otherwise it would be a suppression rule needing its own evaluation, like G1).
  - Input: ALL alerted own unicast flows (tier low or urgent), shutdown INCLUDED. Key = remote endpoint
    (the non-Mac side), not forward src. Scope-all CSVs are filtered to own unicast first.
  - Time = flow end time (last packet, packet clock). Inactivity gap: an alert joins the remote's incident
    if <= 300 s after its previous alert (convention, not tuned; configurable, Phase 17). Result must not
    depend on input order; a late alert bridging two incidents merges them.
  - Record: remote, first_seen, last_seen, n_flows, n_urgent, n_low, max_p, tier (highest), family counts,
    n_ports = distinct FORWARD destination ports (CSV dport: the port the initiator connected to; not the
    Mac's ephemeral ports, not the remote's source port - the scan used one, 47815).
  - R-I1 no alert lost: sum of incident n_flows == number of alerted flows; each alert in exactly 1 incident.
  - R-I2 hand-computed unit tests: same remote 4 min apart -> 1; 6 min gap -> 2; gap exactly 300 s -> joins;
    two remotes interleaved -> 2; urgent + low mix -> tier urgent, max p correct; non-alerted flows ignored;
    late alert bridging two incidents -> 1 merged; shuffled input -> identical incidents.
  - R-I3 known answers (fixed from earlier counts before code; correctness, not tuning):
    Part 3 -> 1 incident: 192.168.128.2, 993 flows, 993 urgent, max p 1.00, {PortScan 993}, n_ports 993.
    Part 4 -> 1 incident: 192.168.128.2, 2 flows, 2 urgent, ports {5000, 7000}, max p 0.79.
    Run 4  -> 3 incidents, 1 flow each, all low, n_ports 1 each.
    Run 3 (own unicast, shutdown included: 5 alerts, hand list) -> 5 incidents, 1 flow each, all low, n_ports 1:
      [LAN host A] 20:48:00 :5353 | [LAN host B] 20:52:02 :5353 | [LAN host C] 20:54:43 :5353 |
      [LAN host D] 20:55:30 :5353 | [hostel gateway] 20:58:35 dport 68 (DHCP server -> Mac, shutdown).
      (The earlier "4" was excl. shutdown with fixed windows; the 5th is the shutdown DHCP alert.)
  - R-I4: pass = every check exact; a mismatch is a bug to fix, never a reason to change the definition.
  - VERIFIED 2026-10-13: 12 / 12 checks pass; run 3 CLI shows the 5 expected incidents (confirmed by Samuel).

## Phase 11 (decision engine) - NEXT
Inputs: Phase 10 open items 1-5 above. Plan and rules agreed 2026-10-13, BEFORE any Phase 11 code.
Scope: Phase 11 DECIDES (pure function incident -> decision: action + reason string, no side effects);
Phase 12 ACTS (pf blocking, expiry, manual unblock, real notifications). Phase 11 only RECOMMENDS blocks:
SYN-scan sources are spoofable (no handshake; nmap -D decoys), so Phase 12 must require manual
confirmation or an expiry - never automatic permanent blocks.
Steps:
- 11.1 wall-clock age sweep: sweep clock = max(packet clock, wall now - MARGIN), MARGIN = 2 s; late-packet
  counter; replay self-tests (L-1, L-2). Touches flow_table.py + live_detect.py -> re-run all self-tests.
  11.1 CODE DONE 2026-10-13: FlowTable.expire(now_us) (clock = max(packet clock, now_us)), counters
  late_packets (L-2), resumed_after_age (info), wall_aged (info); live_detect passes now - MARGIN_S (2 s),
  records max capture lag, prints one summary line. Self-tests re-run by Samuel, all pass: flow_table 22
  (17 + F/G/H), packet_parser 15 (CLAUDE.md earlier said 14), flow_features 37 + names, scorer 8.
  L-1 FINDING (by analysis, before any live run): L-1 as worded cannot hold for a RESUMED key (quiet
  > 120 s, then a packet). Packet clock on a quiet interface: cut rule, new flow keeps old direction (D).
  Wall clock: flow already age-ended, new flow takes the sender's direction (dport differs; test H).
  Same packet partition. Pre-existing: the packet-clock sweep already does this on a busy interface.
  Options were: (a) narrow L-1; (b) apply D to resumed keys from the age memory.
  L-1 AMENDMENT (decided by Samuel 2026-10-13, BEFORE the live checks): option (a).
  Reason: 11.1 changes WHEN flows are scored; (b) changes WHAT the features are for resumed flows - a
  separate change needing its own step and checks (one change at a time). (b) is also only partial
  (120 s memory window), and the deviation already exists on busy interfaces with the packet clock.
  Amended L-1: identical results required for flows with no packet after start + 120 s. Resumed flows
  are a known, pre-existing deviation, measured live by resumed_after_age (a LOWER BOUND: it only sees
  resumes within 120 s after start + 120 s, the age-memory window).
  Pre-set rule: if resumed_after_age > 1% of scored flows in the 5-min browsing run -> option (b) becomes
  its own step 11.1b with its own checks; otherwise it stays a documented limitation.
  11.1 live-check rules (confirmed 2026-10-13, before the runs):
  - Browsing 5 min (en0, scope own): PASS iff late packets = 0. Info: max capture lag, resumed_after_age
    (vs scored flows, for the 1% rule above).
  - Scan repeat (Part 3 exactly: stealth OFF, VM nmap -sS -Pn 192.168.128.1 ONLY, live_detect --iface
    bridge100 --scope own --duration 300): PASS iff late packets = 0 AND >= 990 scan flows end 'age'
    (not shutdown). Info: alert time vs scan end (expected ~120-125 s), max capture lag.
  11.1 BROWSING RUN DONE 2026-10-13 (en0, scope own, 300 s) -> data/live/live_20261013_214307.csv.
  L-2 PASS: late packets 0; max capture lag 0.061 s (MARGIN 2 s); wall-aged 0 (busy en0: packet clock
  never lags). Pre-set rule TRIGGERED: resumed_after_age 70 vs 585 scored = ~12% > 1% (lower bound)
  -> option (b) becomes step 11.1b with its own checks (after the 11.1 scan repeat; no 11.1b code before).
  Info (from the counter's code + CSV, rule already decided):
  - resumed_after_age counts resumption EVENTS = new flows (one per key per age end), not packets -> 70 flows.
  - wall-aged 0 -> all 70 came from the PACKET-clock sweep: the pre-existing Phase 8 deviation, none
    caused by 11.1.
  - CSV matching (same key, previous flow ended 'age', new start within (120 s, 240 s] after its start)
    finds 50 scored resumed flows (TCP 26, UDP 24); the other 20 were skipped (zero duration) or had a
    skipped predecessor - not separable from the CSV (skipped flows are not logged).
  - Other side sent the first packet after the age end (the only case where features differ): 6 of 50,
    all UDP: 5 mDNS (5353 <-> 5353: destination_port same, fwd/bwd swapped) + 1 QUIC (destination_port
    443 -> 55796, 48 packets). The other 44 have the same direction and ports as D would give -> identical
    features. Resumed flows' tiers: 49 none, 1 low (non-flipped).
  11.1 SCAN REPEAT DONE 2026-10-13 (stealth OFF; VM nmap -sS -Pn 192.168.128.1; bridge100, scope own, 300 s,
  capture 16:28:50 -> 16:33:50 UTC) -> data/live/live_20261013_215850.csv. Flows 1,000, ALL end 'age',
  wall-aged 1,000, zero-duration skips 0, scored 1,000 (998 two-packet, 2 three-packet; 1,000 dports),
  urgent 1,000 all PortScan; late packets 0; max capture lag 0.151 s; slowest batch 73.8 ms.
  RULES: >= 990 scan flows end by age -> 1,000 PASS; late packets 0 -> PASS. STEP 11.1 LIVE CHECKS PASS.
  VM: nmap -sS -Pn 192.168.128.1 -oN scan_rep.txt, date -u 16:31:05 -> 16:31:25 UTC (nmap 13.16 s);
  998 closed, 5000/7000 open (same as Part 3).
  Probe times (CSV): first packet 16:31:25.868, last 16:31:25.882 UTC (14 ms burst). Age-end bound
  (start + 120 s) 16:33:25.868-.882; the sweep needs wall - 2 s - start > 120 s, checked every 1 s ->
  scoring inferred at ~16:33:27.9-28.9 UTC (~122-123 s after the probes). Measured bound: all flows ended
  'age', not shutdown, so all were scored before capture end 16:33:50 -> latency <= ~144 s.
  The CSV does NOT record the wall-clock scoring time (end_time = last packet time).
  Zero-duration skips 0 here vs 7 in Part 3: consistent with same-microsecond coincidences (info only).
- 11.1b (triggered by the 1% rule): apply D to keys resuming after an age end. Rules agreed 2026-10-13,
  BEFORE code. Change: the age memory stores the old flow's src/sport/dst/dport; a packet of that key with
  t > start + 120 s starts a new flow with the OLD direction and ports, first packet fwd (exactly the cut
  rule). Late packets (t <= start + 120 s) unchanged: counted (L-2 failure), new flow in sender's direction.
  AGE_MEMORY_US = 3600 s after start + 120 s: a CONVENTION (bounded stand-in for CICFlowMeter's unlimited
  flow memory), not tuned. A NEW connection reusing the same key within the window also gets D, as in
  CICFlowMeter. Info counter resumed_other_side = resumed flows whose first packet came from the other side
  (= flows the old code would have flipped).
  - K-1 resumed key, quiet interface: packet clock vs wall clock -> identical packets per flow, all 53
    features, direction and ports (dport 6000); end_reason may differ (timeout vs age), as in L-1.
  - K-2 same + unrelated traffic moving the packet clock past 120 s -> the key's flows identical to the
    run without that traffic.
  - K-3 resume beyond the memory window -> new flow takes the sender's direction (documented, tested).
  - K-4 regression: checks A-G pass; packet_parser, flow_features, scorer self-tests pass.
  - K-5 live 5-min browsing (en0, scope own). "Flipped" (defined before running) = a scored flow whose key
    matches an earlier AGE-ended flow, starting within (120 s, 120 s + 3600 s] after that flow's start,
    whose forward (src, sport) differs from it. PASS iff late packets 0 AND 0 flipped. Info: resumed flows
    (counter + CSV matches), resumed_other_side (old code would have flipped; previous browsing run: 6).
    ADDED 2026-10-13 (before the K-5 run): K-5 only counts if the summary shows resumed_after_age > 0
    (report resumed_other_side too). If resumed_after_age = 0 -> "NOT EXERCISED" (not a pass); repeat the run.
  - Comparability: after 11.1b, live runs are not exactly comparable with runs 3/4 for resumed flows
    (~1% of flows; none of the affected ones alerted in the 11.1 browsing run).
  11.1b CODE DONE 2026-10-13: flow_table.py (AGE_MEMORY_US, _resumed_ends, counter resumed_other_side;
  test H replaced by K-1..K-3), live_detect.py summary line, inference/check_resumed.py (K-5 checker).
  K-1..K-3 OK (flow_table 25 checks); K-4 OK (packet_parser, flow_features, scorer pass) - my run,
  to be confirmed by Samuel. Checker negative control: on the PRE-11.1b browsing run
  (live_20261013_214307.csv) it finds 50 resumed, 6 flipped -> FAIL, matching the earlier analysis,
  so it can detect flips.
  VERIFIED by Samuel 2026-10-13: K-1..K-4 PASS (flow_table 25/25, packet_parser 15/15, flow_features 37/37
  + names 53/53, scorer 8/8 urgent 1482 / low 43). K-5 PASS: data/live/live_20261013_222002.csv (5 min, en0):
  late packets 0; max lag 0.074 s; resumed_after_age 62 (other side 19, D applied to all) -> exercised;
  check_resumed: 44 resumed matched (UDP 36, TCP 8), tiers none 43 / low 1, flipped 0.
  STEPS 11.1 AND 11.1b COMPLETE.
  Info (not comparable with runs 3/4): 5 low alerts, 0 urgent (excl. shutdown 3 / 327 = 0.92%). The resumed
  low alert = [HTTPS server A]:443 -> Mac:60572 TCP, 3 packets (2 fwd + 1 bwd), first flag A, shutdown,
  p 0.42; its predecessor (same key, server-forward, 15 packets, ended 'age' at 119.9 s) had p 0.04.
  Whether it was one of the 19 other-side cases (i.e. whether the old code would have scored it
  differently) CANNOT be told from the CSV: under D the first packet is fwd whoever sent it, and the
  counter is aggregate only. Optional for 11.4: log per flow whether D was applied and who sent first.
- 11.2 rules (agreed 2026-10-27, BEFORE code). risk/incidents.py.
  A. Incident.inbound_ports / n_inbound_ports = distinct forward dports of alerted flows the REMOTE started:
     TCP: forward src = remote AND first packet a pure SYN (S without A); UDP: forward src = remote.
     Reason: a TCP flow picked up mid-connection has the server as forward. (Corrected reasoning: incidents
     hold only ALERTED flows, so a CDN would need 10 alerted mid-connection flows from one server - smaller
     risk than first stated; the definition is still worth having.)
     LIMITATIONS: scans not starting with a SYN (e.g. FIN/NULL/Xmas, ACK) get n_inbound_ports 0 -> can never
     reach RECOMMEND_BLOCK (at most NOTIFY if urgent) - deliberate, safer against blocking innocent servers.
     UDP has no SYN, so "remote first" can be wrong for UDP flows already running at capture start.
  B. IncidentTracker (incremental): add(alerts, now) in scoring order -> (created/changed/merged incidents,
     incidents that became final). An alert joins an open incident of its remote if its time is within
     [first_seen - 300 s, last_seen + 300 s]; touching 2+ open incidents -> merged into the earliest (keeps
     its id, records merged ids). FINAL when now - last_seen > 300 s + MAX_LATENESS; MAX_LATENESS = 125 s
     (convention: FIN-scored flows ~0 s late, age-scored <= 120 s + 2 s MARGIN + 1 s batch; cut flows no
     later with the wall-clock sweep). An alert that would join a FINAL incident -> late_alerts += 1 (must
     be 0) and starts a new incident. True lateness measurable only after 11.4 (wall-clock scoring time).
  Checks (pass = every check exact; a mismatch is a bug, never a reason to change a definition):
  - I-1 unit tests n_inbound_ports: remote SYNs to 10 Mac ports -> 10; Mac to 10 remote ports -> 0
    (n_ports 10); remote first packet A / PA (no SYN) -> 0; UDP remote first -> 1; 9 vs 10 exact.
  - I-2 known answers: Part 3 993; Part 4 2 {5000, 7000}; run 4 0 for all 3 incidents; run 3 0 for the 4 mDNS
    incidents, 1 for DHCP ([hostel gateway]:67 -> Mac:68, UDP, remote first); K-5 run (live_20261013_222002.csv)
    0 for the two remote-TCP-server incidents ([HTTPS server B], first flag PA; [HTTPS server A], first flag A).
  - I-3 incremental == batch: random alert streams (several remotes, random times, random batches, lateness
    0-125 s), after finalising -> identical to build_incidents(); 200 seeds; late_alerts 0.
  - I-4 merge by hand: alerts at 0 s and 500 s -> 2 open; late alert at 250 s -> 1 incident, 3 flows, merge
    recorded; nothing final in between.
  - I-5 finality: not final while now - last_seen <= 425 s, final after; a final incident never changes;
    an alert beyond the bound -> late_alerts 1 + new incident (documented).
  - I-6 real CSVs (Part 3, Part 4, run 3, run 4, K-5 run) fed in CSV ROW ORDER (= real scoring order) with
    now = max end_time seen so far (a LOWER BOUND of real time) -> equal to the batch result, late_alerts 0.
    (Fixed by Samuel: sorting by end_time would make lateness 0 and never exercise merge/finality.)
  - I-7 no alert lost (R-I1) for the tracker too.
  11.2 CODE DONE 2026-10-27 (risk/incidents.py: is_pure_syn, Incident.inbound_ports / merge / touches,
  IncidentTracker add / finish / incidents). Self-test 30 / 30 (12 Phase 10 + 18 new) - my run, to be
  confirmed by Samuel. I-3: merges 299, finals before end 2,506 over 200 seeds (exercised), late 0.
  I-6 info (row order, now = max end_time): out-of-order alerts Part 3 60, Part 4 0, run 3 5, run 4 3,
  K-5 4; finals before end 0 / 0 / 1 / 2 / 0; late 0 everywhere. Real data exercised out-of-order
  arrival and finality, but no merge (merges only exercised by I-3 / I-4).
  I-4 CORRECTION (infeasible case, not tuning): 0 s / 500 s as written cannot stay open - the 0 s incident
  is final at now 500 s > 425 s. Same shape tested with 0 s / 360 s and the late alert at 240 s scored at
  360 s (lateness 120 s <= 125 s). APPROVED by Samuel 2026-10-27: a correction of an infeasible test case
  (same shape, same expected result, only the numbers changed, no rule) - NOT tuning.
  Recorded: real CSVs exercised out-of-order arrival and early finality but NO real merges; merging is
  verified only by the synthetic I-3 / I-4.
  VERIFIED by Samuel 2026-10-27: python -m risk.incidents 30 / 30 OK. STEP 11.2 COMPLETE.
  (Carried to 11.3: a merged incident keeps the higher decision; nothing re-notified.)
- 11.3 decide() + unit tests + known answers (D-1..D-5, E-1, E-2).
  11.3 CODE DONE 2026-10-27: risk/decide.py - decide() (pure), DecisionEngine.update(incidents, now) ->
  Events (every update logged; level never lowered, a merged incident keeps the highest level of its
  parts; notify only when the level RISES to NOTIFY / RECOMMEND_BLOCK; cap 5 per 60 s sliding window, the
  rest folded = logged + one SUMMARY event), Protected + read_protected(iface) (own IP + subnet broadcast
  from ifconfig, gateway from route -n get default, IPv4 DNS from scutil --dns; multicast / loopback /
  link-local by address type). Self-test 19 / 19 (E-1 15 incl. parsing on sample outputs; E-2 4) - my run,
  to be confirmed by Samuel. E-2 used own IP + broadcast only (gateway/DNS of those past runs unknown).
  Notes: the keep-higher-level merge test is synthetic (a real merged incident has the union of inbound
  ports, so decide() alone would already give RECOMMEND_BLOCK); a folded incident is not re-notified later
  unless its level rises again; the protected list is read ONCE at startup (a network change during a run
  is not picked up - limitation). [hostel gateway] = gateway still UNVERIFIED (check with --show-protected en0
  on the hostel network).
  VERIFIED by Samuel 2026-10-27: python -m risk.decide 19 / 19 OK. STEP 11.3 COMPLETE.
  --show-protected en0 read live on the PERSONAL HOTSPOT (hostel Wi-Fi down): own 172.20.10.2, gateway
  172.20.10.1, DNS 172.20.10.1, broadcast 172.20.10.15 + 255.255.255.255 -> live route/scutil parsing works.
  The hostel claim ([hostel gateway] = gateway) stays UNVERIFIED until a run on the hostel network.
  Runs on the hotspot are a different network from runs 3/4 (not directly comparable false-alarm numbers).
- 11.4 wire into live_detect: decision lines printed; incidents + decisions logged to CSV.
  11.4 rules (agreed 2026-10-27, BEFORE code). "D applied" per-flow logging LEFT OUT (one change per step;
  info only). Startup: read_protected(iface), printed. Each 1 s batch: own unicast alerts -> IncidentTracker
  -> DecisionEngine (now = wall clock). Console: alert lines unchanged; [DECISION] lines only for
  notifications + SUMMARY (SHOW -> log only, D-3). Shutdown: tracker.finish(); summary adds incidents,
  decisions, notifications sent / folded, late_alerts. Logging: flows CSV gets scored_at (wall time) as an
  APPENDED column; decisions_<time>.csv (one row per decision event); incidents_<time>.csv (final incidents,
  at shutdown); runinfo_<time>.json SAVED AT CAPTURE START: interface, own IP, network, gateway, DNS,
  broadcast and settings (MARGIN 2 s, gap 300 s, N 10, notify cap 5/min, ...).
  - W-1 offline end-to-end: the pipeline class live_detect calls, replayed over Part 3, Part 4, run 3, run 4
    in CSV row order -> E-2 final decisions; Part 3 EXACTLY 1 notification, no SUMMARY (deterministic).
  - W-2 every live run: every scored flow has scored_at; sum of incident n_flows == own alerts (R-I1 live);
    every decision event in the decisions CSV; late_alerts 0; the run-info record exists with all fields.
  - W-3 live scan dry run (Part 3 command: VM nmap -sS -Pn 192.168.128.1 ONLY, bridge100, --duration 600).
    PASS: 1 incident, FINAL decision RECOMMEND_BLOCK, AT MOST 2 notification lines (NOTIFY possibly
    followed by one escalation - correct D-2 if the first batch holds < 10 inbound scan flows), no SUMMARY,
    late_alerts 0. Info: actual number of lines (1 or 2); decision time - last packet of the 10th inbound
    scan flow (rehearsal of the E-3 measurement, not E-3).
  - W-4 no feature change: flow_features / flow_table untouched; the flows CSV's first 66 columns (13 meta +
    53 features) keep names and order; slowest batch < 1 s (info; last 73.8 ms).
  - W-5 short benign run, en0 on the iPhone HOTSPOT, 5 min: FUNCTIONAL CHECK ONLY (no crash, W-2 holds).
    Its alert/decision counts are NOT comparable with runs 3/4 (different network).
  11.4 CODE DONE 2026-10-27: risk/pipeline.py (IncidentPipeline step / finish, event_row, incident_row,
  replay for W-1, --check STAMP for W-2); live_detect.py wired (protected list printed, runinfo_<stamp>.json
  written after model load and before capture, scored_at column appended, decisions_ / incidents_ CSVs,
  [DECISION] lines for notifications, summary line, run-info 'end' block with decision_events / late_alerts).
  W-1 PASS (my run): Part 3 final RECOMMEND_BLOCK, exactly 1 notification, 0 SUMMARY; Part 4 NOTIFY (1);
  run 3 SHOW x5, run 4 SHOW x3 (0 notifications); every incident logged, no alert lost, late 0.
  W-1 replay batching (not specified in the rule; my choice, stated): consecutive 'shutdown' rows form ONE
  batch (they were scored in one flush), every other row its own batch; now = max end_time so far.
  One-row batches would give Part 3 NOTIFY then RECOMMEND_BLOCK (2 lines) - the case W-3 allows.
  W-4 (offline part) PASS: flows CSV header = old 66 columns unchanged + scored_at appended (checked
  against live_20261013_222002.csv and live_20261012_224746.csv); flow_features.py (9 Oct) and
  flow_table.py (13 Oct, 11.1b) untouched in 11.4. Slowest batch < 1 s: to be read from W-5 / W-3.
  Note: on bridge100 the gateway/DNS read are those of the default route (en0 network), not the bridge.
  W-5 PASS 2026-10-27 (run 20261027_155523; en0 on the iPhone HOTSPOT, 5 min; FUNCTIONAL ONLY, counts NOT
  comparable with runs 3/4): no crash; 432 scored, 1 low alert -> 1 incident -> SHOW; notifications 0;
  late packets 0; late_alerts 0; max lag 0.080 s; slowest batch 47.7 ms (< 1 s, W-4 live part OK).
  W-2 (python -m risk.pipeline --check): 6 / 6 OK.
  Info: wall-aged 77 on the hotspot (hostel en0 was always 0) -> the 11.1 wall-clock sweep stepped in on a
  real network with sparse IPv4 traffic. QUIC dropped to 4 flows (most hotspot traffic is IPv6).
  LIMITATION (numbers from this run): IPv6 not parsed -> on the hotspot skip_ipv6 = 76.4% of packets and the
  Mac's own IPv6 share = 36.2% (hostel Wi-Fi: 0.2-3%): on a mobile hotspot about a third of own traffic is
  invisible to the detector (and cannot be decided on).
  W-3 PASS 2026-10-27 (run 20261027_161038; bridge100, --duration 600; stealth OFF). VM: nmap -sS -Pn
  192.168.128.1 -oN scan_w3.txt, 10:43:54 -> 10:44:15 UTC (13.16 s); 998 closed, 5000/7000 open. Flows 1,000,
  all ended by age (wall-aged 1,000); scored 1,000; urgent 1,000 PortScan; late packets 0; max lag 0.151 s;
  slowest batch 113.8 ms. Incidents 1 from 1,000 own alerts; final RECOMMEND_BLOCK; notification lines 1;
  folded 0; SUMMARY 0; late_alerts 0. W-2 --check 6 / 6 OK. Rules -> PASS (lines: 1).
  Info (from the run files; Mac local time +0530): 1,000 inbound flows (SYN-first from the VM), last packets
  16:14:15.683-.701 local (10:44:15 UTC; 19 ms burst). 10th inbound flow's last packet 16:14:15.683; first
  RECOMMEND_BLOCK decided_at 16:16:18.552 -> LATENCY 122.87 s (E-3 limit 125 s; rehearsal only).
  First real LATENESS measurement (scored_at - end_time, all 1,000 flows, ONE scoring batch): max 122.85 s,
  median 122.84 s, min 122.83 s vs MAX_LATENESS 125 s -> within the bound, but headroom only ~2.1 s
  (2-packet flows: end ~= start, so lateness ~= 120 s + MARGIN 2 s + batch tick). Worst case for short flows.
  STEP 11.4 COMPLETE (W-1..W-5 all pass).
- CIC-IDS2017 scan types (checked 2026-10-27 on the official dataset page unb.ca/cic/datasets/ids-2017.html;
  the ICISSP 2018 paper itself not read): Friday July 7 afternoon PortScan, attacker Kali 205.174.165.73 ->
  firewall 205.174.165.80 -> victim Ubuntu16 192.168.10.50. "Firewall Rule on": 12 windows, no types given.
  "Firewall rules off": sS, sT, sF, sX, sN, sP, sV, sU, sO, sA, sW, sR, sL, sI, b (15 types, 2-3 min each;
  the page does not say "nmap" there, the letters are nmap's flags). -> -sT IS in the dataset's scan
  types. Timing templates (-T2) are NOT given; -T2 changes the gap BETWEEN probes (each probe is its own
  flow, different dport), not the per-flow features.
- 11.5 procedure (agreed 2026-10-27, BEFORE the runs).
  Sitting A (slow connect scan, host-only): firewall OFF, stealth OFF (record both); VM host-only (ping 8.8.8.8
  must fail). Mac: live_detect --iface bridge100 --scope own --duration 1200. ~30 s later in the VM:
  date -u; nmap -sT -T2 -Pn 192.168.128.1 -oN scan_slow.txt; date -u  (target 192.168.128.1 ONLY).
  Then python -m risk.pipeline --check <stamp>.
  E-3 PASS: exactly 1 incident for 192.168.128.2, final decision RECOMMEND_BLOCK, first RECOMMEND_BLOCK
  within 125 s of the 10th inbound scan flow's last packet. Standing rules: late packets 0, late_alerts 0, W-2.
  Definition (fixed): inbound scan flow = flow from 192.168.128.2 whose first packet is a pure SYN; the 10th =
  the 10th DISTINCT port by last-packet time (same calculation as the W-3 rehearsal).
  PREDICTION recorded before the run: latency ~123 s vs the 125 s limit (headroom ~2 s, as in W-3); likely
  NOTIFY then RECOMMEND_BLOCK (alerts trickle ~2-3 per batch; E-3 does not limit lines). If the latency fails
  by a small margin it is a RECORDED FAIL with the cause analysed - NOT a reason to move the limit.
  Sitting B (run 5): WAIT for the hostel Wi-Fi (comparability with runs 3/4 + gateway question). VM off;
  firewall/stealth OFF; VPN/Private Relay off; live_detect --duration 900 --scope own, normal browsing; --check.
  E-3 PASS: 0 RECOMMEND_BLOCK. Info: NOTIFY count, final decisions, main metric, IPv6 share; runinfo gateway
  settles [hostel gateway].
  After both: risk/evaluate_e3.py applies E-3 exactly as defined.
  SITTING A DONE (run 20261027_170042, risk/evaluate_e3.py): E-3 slow scan PASS - 1 incident for
  192.168.128.2, final RECOMMEND_BLOCK, latency 121.24 s <= 125 s (prediction ~123 s), late_alerts 0.
  1,000 inbound pure-SYN flows over ~6.7 min (17:02:43 -> 17:09:25 local) stayed ONE incident. 998 / 1,001 VM
  flows alerted; NOT alerted: the two open-port connect flows (:7000, :5000, 6 packets, p 0.11 / 0.12 - full
  handshake looks benign) + the VM's DHCP (p 0.14). NOTIFY first, RECOMMEND_BLOCK 4 s later (as predicted).
  -sT is in the CIC-IDS2017 scan types (in-distribution per flow).
  SITTING B DONE 2026-10-29 (run 5 = 20261029_204220; hostel Wi-Fi, en0, scope own, 900 s, VM off):
  E-3 benign PASS - 0 RECOMMEND_BLOCK (finals: NOTIFY 1, SHOW 5). Late packets 0, late_alerts 0, slowest
  batch 308.6 ms (1.44M packets); W-2 --check 6 / 6 OK. Gateway/DNS [hostel gateway] (as runinfo 170042).
  Alert analysis (risk/evaluate_run5.py; rule fixed by Samuel BEFORE the analysis: own-initiated = false
  alarm; remote-initiated pure SYN to the Mac = possible real probe, NOT confirmable; else unclear):
  - [LAN host E] (incident 1, NOTIFY): 8 urgent PortScan flows, all SYN -> Mac:8002 -> RST (2 packets),
    in 4 pairs (attempt + retry 2-3 s later, new source port) at 20:42:28, 20:43:04, 20:44:59, 20:49:00
    -> possible probe x 8. ONE port, repeated with growing gaps: the pattern of an app retrying a service,
    not a port scan (hypothesis). Same address + same port 8002 in run 2 (8 Oct, Mac then [Mac IP, hostel 1])
    and mDNS from it in run 1 / 9 Oct 00:16 run; 0 flows in run 3 (scope all) and run 4. DHCP: same IP is
    not proof of the same device. D-4 worked as designed: urgent but 1 inbound port < 10 -> NOTIFY, never
    a block; 1 notification, the 7 later updates logged only.
  - [LAN host F] -> Mac:62078 pure SYN, low 0.44 PortScan, shutdown -> possible probe (62078 = Apple
    device sync port; hypothesis). 2 own-initiated (unicast mDNS replies Mac:5353, low DoS - same type as
    runs 3/4). 2 unclear ([HTTPS server D]:443 and [HTTPS server E]:443 -> Mac, first flag A = mid-connection
    pickup, very likely the Mac's own HTTPS; the second 124,490 packets, 'Bot' p 0.34).
  - Main metric (own excl. shutdown, 1,397): A every alert = false alarm 12 = 0.86% (CI 0.44-1.50%);
    B possible probes removed 4 = 0.29% (CI 0.08-0.73%); own-initiated only 2 = 0.14%. Run 3 0.36%
    (0.10-0.91%), run 4 0.11% (0.01-0.41%). B is in line with run 3; A is above both (all 8 extra = the
    8002 retries). Different days/traffic: not a controlled comparison. First URGENT alerts in a browsing
    run - all from the 8002 attempts.
- 2026-10-28 DEADLINE MODE (Samuel's instruction): big steps, minimal working versions with quick
  self-tests, brief notes. Phases 12-21 prototypes below.
  - GATEWAY ANSWERED: runinfo_20261027_170042.json (default route read at startup, hostel network) records
    gateway [hostel gateway] and DNS [hostel gateway] -> [hostel gateway] IS the hostel gateway (+ DNS + DHCP server).
  - Phase 13 db/store.py (SQLite data/live/guardian.db: runs, flows, incidents, decisions; idempotent import
    of every run with a runinfo file). Self-test 6/6 (W-3 run).
  - Phase 14+15 api/app.py (Flask, 127.0.0.1:5000; /api/runs, /summary, /incidents, /decisions, /alerts,
    /alerts/<row>/explain, /blocks) + api/static/index.html (run selector, tiles, Chart.js alerts/min,
    incidents, proposed blocks, alerts + detail, decisions). Self-test 10/10 (W-3 run: 1 incident, 1,000
    alerts, RECOMMEND_BLOCK). Server smoke test: 3 runs served, / returns 200.
  - Phase 12 response/blocker.py: RECOMMEND_BLOCK -> pf table rule text + expiry (TTL 3600 s), DRY RUN ONLY
    (no subprocess; never executed); refuses protected / IPv6. Self-test 10/10.
  - Phase 16 explain/benign_distance.py: top-5 |z| vs BENIGN train mean/std in model input space (profile
    models/benign_profile.json, 1,657,387 rows). NOT model attribution (not SHAP). Self-test 4/4. My first
    draft also required |z| >= 2 for the top feature; the W-3 SYN->RST flow's top |z| is only 1.55
    (log-scaled benign spread is wide), so that invented check was dropped, not tuned.
  - Phase 17 config.yaml + guardian_config.py (validated defaults; live_detect reads it at startup, warns on
    any change, records it in runinfo; FlowScorer.urgent per instance). Self-test 4/4: config == code values.
  - Phase 18 tests/run_all.py: 13 / 13 PASS (all self-tests, one table).
  - BUG FIX (found by Samuel, Flask traceback): dashboard fires 5 requests at once; Flask threads shared ONE
    sqlite connection -> race (fetchone() None -> TypeError / 404 / 500). Fix: one connection per request
    (flask.g, closed in teardown_appcontext); frontend panels load independently and show "could not
    load". New concurrency test (real threaded server, 5 endpoints x 20 rounds per run; --test on W-3 run,
    --stress on all runs): 0 failures. Negative control with the old shared connection: 34 / 300 fail.
  - Dashboard redesign (SOC dark theme; HTML/CSS/JS only, API unchanged; ?run=<stamp> deep link added).
    Checked in headless Chrome for all 3 imported runs: 0 console messages (console capture verified with a
    probe page), 0 "Could not load", all panels rendered (W-3: 200 of 1,000 alert rows, ribbon, latency KPI
    122.9 s). The latency KPI = first alert's last packet -> first notification (display only; E-3 uses
    the 10th inbound flow, e.g. 121.24 s vs KPI 120.7 s on the E-3 run).
- 2026-10-28 DEPTH WORK (git initialised; .gitignore: data/raw, data/processed (1 GB derived), data/live,
  *.db, venv, __pycache__; commit after every step).
  - Step 1: light theme default + dark toggle (localStorage, try/catch; ?theme= for tests). db.store import
    tolerates runs still in progress (empty CSV). New tests/check_dashboard.py (headless Chrome, every run x
    both themes: 0 console messages, 6 KPI tiles, no "Could not load") added to run_all.
  - Step 2 (Phase 16 proper): explain/tree_contrib.py - Saabas tree-path contributions of the deployed RF
    (own implementation on sklearn trees): max |bias + sum - p| = 3.3e-16 on 500 live flows (rule < 1e-6:
    PASS); bias 0.170. API /alerts/<row>/contrib; dashboard detail tabs "Model contribution" (default) +
    "Distance from benign"; ?alert=<row> deep link; browser check covers the detail.
    destination_port reliance (explain/port_reliance.py, docs/port_reliance.md; rule set before running:
    "relies heavily" if missed attacks rise > 50%, mean of 5 permutation seeds, no retraining): validation
    199,741 rows - missed 6 -> 312.2 (+5,103%), false alarms 81 -> 3,314.6 -> RELIES HEAVILY. Mostly DoS
    (0 -> 262.8); PortScan 0 -> 0, Infiltration 0 -> 0. Caveat: deployed RF saw these rows (in-sample
    baseline); shuffling also creates unrealistic port/feature combinations. Weakness: attackers choose ports.
  - Step 2b/2c (REPORT ONLY, deployed model unchanged; explain/port_ablation.py; rules set before running).
    Fit-only RF reproduces Phase 9 (29 missed / 124 false alarms). 2b permutation (held-out val): missed
    29 -> 392.0 (+1,252%), false alarms 124 -> 3,715.2 -> RELIES HEAVILY. 2c ablation (retrained on fit
    WITHOUT destination_port; rule: removable iff missed AND false alarms each rise <= 20%): missed 53 (+83%),
    false alarms 181 (+46%) -> PORT IS NEEDED BY THIS MODEL. Shuffling overstates the dependence (breaks the
    port's link to other features); the ablation shows the forest partly re-learns without it, but not
    enough. Details per family: docs/port_reliance.md.
  - Step 3 (Phase 19): tests/performance.py -> docs/performance.md (targets set before running: >= 5,000
    flows/s at batch 1,000; every batch of 1,000 < 1 s). Full path features -> preprocess -> RF x2 ->
    incidents -> decisions, n_jobs=1: batch 1 262 flows/s (3.8 ms/flow, matches Phase 7's 3.66 ms),
    100 11,146/s, 1,000 23,697/s (slowest 43 ms), 10,000 27,147/s (slowest 373 ms); peak RSS 407 MB;
    scorer ~70-85% of time. BOTH TARGETS PASS. Synthetic mix (seed 42) - not real traffic.
  - Step 4 (Phase 15 live): risk/livestate.py (LiveState: livestate_<stamp>.json after every batch, atomic
    write, summary in /summary shape, incidents open/final, last 300 decision events, last 200 alerts with
    their CSV row_id); live_detect writes it (errors never stop detection) and records runinfo["code"] =
    {commit, dirty}. /api/live (live iff running and file < 10 s old). Dashboard polls every 3 s: LIVE
    badge, auto-switch unless a run was picked, live render; on capture end auto re-import + full view.
    Tests: replay of 3 runs in their real scoring batches (grouped by scored_at) -> final live state ==
    incidents CSV (ids, remotes, flows, final actions), alerts == CSV, decision events == decisions CSV,
    totals never fall; /api/live on/off; headless Chrome live view (badge, auto-select, open incident).
    Not browser-tested: the live -> ended transition (re-import) - covered only by the API off-state test.
  - Step 5 (Phase 12 enforced, SAFE): response/enforcer.py (blocker.py stays dry-run, no command execution;
    blocker --enforce delegates). pf anchor com.apple/guardian ONLY (default /etc/pf.conf evaluates
    anchor "com.apple/*" - checked by reading the main ruleset; abort if absent, never load it ourselves);
    table guardian_block; rules: block drop in from <t> / out to <t>. Hard limits: 192.168.128.0/24 only (not
    .0/.255), protected refused (en0 list + the bridge's own IP), typed "yes", TTL default 600 s (1..3600)
    with reaper, cleanup on exit/Ctrl+C/SIGTERM (table flush + anchor -F rules + pfctl -X token only if we
    enabled pf), audit data/live/blocks_audit.csv, assert_safe() refuses any call outside the anchor,
    "-F all", pf.conf or file loads. Self-test 13/13 with a fake pfctl (no sudo). Emergency cleanup in
    README. Live tests B-1..B-4 (rules set before running; procedure docs/blocking_test.md): B-1 all 5
    ports filtered while blocked; B-2 baseline states after unblock; B-3 curl status line before / during /
    after; B-4 pf status + references equal baseline, anchor and table empty, audit rows present. PENDING.
    B TESTS (Samuel, 2026-10-28/29): baseline pf Enabled, one pfd token, anchor absent, curl 200, VM 3 closed /
    2 open. B-1 PASS (2 block rules + table 192.168.128.2; VM scan all 5 ports filtered). B-3 curl HTTP/2 200
    before + during (+ after manual cleanup). FINDING: T1 tab closed by mistake (Cmd+C) -> enforcer killed by
    SIGHUP without cleanup; rules + table stayed, in-process expiry never fired. Cleaned with the emergency
    command, state verified back to baseline. B-2 / B-4 to be REDONE with Ctrl+C.
    STATUS CHECK 2026-10-31 (primary records only - audit log, state file, Samuel's terminal reports; Review 3's
    "B-1 to B-4 pass" line is NOT evidence, it is the claim being checked): B-1 and B-3 PASS (reported 2026-10-29).
    The audit log has a block + Ctrl+C cleanup after the 5b fix (d698379, 19:10 local): add 20:31:51, SIGINT
    20:32:50, table flush + rules cleared - but no B-2 nmap result and no B-4 status/references comparison was ever
    reported. B-2 and B-4: NOT DONE, to be re-run. README corrected (it had briefly cited Review 3).
    FIX (step 5b): SIGHUP handled like SIGINT/SIGTERM; enforcer now runs AS ROOT (a sudo ticket is tied to the
    terminal, so cleanup after SIGHUP would otherwise fail); output best-effort (closed terminal never stops
    cleanup); start-up stale_cleanup (anchor rules/table non-empty, state file present, or audit add with no
    later cleanup -> flush + release a dead run's token, audit "stale_cleanup"); data/live/blocks_state.json
    keeps expiry + token; --cleanup command. Self-test 19/19 (fake pfctl). Optional live tests B-6 (close
    terminal -> clean within 5 s) and B-7 (kill -9 -> --cleanup clears) in docs/blocking_test.md.
    Limitation documented: SIGKILL / crash / power loss leave a block until the next start or --cleanup.
    Note: the real audit log still has B-1's unmatched add -> the next enforcer start logs one stale_cleanup.
  - Step 6 (Phases 17 + 20): /api/settings + read-only Settings panel (config.yaml vs validated vs the
    selected run's runinfo settings; invalid config shown, never crashes). guardian.py: `python -m guardian
    --iface <if>` starts api.app (own process group) + live_detect (foreground) as subprocesses - no change
    to live_detect.py or enforcer.py (B tests running); Ctrl+C lets live_detect shut down cleanly; never
    enforces blocks. Self-tests: launcher (commands + dashboard up/down), API settings, browser settings
    panel (9 rows).
  - Phase 20-21 README.md (setup, run table, API, key results, limitations, 5-minute demo script).
  - Step 7 (run 5 follow-up, 2026-10-29). Dashboard BUG (Samuel): after run 5 ended the page stayed on LIVE
    with in-progress numbers (12 alerts / 5 incidents vs final 13 / 6). Cause confirmed: livestate file holds
    the final state (running false, 13 / 6, 20:57:21) but guardian stopped the dashboard with the capture and
    the page ignored failed polls silently. Fix: guardian keeps the dashboard running after the capture by
    default (Ctrl+C stops it; --stop-dashboard = old behaviour; SIGHUP/SIGTERM never leave it orphaned);
    page shows a banner when polling fails ("Dashboard server stopped ... last live update, not the final
    results", badge "connection lost") and an info banner when a capture ends ("Capture ended ... imported,
    N alerts / M flows"). db.store / api.app take runs_dir (tests only). End-to-end browser tests: run 5
    replayed as a running capture (12 / 5) -> capture ends on the 2nd poll -> page imports and shows 13 / 6
    with the banner; server stopped on the 2nd poll -> warning banner, last live view kept. Negative control:
    old page fails both. Launcher self-test: dashboard still answers after the capture, stopped afterwards.
  - Step 8 (2026-10-29) dashboard visual redesign, UI ONLY (index.html; no API/data/logic change): dark default
    (light restyled, toggle kept), Inter + system fallback (checked offline: fonts + Chart.js blocked -> fallback
    font and "Chart unavailable"), 12-col layout, 6 KPI cards 3x2 / 2x3 / 1 col, soft-fill pills + 3 px accent
    bars, incident metric rows aligned, header icon buttons + mono status strip. Contrast: all text token pairs
    >= 4.5:1 in both themes (computed; min dark 4.77, light 4.89). Status strip has NO commit: the API does not
    expose runinfo["code"] (adding it = API change, left out). Fixed: page opened a detail for row 0 when no
    ?alert= was given (Number(null) = 0). Screenshots checked at 1440 px (both themes) and 390 px (iframe;
    headless Chrome's minimum window is 500 px).
  - Step 9 (2026-10-29) line charts + auto live refresh (UI + small API additions; no detection/decision change).
    API: /api/runs/<stamp>/timeline (per-second urgent/low/flows by flow end time); code commit in /summary and
    /api/live (from runinfo); /api/live/<stamp>/alerts/<row>/contrib|explain from the live CSV (409 if the row
    is not written yet / half-written). LiveState: per_second counters (self-test: sums == CSV).
    Page: Alert trend (urgent/low lines, monotone, 10% fill, zero-filled buckets 5 s < 5 min, 15 s < 20 min,
    else 1 min; log/linear toggle; log draws 0 on the baseline) + Traffic chart (flows/bucket, same axis).
    Spike marker = VISUAL AID ONLY: bucket total >= 5 AND >= 3x median of the previous 10 buckets (0 if none).
    Auto refresh switch (2/3/5 s, "Updated N s ago"), KPIs count up in place, charts updated in place
    (rebuilt only when the bucket size changes), fresh rows/incidents highlighted + "+N new" chips, filter/
    sort/scroll/selection kept, 3 failed polls -> banner + Reconnect, code commit in the status strip.
    Tests: tests/check_live_ui.py (headless Chrome over CDP pipe, real time): run 5 replayed in 8 chunks of its
    real scoring batches; W-3 -> 1 spike, run 4 (test-only runinfo) -> 0; pause/resume; live -> ended; contrast
    computed from the CSS (found + fixed: light urgent / blue pills on selected or highlighted rows were
    4.21 / 4.50 -> --urgent-fg #A11D1D, --safe-fg #1E40AF). run_all 20 / 20.
  - Step 10 (2026-10-29) chart refinement (UI only): markers only on non-zero buckets (spike larger), Urgent
    drawn over a thicker Low, straight segments when < 25% of buckets have alerts (else monotone; neither dips
    below 0), 6% fill, y-axis integer ticks with at least 0-3 (+6% headroom). Run selector "29 Oct 20:42 · 13
    alerts" (full text in tooltip); auto refresh disabled on finished runs ("Finished run · no live updates";
    background polling still detects a new capture); header groups wrap right-aligned. Test fix: a wait
    expression returned a Chart object (not serialisable) and always timed out (test 90 s -> 30 s).
  - Step 11 (2026-10-29) dashboard port 5000 -> 8050 (guardian_config.DASHBOARD_PORT; api.app, guardian, README):
    macOS AirPlay Receiver (ControlCenter) listens on *:5000 and answered 127.0.0.1:5000 with "403 Access denied"
    when the dashboard was not running (also why our scans show 5000/tcp open). --port still overrides; a busy
    port gives a clear message at start-up (connect test + bind as the server binds), nothing is started.
    (Earlier entries saying 127.0.0.1:5000 refer to the old default.)
  - Step 12 (2026-10-29) live scan demo run 20261029_222016 (guardian, bridge100, code 6e90c46): LIVE badge,
    spike, 922 alerts -> 1 incident -> 1 notification -> RECOMMEND_BLOCK at 123.0 s.
    ACCOUNTING (risk/account_scan.py; reference = W-3's 1,000 nmap ports, identical in 3 earlier runs):
    922 scored (all urgent, all 2-packet SYN->RST except open :5000), 78 NOT scored (incl. the OPEN port 7000),
    spread over the whole probe order (5-15 per tenth) -> not a late start / early stop. Packet budget:
    2,137 captured, 1,845 in scored flows, 292 other (idle bridge100 runs: 12 / 28 per 300 s). The run's
    files CANNOT say what the 78 were: zero-duration skips are not logged and the counters were only printed
    in the terminal. Hypotheses: (a) RST replies missing (macOS RST limiting) -> lone-SYN flows, skipped -
    but no kernel "Limiting" log entry and open port 7000 is missing too (its handshake needs no RST);
    (b) capture drops under load (guardian + dashboard + browser) -> fewer packets per probe, skipped.
    UNRESOLVED for this run; needs its terminal summary line and the VM's nmap output (closed vs filtered).
    FIX (logging only): runinfo end.stats = every live counter; zero-duration skips split into 1-packet
    (lone SYN) vs 2+ packets in the same microsecond. Next scan run settles it.
    Dry-run block text now = enforcer.plan(): exactly the pfctl calls the enforcer makes (anchor
    com.apple/guardian, table, rules on stdin, TTL, cleanup, emergency); self-test runs the real Enforcer on
    the fake pfctl (pf disabled / enabled) and requires calls == plan() == the dashboard text. ONE TTL:
    config.yaml response.block_ttl_s = 600 (enforcer safety default from step 5; was 3600 in config/dry run).
    Plurals: "1 event", "1 flow", "1 inbound port" (UI + decision reason text; decisions unchanged).
  - Step 13 (2026-10-29) A/B test for the missing probes (rule fixed by Samuel BEFORE running; docs/capture_drops.md):
    A live_detect only (20261029_224407): 1,000 / 1,000 scored, 0 skipped, 0 lone SYN, 5000 + 7000 handshakes.
    B guardian + dashboard open (20261029_225759): 967 flows finished (33 probes left no trace), 25 lone-SYN
    skips (RST not captured), 942 scored, 7000 missing; decision still RECOMMEND_BLOCK.
    VERDICT (pre-set rule): LOAD-RELATED CAPTURE DROPS. One pair of runs (small n).
    CORRECTION: 'other' packets ~250 in BOTH A (254) and B (278) -> the step-12 packet-budget argument (292 vs
    idle 12-28) was not evidence either way.
    Now measured directly: live_detect opens the BPF socket itself (same call as Scapy's sniffer) and records
    kernel counters capture_kernel_received / capture_kernel_dropped / capture_buffer_bytes in the summary and
    runinfo end.stats (buffer in use: 65,535 B; system max debug.bpf_maxbufsize 524,288). Smoke run on lo0:
    6 received = 6 seen, 0 dropped (test files deleted).
    PROPOSED (not applied): BPF buffer 64 KB -> 512 KB. Pre-set test: (1) repeat B unchanged -> kernel_dropped
    > 0 attributes the loss to the buffer (if 0, mitigation not justified); (2) with 512 KB repeat B ->
    works iff >= 990 / 1,000 scored with the dashboard open.
  - Step 14 (2026-10-29) attribution run 20261029_231106 (guardian + dashboard, 64 KB): kernel received 2,273,
    DROPPED 116 (4.86%; CORRECTED 2026-10-30 to 5.10% = dropped / received, see step 16); 945 flows finished, 6 lone-SYN skips, 939 scored (repeats B: 942) -> by the pre-set
    rule the 512 KB BPF buffer is APPLIED (live_detect CAPTURE_BUFFER_BYTES = 524,288).
    PITFALL FOUND BY THE SMOKE TEST: enlarging only the buffer captured NOTHING (kernel 14, Python 0): Scapy's
    recv_raw default read size is fixed at 64 KB and capped by the module constant; on BSD a read() smaller
    than the kernel buffer fails (EINVAL) and Scapy hides it. Fix: constant kept at 512 KB for the capture
    process + our socket reads the full buffer. Regression test (account_scan): real lo0 capture 20 / 20
    datagrams, Python packets == kernel received, 0 dropped; negative control (Scapy's own read) 0 / 40 -> fails.
    Smoke run lo0: 12 kernel = 12 seen, 0 dropped, buffer 524,288. Step (b) PENDING (Samuel): repeat B ->
    pass iff >= 990 scored, DROPPED 0, buffer 524,288.
  - Step 15 (2026-10-29) step (b) run 20261029_232238 FAILED at once: Scapy's BPF frame extraction recurses
    once per packet; a 512 KB buffer exceeds Python's recursion limit -> socket closed, no scan done.
    Fix: live_detect.extract_frames_iterative (loop over offsets, same checks/order as Scapy) on our socket.
    Test (account_scan): synthetic buffer of 5,000 packets -> 5,000 frames in order; equals Scapy's output on
    50 packets; Scapy's recursion fails on 5,000 (negative control). Fail-loud (minimal): live_detect checks
    the sniffer every batch; if it stopped early -> ERROR printed, runinfo end.capture_failed, exit code 2.
    Completed: live state 'failed', /api/live 'failed', /summary 'capture_failed'; page banner 'Capture failed
    ... INCOMPLETE' + strip 'capture FAILED'; guardian prints 'capture FAILED' and returns the exit code.
    tests/check_capture_failure.py: REAL live_detect on lo0 (GUARDIAN_LIVE_DIR temp folder; hidden test option
    --simulate-capture-failure 2 makes the socket raise, Scapy closes it as in run 232238) -> stopped within
    seconds, exit 2, ERROR twice, runinfo + live state + API report it; control run exit 0. The test found two
    shutdown crashes after a socket death (sniffer.stop() raises when not running; counters on a closed fd ->
    ValueError) - both fixed. Page test (check_dashboard C) + guardian self-test cover the display.
  - Step 16 (2026-10-30) fail-loud finished (rules fixed by Samuel before coding; no detection/feature/threshold/
    decide() change). live_detect CaptureWatch records the first exception in the capture loop (read, frame
    extraction, packet handler) or sniffer thread -> live state capture_state "failed" + error text + failed_at
    written at once, 'CAPTURE FAILED: <reason> - results after HH:MM:SS are INCOMPLETE' (twice), runinfo end
    capture_state / capture_failed / capture_failed_at, exit 2. guardian: 'Detector stopped: capture failed
    (<reason>)', dashboard kept even with --stop-dashboard. Page: red 'Capture failed: <reason>, results after
    <time> are incomplete', no LIVE; kernel counters read every batch -> yellow 'Kernel dropped N packets (x.xx%)'.
    tests/check_capture_failure.py injects RecursionError (extraction) and ValueError (handler) into a REAL lo0
    capture -> exit 2, state file, runinfo, /api/live, /summary checked; control exit 0.
    CORRECTION: BPF 'received' INCLUDES drops (run 231106: Python 2,157 = 2,273 - 116) -> share = dropped /
    received: 116 / 2,273 = 5.10% (summary had divided by received + dropped: 4.86%). Verdict unchanged.
    Step (b) attempt 2 found in data/live: run 20261030_004404 (bridge100, code 1f60867): 1,000 / 1,000 scored,
    DROPPED 0, buffer 524,288; Samuel confirmed the dashboard was open in Chrome (127.0.0.1:8050) for the whole run,
    as in the B runs -> STEP (b) PASS, CLOSED: the 512 KB buffer works (B at 64 KB: 942 scored). Small n (one run).
    The 'Dashboard server stopped' banner after the run = Samuel's Ctrl+C in the guardian terminal (expected).
  - Step 17 (2026-10-30) BUG in 0301790 (found by Samuel in run 6): stats is a Counter and Counter.update() ADDS,
    so the 1 s kernel-counter poll summed cumulative values (run 6: received 28,115,278 vs Python 51,894;
    buffer 464,519,168 = 886 x 524,288). Dropped 0 valid (sum of zeros). Only run 6 affected (earlier runs read
    once at the end). FIX ddd7222: record_kernel_counters assigns the latest snapshot; buffer read once. Tests:
    41 polls on real lo0 -> received in [Python, Python + dropped + 10], buffer 524,288 (negative control with
    summing fails); same bounds on check_capture_failure's control run. Run 6 runinfo FLAGGED (end.
    capture_counters_invalid "counters invalid (bug fixed in ddd7222)"), values NOT rewritten, original kept as
    .json.orig; /summary hides flagged counters, strip says "kernel counters invalid". docs/capture_drops.md.
  - Run 6 (20261030_010435; en0 on the iPhone HOTSPOT 172.20.10.2/28, gateway + DNS 172.20.10.1, scope own,
    900 s, code 9ac8ed0) evaluated with the run 5 rule (risk/evaluate_run5.py <stamp>, now takes a stamp;
    run 5 numbers reproduced exactly; added: rates over all scored flows, C = every alert of a possible-probe
    host removed). Network differs from runs 3-5 (hostel) -> NOT directly comparable.
    Flows: finished 1,454, scored 1,383 (zero-duration skips 71, lone SYN 1); packets 51,894; skip_ipv6 47.3% of
    packets, own IPv6 share 47.3% (hotspot: about half of own traffic invisible - IPv6 limitation).
    Alerts: 1 (low, p 0.35 'DDoS'): Mac:65259 -> [HTTPS server C]:443 TCP, 3 packets, first flag A (mid-connection),
    end age -> own-initiated = FALSE ALARM (same shape as run 4's TCP alert). Possible probes 0, unclear 0.
    False-alarm rate (A = B = C, no probes): excl. shutdown 1 / 1,226 = 0.082% (exact 95% CI 0.00-0.45%);
    all scored 1 / 1,383 = 0.072% (0.00-0.40%). Incidents 1 -> SHOW; notifications 0; RECOMMEND_BLOCK 0.
    W-2 --check OK; late_alerts 0. E-3 benign rule (0 RECOMMEND_BLOCK): PASS.
    account_scan: no scanner (192.168.128.2) flows (benign run, VM traffic absent); kernel counters flagged invalid.
  11.4 MUST log the WALL-CLOCK scoring/decision time for every alert and decision (E-3 latency rule needs
  it; the CSV's end_time is the last packet time, and the 11.1 scan repeat could only infer it).
- 11.5 fresh tests (E-3): run 5 benign + slow -sT -T2 scan.
Decision rules:
- D-1 LOG every incident (hard rule: nothing is ever hidden).
- D-2 tier urgent -> NOTIFY, once per incident, again only on escalation. Global cap 5 NOTIFY / min
  (policy, not tuned); the rest are folded into a summary line (nothing hidden).
- D-3 tier low -> SHOW (dashboard only, no notification; not G1 - nothing hidden).
- D-4 RECOMMEND_BLOCK iff urgent AND n_inbound_ports >= N (N = 10, policy convention, not tuned) AND remote
  not protected. Protected = own IPs, default gateway (route -n get default), DNS servers (scutil --dns),
  broadcast/multicast, loopback, link-local 169.254/16 - read at startup. [hostel gateway] is only proven to be
  the DHCP server, NOT the gateway. Protected but otherwise eligible -> NOTIFY with reason
  "block withheld: protected (<type>)".
- D-5 decisions only rise within an incident (SHOW < NOTIFY < RECOMMEND_BLOCK), never downgraded; every
  reason string names the branch taken and its numbers (explainability, Phase 16). Repeat offenders:
  number of earlier incidents of the remote in the reason string, INFO ONLY (no automatic escalation).
  A recommendation lives as long as its incident; a later incident gets a fresh decision.
  IPv6 not parsed -> cannot be decided on (limitation).
Latency rules:
- L-1 replay: the same packet sequence with packet clock vs wall clock -> identical packets per flow and
  identical 53 features for every flow (end_reason may differ: shutdown -> age).
  AMENDED 2026-10-13 (see 11.1): only flows with no packet after start + 120 s.
- L-2 late-packet counter (packet with timestamp <= start + 120 s of an already AGE-ended flow of its key)
  must be 0 in every live run; record the measured max capture lag. Any late packet = RECORDED FAILURE;
  MARGIN may be raised ONCE, justified by the measured lag, then the replay tests re-run.
Evaluation rules:
- E-1 unit tests for every branch and boundary: 9 vs 10 inbound ports; 10 OUTBOUND ports -> no block;
  low tier with many ports -> SHOW; each protected type -> NOTIFY with reason; escalation and merge
  without repeat notification; global cap + summary line.
- E-2 known answers (correctness only, seen data): Part 3 -> RECOMMEND_BLOCK 192.168.128.2;
  Part 4 -> NOTIFY only (2 inbound ports < 10); runs 3 and 4 -> SHOW only. (Run 2 dropped: old features.)
- E-3 fresh tests, pass rules written before the runs:
  Run 5 (15 min benign browsing, en0, scope own, VM off): 0 RECOMMEND_BLOCK (pass); NOTIFY count = info.
  Slow scan: VM -> 192.168.128.1 ONLY, nmap -sT -T2 -Pn (bridge100).
  Capture --duration 900 or more (11.1 repeat: age-end came only ~23 s before capture end; a ~7 min
  scan + ~122 s scoring delay needs the margin). Pass: exactly 1 incident for the VM,
  decision RECOMMEND_BLOCK, and the first RECOMMEND_BLOCK within 125 s of the 10th inbound scan flow's
  last packet. Expectation: closed ports still answer RST (like Part 3); only open ports complete a
  handshake. Main value is timing: ~7 min of probes must stay 1 incident (inactivity gap) and it tests the
  wall-clock sweep live. Check the CIC-IDS2017 paper for the nmap scan types used before calling it
  in-distribution.

## Later phases
9 anomaly detection (Isolation Forest / autoencoder on benign; covers zero-days and Infiltration),
10 risk scoring (tiers, grouping alerts by source IP), 11 decision engine, 12 prevention/response,
13 event database, 14 REST API, 15 dashboard, 16 explainable AI (check reliance on destination_port),
17 admin controls (configurable threshold), 18 automated tests (turn existing checks into tests),
19 performance tests, 20 integration, 21 docs + demo.
Future work to mention: evaluate on CSE-CIC-IDS2018 for generalisation (random split is optimistic).
