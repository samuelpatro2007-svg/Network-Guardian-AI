# Phase 8 detailed log (moved verbatim from the decision record (then CLAUDE.md) on 2026-10-09)

Evidence trail for every Phase 8 decision. Summary: see DECISION_RECORD.md.

## Phase 8 plan (real-time inference) - CURRENT (Step 7 next)
1-4. Feature math (53)                                   DONE
5.   Retrain models on 53 features                       DONE
6.   Live preprocessing                                   DONE
     `inference/preprocess.py`: class `Preprocessor` (no is_scorable() yet - add in Step 7).
     Mean/scale stored as float32 because sklearn's transform on float32 input works in float32;
     with float64 they differed by 7e-07 and flipped 2 tree votes. Now bit-identical.
     `inference/check_preprocess_real.py`: 2,000 rows (<=250 per family, BENIGN fills, rs=42):
     feature diff exactly 0, detector proba diff exactly 0, predictions identical; vs labels
     99.45% (0 false alarms, 11 missed: 4 Bot, 1 Web, 6 Infiltration). Mostly training rows,
     so not a performance estimate.
7.   Live capture -> flows -> predictions: Scapy sniff, group packets into bidirectional flows, end flows
     on FIN/RST or timeout, compute features, micro-batch completed flows (~1 s), detector with n_jobs=1,
     classify flagged flows only, output tiered alerts (urgent >= 0.5, low 0.3-0.5).
     Flow timeout 120 s (confirmed from data: max flow_duration 119,999,998 us, none above 120 s).
     Cut rule: if packet_time - flow_start > 120 s, end the flow WITHOUT that packet; it starts a new flow.
     Sweep by AGE, not silence: end a flow once (now - flow_start) > 120 s (its features are final,
     score immediately). "now" = latest packet timestamp seen, not wall clock.
     FIN/RST end a flow only on a packet that JOINS an existing flow (included), never on the packet
     that starts one. Evidence (decisive, 2026-10-08): clean data has 165,965 rows (6.6%) with the appendix
     shape - 1 fwd + 1 bwd packet, padding-only payloads (<= 6 B), destination_port >= 32768 (client's
     ephemeral port); 157,524 BENIGN. Rule set beforehand: >= 10,000 supports this rule, < 1,000 the old
     one -> 16x above. Comparison: same shape with dport < 1024: 54,868 rows - labels checked: BENIGN
     41,022, PortScan 13,500 (~25%, confirmed), SSH-Patator 198, Web Brute Force 105, others < 40.
     The BENIGN majority is INFERRED (not verified) to be server-closed appendices: server FIN ends the
     flow, client's FIN-ACK starts the appendix (dport = server port), server's last ACK joins - extra
     support for the FIN rule from the other direction. Competing explanation for this bin: client
     TCP keep-alives (probe to server port + ACK) have the same shape.
     Caveat: keep-alive exchanges can share the shape but cannot explain the 166k ephemeral-port rows.
     Note: the earlier 2,867 NaN/Inf argument does NOT separate the rules if CICFlowMeter discards
     1-packet flows (recalled, not verified) - the appendix count is the evidence to cite.
     Teardown: first FIN ends the flow; other side's FIN-ACK starts a new flow (forward = server,
     destination_port = client port), last ACK joins -> 2-packet "TCP appendix", ended by age/flush.
     Sub-steps: 7a packet -> PacketInfo, 7b flow table, 7c is_scorable + scoring, 7d live sniff.
     Live run 1 (2026-10-08, 5 min browsing, hostel Wi-Fi, scope all): 21 low / 1,617 scored = 1.30%
     (above the 1% rule). Mac own unicast: 3/398 = 0.75%; other hosts/broadcast/multicast: 18/1,219 =
     1.48%. All 15 mDNS-multicast alerts were 'shutdown' (truncated) flows: 15/265 vs 0/654 for age/timeout.
     QUIC 79 flows, 0 alerts. ~17 FIN-ended 2-3 packet padding-only flows = appendices (old counter: 3).
     en0 has only link-local IPv6 -> no internet IPv6 on this network.
     Added --scope own (default): only unicast flows with the Mac as endpoint (host IDS + privacy).
     Live false-alarm metric (decided 2026-10-08, before run 2): MAIN = scope own, excluding shutdown flows;
     bands <= 0.1% go on, 0.1-1% inspect flows, > 1% debug skew. Always report the overall rate (all scopes,
     incl. shutdown) next to it. Run 1 zero-duration skips: 344 / 1,961 finished flows (17.5%, all scopes)
     vs training NaN/Inf 2,867 / 2,830,743 (0.10%) -> Step 8.
     Live run 2 (2026-10-08, 900 s browsing, scope own): MAIN metric 22 / 1,325 = 1.66% (> 1% band ->
     Step 8 first). Overall all-scopes rate not available (run was scope own). Incl. shutdown 23 / 1,388.
     ALL 22 alerts are 2-packet flows: 22/659 = 3.3% vs 0/666 for 3+ packets. Types: 9 retransmitted
     client FIN-ACK pairs (backoff 0.6 -> 9 s, server unresponsive; alerts only at the capped 5-9 s
     interval); 7 server late-packet -> Mac RST pairs (mostly 'PortScan'); 5 unicast mDNS replies (+1
     shutdown); 1 URGENT p=0.89: LAN device SYN -> Mac:8002 -> RST (a real probe of a closed port; intent
     unknown). Repeated alert lines = distinct flows (0 duplicate rows), not a bug. QUIC 153 flows, 0 alerts.
     Reporting decision: the urgent probe is a CORRECT detection ("genuine probe, intent unknown"), not a
     false alarm -> run 2 false alarms 21 / 1,325 = 1.58% (still > 1%). Probe source [LAN host E]: 1 TCP
     flow (port 8002) in run 2, only mDNS multicast in run 1; a lower bound (silently dropped probes are
     1-packet flows, skipped). Step 8 adds a 3rd outcome, LABEL NOISE (20-NN label mix), besides skew/shift.
     Own IPv6 share 0.8% of Mac packets (only link-local on this network) -> IPv4-only justified HERE.
     Zero-duration skips 197 / 1,585 (12.4%). Slowest batch 48 ms.
     Step 8 idle check (train 2-pkt rows, duration > 5 s, 7,400): idle 0 in 70%, idle ~ duration in 30%;
     BENIGN 94% idle 0, DoS 94% / DDoS 100% idle ~ duration -> slow-DoS fragments, NOT label noise:
     no relabel experiment. fin_flag_count unusable (known answer: FIN > 0 in 0.6% of 132,622 appendix rows).
     CICFlowMeter source (oldest public FlowGenerator.java, commit eaa853d, 2018-02-13; capture was
     July 2017, so closest available, not guaranteed identical; master differs - waits for both FINs):
       A FIN branch: addPacket WITHOUT updateActiveIdleTime -> FIN packet's gap never idle. Ours: SKEW.
       B new flows created without FIN check -> confirms "FIN only ends joined flows".
       C no RST branch: RST does not end a flow (normal idle update + add). Ours ends on RST: SKEW.
       D timeout cut: new flow keeps OLD src/dst/ports; its first packet always forward (Java == on
         the same array). Ours makes the cutting packet's sender forward: SKEW.
       E timeout path emits old flow only if packetCount() > 1 (end-of-capture dump not checked).
       F firstPacket adds the first payload to flowLengthStats TWICE. CONFIRMED on 274,062 train 1+1 rows
         (a != b): packet_length_mean = (2a+b)/3 100% (once: 0%), packet_length_std = std(a,a,b) 100%,
         average_packet_size = (2a+b)/2 100% (doubled sum / real packet count). Ours: SKEW in top features.
         Step 6 missed it (fed CSV features, never tested our feature math against training semantics).
       Final active period never added: CONFIRMED (100% of 1,494,004 rows without a gap > 5 s).
       G addPacket sets Init_Win_bytes_backward on EVERY bwd packet -> LAST bwd window (ours: first).
         Not testable on aggregates; rests on source.
       H Act_data_pkt_forward++ only in addPacket, never in firstPacket -> first packet not counted.
       Known-answer checks for fwd/bwd once-counting, H, final active period, variance:
       inference/check_flowmeter_conventions.py (rule: >= 99% of rows decides).
     Live run 3 (2026-10-09, 900 s, scope all, AFTER fixes A C D F G H + final-period):
     MAIN own excl. shutdown 4 / 1,124 = 0.36% (0.1-1% band: inspect; exact 95% CI ~0.10-0.91%).
     Overall all scopes incl. shutdown 33 / 4,556 = 0.72%. Run 2 main was 21 / 1,325 = 1.58% (old features;
     different traffic, so not a controlled comparison). Own TCP: 0 / 326 alerts; FIN-ended 0 / 155.
     All 33 alerts UDP 'DoS', long-gap low-rate LAN discovery: all 4 own = unicast mDNS replies
     (4 / 101), others mDNS multicast, 9999/67/2200 broadcast-multicast. No RST endings (C working).
     Own IPv6 0.2%. Self-tests after the fix all passed (2026-10-09): flow_features 37 hand checks +
     53-name check, flow_table 17/17, scorer 8/8 (Check 2 reproduced: urgent 1482, low 43).
     Step 8 on run 3 (2-packet flows only: 6 of 33 alerts, all UDP 2+0; 18 features flagged):
       - init_win_bytes_forward = -1 for UDP: our convention CONFIRMED by Step 3a
         (check_training_semantics.py [6]: UDP port 53, 876,884 flows, -1 in 100.0%) -> flag is SHIFT
         (UDP 2+0 flows are < 1% of benign 2+0 training rows). Re-checked on train.parquet, dport 53
         (687,820 rows): init_win_bytes_forward -1 in 99.98%, init_win_bytes_backward -1 in 99.98%
         (687,815 rows with bwd packets; rule >= 95%) -> both UDP window conventions CONFIRMED.
       - Conclusion for run 3: remaining false alarms are SHIFT (slow, low-rate LAN discovery UDP that
         2017 benign data barely contains), not skew. 3-8 packet alerts not analysed.
       - '>' cut boundary RESOLVED by source: FlowGenerator uses (t - flowStart) > flowTimeOut, same as ours.
       - packet lengths (FA median 336.5 B vs BENIGN 2+0 99th pct 85 B): SHIFT. UDP conventions move a
         payload by <= 8 B (header) or only below 18 B (padding), so they cannot explain the gap.
       - timing/idle (~90 s flows, idle > 0 vs BENIGN 2+0 99th pct 5 s): SHIFT (slow LAN discovery).
       - neighbours BENIGN 20 but far (dist ~4.5), p 0.30-0.48: model extrapolates; idle > 0 -> DoS.
8.   Compare live feature distributions with training data (check UDP substitute, active/idle edge case,
     UDP padding assumption, share of IPv6 packets skipped, RST handling, shutdown flows scored
     (assumes CICFlowMeter dumped open flows at end of capture); separate dataset SHIFT
     (2026 Mac traffic, e.g. QUIC/UDP 443, vs 2017 testbed) from SKEW in our code; our '>' cut allows
     flow_duration exactly 120,000,000 us, which never occurs in training (max 119,999,998)).

