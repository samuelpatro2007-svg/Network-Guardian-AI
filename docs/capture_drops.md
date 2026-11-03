# Missing scan probes under load (A/B test, 2026-10-29)

**Question.** The live scan demo (run `20261029_222016`, guardian + dashboard open) scored only 922 of
1,000 nmap probes, while earlier scans scored 993 / 1,000 / 1,000. Where did the probes go?

**Rule fixed before running (Samuel).** The same scan was run twice on bridge100 (`nmap -sS -Pn 192.168.128.1`
from the VM). A: `live_detect` only. B: guardian with the dashboard open. If A is complete and B is
not, the cause is load-related capture drops.

| | A: live_detect only (`20261029_224407`) | B: guardian + dashboard (`20261029_225759`) |
|---|---:|---:|
| flows finished | 1,000 | 967 (33 probes left no trace) |
| zero-duration skipped | 0 | 25, all lone SYNs (RST not captured) |
| scored (alerted) | **1,000** | **942** |
| open-port handshakes scored | 5000, 7000 | 5000 |
| missing ports per tenth of the scan | none | 3–9 per tenth (spread) |
| decision | RECOMMEND_BLOCK | RECOMMEND_BLOCK |

**Verdict (by the pre-set rule): load-related capture drops.** This rests on one pair of runs, so n is
small. The decision was unaffected: RECOMMEND_BLOCK needs 10 inbound ports.

**Correction to the first analysis of `222016`.** "Other" packets (captured, but not in scored flows)
are about 250 in both A (254) and B (278), so that background comes with the scan itself. Comparing
292 with idle runs (12–28 packets) therefore said nothing about whether probe packets were captured.

**Now measured directly (from commit after 2540922).** `live_detect` opens the BPF capture socket
itself (the same call Scapy's sniffer makes) and records the kernel counters in the summary and in
`runinfo.end.stats`:
- `capture_kernel_received`
- `capture_kernel_dropped`: packets the kernel dropped because the buffer was full
- `capture_buffer_bytes`

The buffer currently in use is **65,535 bytes** (Scapy's `BPF_BUFFER_LENGTH`). The system allows up
to 524,288 (`debug.bpf_maxbufsize`).

## Mitigation (applied 2026-10-29 after step 1)

**Increase the BPF capture buffer from 64 KB to 512 KB.** This is the system maximum, so no sysctl
change is needed. It would be set once in `live_detect` before the capture socket is opened. It does
not change the features, flows or detection; only how many packets the kernel can hold while Python
catches up.

**Why this one.**
- The scan arrives as one burst: about 2,000 packets in about 20 ms. Each BPF record (header + frame)
  is about 80–100 bytes, so about 160–200 KB arrives at once. With 64 KB buffers, BPF can queue only
  about 1,300 packets while Scapy (pure Python, tens of µs per packet) reads.
- With the dashboard and import adding CPU load, the reader falls further behind and the kernel
  drops the overflow.
- Reducing dashboard work would only shrink the reader's delay. It cannot make Python dissect 2,000
  packets in 20 ms. A larger buffer absorbs the burst whatever else is running.

**Pre-set test.**
1. *(Attribution, recommended first.)* Repeat run B unchanged (64 KB) with the new counters.
   Expectation: `capture_kernel_dropped` > 0 and close to the number of missing probe packets. If it is
   0 while probes are missing, the drops are not in the kernel buffer and this mitigation is not
   justified.
2. Apply the 512 KB buffer and repeat run B (guardian + dashboard open, same nmap command).
   **The mitigation works if ≥ 990 of 1,000 probes are scored**. Also record `capture_kernel_dropped`
   (expected 0) and the buffer size reported (524,288).

## Step 1 result (attribution) and application

Run `20261029_231106` (guardian + dashboard open, 64 KB buffer): `Capture (kernel BPF): received 2,273,
DROPPED 116 (4.86%), buffer 65,535 bytes` (**corrected: 5.10%**, see below). 945 flows finished, 6 lone-SYN skips, **939 scored** (this
repeats run B's 942). Since dropped > 0, the pre-set rule applies the 512 KB buffer (agreed by Samuel).

**How the larger buffer is applied** (`inference/live_detect.py`, `CAPTURE_BUFFER_BYTES = 524,288`):
Scapy reads the buffer size when the socket opens, and it also caps every `read()` with the same
module constant. Its default read size is fixed at 64 KB. On BSD, a `read()` smaller than the kernel
buffer fails with EINVAL, and Scapy silently drops the error.

The first attempt, which only enlarged the buffer, therefore captured **nothing**: in a loopback
smoke test the kernel received 14 packets and Python saw 0. The fix keeps the constant at 512 KB for
the capture process and makes our socket read the full buffer.

**Regression test** (`risk.account_scan --selftest`): a real loopback capture with the 512 KB buffer
must deliver 20 / 20 test datagrams, with packets seen by Python = packets the kernel received, and
0 dropped. Negative control: with Scapy's own 64 KB read on the 512 KB buffer, Python saw 0 of 40
(EINVAL on every read), so the test fails as it should.

**Step 2 rule:** repeat run B with the dashboard open. **Pass if ≥ 990 / 1,000 scored, DROPPED 0, and
the buffer is reported as 524,288.**

**Correction (2026-10-30), drop share:** the summary printed dropped / (received + dropped) = 4.86%.
The BPF "received" count already INCLUDES the dropped packets: in run `20261029_231106` Python saw
2,157 packets = 2,273 received − 116 dropped. The correct share is dropped / received = 116 / 2,273 =
**5.10%**. The summary and the dashboard now use dropped / received (`live_detect.drop_share`). The
verdict does not change (the rule was "dropped > 0").

## Step 2, attempt 1: capture died (run `20261029_232238`)

With the 512 KB buffer the capture stopped at once: Scapy extracts the frames of one BPF buffer
**recursively** (one call per packet), and a full 512 KB buffer holds more packets than Python's
recursion limit → `RecursionError`. Scapy caught it, printed a warning, closed the socket, and the run
went on with no packets. No scan was done; the run does not count.

**Fix 1 (iterative extraction):** `live_detect.extract_frames_iterative` - the same checks, order and
output as Scapy's, as a loop over offsets (not a higher recursion limit). Test (`risk.account_scan
--selftest`): a synthetic BPF buffer of 5,000 packets → 5,000 frames in order; identical to Scapy's
output on 50 packets; Scapy's own version fails on 5,000 (negative control).

**Fix 2 (fail loudly), rules fixed by Samuel before coding:**
1. Any exception in the capture loop (socket read, frame extraction, packet handler - incl.
   RecursionError) or a dead sniffer thread: live_detect records the first error text
   (`CaptureWatch`), writes `capture_state "failed"` + the error text + `failed_at` to the live state
   file at once, prints `CAPTURE FAILED: <reason> - results after HH:MM:SS are INCOMPLETE` (when it
   happens and again at the end), still writes all run files (runinfo `end.capture_state`,
   `capture_failed`, `capture_failed_at`) and exits with code 2. It never runs on silently.
2. guardian: a non-zero detector exit prints `Detector stopped: capture failed (<reason>)` (reason
   from the live state file) and keeps the dashboard running - even with `--stop-dashboard` - so the
   failure stays visible.
3. Dashboard: red banner `Capture failed: <reason>, results after <time> are incomplete`, LIVE badge
   removed, status strip `capture FAILED`.
4. Kernel counters are read every batch; if dropped > 0 the dashboard shows a yellow banner
   `Kernel dropped N packets (x.xx%)` (live and finished runs).

**Tests:** `tests/check_capture_failure.py` runs the REAL live_detect on loopback (temporary folder) and
injects an exception into the capture loop after 2 s (hidden test option): RecursionError in frame
extraction (as in run 232238) and ValueError in the packet handler. Each must stop within seconds, exit 2,
print `CAPTURE FAILED:` twice with the error text, and the live state, runinfo, `/api/live` and
`/summary` must all report `failed` with the same reason and time; a control run exits 0 with
`capture_state "ended"`. `tests/check_dashboard.py` (headless Chrome) checks the red banner text, the
yellow banner (`Kernel dropped 116 packets (5.10%)`), no banner on a clean run, and the badge; the
guardian self-test checks its message, exit code and that the dashboard stays up. The first version of
the test also found two shutdown crashes after a socket death (stopping a dead sniffer; reading
counters from a closed socket), both fixed.

## Step 2, attempt 2: run `20261030_004404` (code 1f60867)

Found in `data/live` (bridge100, 300 s; preceded by a 10 s loopback smoke run `20261030_004333`: 4 kernel =
4 seen, 0 dropped, buffer 524,288). `risk.account_scan`: **1,000 / 1,000 probes scored** (all alerted),
0 missing, open handshakes 5000 + 7000; flows finished 1,000, zero-duration skips 0; kernel received
2,178, **DROPPED 0**, **buffer 524,288**; 1 incident. All three numeric conditions of the rule hold.
Condition confirmed by Samuel (2026-10-30): the dashboard was open in Chrome at 127.0.0.1:8050 for the
whole run (same conditions as the B runs).

**VERDICT: STEP (b) PASS - mitigation works. CLOSED.** With the dashboard open: 1,000 / 1,000 scored
(rule ≥ 990), DROPPED 0, buffer 524,288 (B at 64 KB: 942 scored; step (a) at 64 KB: 939 scored,
116 dropped). One run per condition (small n). The "Dashboard server stopped" banner seen after the run
was expected: Samuel pressed Ctrl+C in the guardian terminal after the summary, which stops the
dashboard server (not a bug).

## Correction (2026-10-30): per-second kernel counters were summed (bug in 0301790, fixed in ddd7222)

Rule 4 of the fail-loud work made live_detect read the kernel counters every 1 s batch. The live
counters are a `Counter`, and `Counter.update()` **adds**: every poll added the cumulative BPF values
(and the buffer size) to the previous sum. Run 6 (`20261030_010435`, 900 s) therefore printed
`received 28,115,278 ... buffer 464,519,168 bytes` while Python saw 51,894 packets;
464,519,168 / 524,288 = 886 = 885 polls + the final read. `capture_kernel_dropped` 0 stays valid
(sum of zeros). Runs before 0301790 (incl. 231106 and step (b) 004404) are unaffected: they read the
counters once, at the end. Run 6 is the only run recorded with 0301790 / 9ac8ed0.

**Fix (ddd7222):** `live_detect.record_kernel_counters` ASSIGNS the latest snapshot (never adds); the
buffer size is read once at capture start; a closed socket keeps the last snapshot.
**Tests that would have caught it:** `risk.account_scan --selftest` polls a real lo0 socket 41 times into
one Counter -> received within [Python packets, Python + dropped + 10], buffer == 524,288; negative control:
the old summing on the same polls gives received 3,280 / buffer 21,495,808 and fails. The control run of
`tests/check_capture_failure.py` checks the same bounds on a real live_detect runinfo (4 polls).
**Run 6 runinfo: FLAGGED, not rewritten.** `end.capture_counters_invalid = "counters invalid (bug fixed in
ddd7222): ..."` was added; the recorded values are left as they were; the unflagged original is kept as
`runinfo_20261030_010435.json.orig`. `/summary` returns no kernel counters for a flagged run (no drop
banner from invalid numbers), the status strip shows "kernel counters invalid", and `risk.account_scan`
prints the flag. The true received count of run 6 cannot be recovered from the sum.
