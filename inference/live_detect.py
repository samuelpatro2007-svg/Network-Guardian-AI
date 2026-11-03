"""
Phase 8 Step 7d - live capture -> flows -> two-stage predictions -> alerts.

  sniffer thread: packet -> parse_packet -> FlowTable.add (FIN/RST/cut flows)
  main thread, every 1 s: FlowTable.expire (age sweep) -> FlowScorer -> alerts
    Phase 11.1: the sweep also uses the wall clock (now - MARGIN_S), so flows
    age on a quiet interface; L-2: late packets must stay 0
  on stop (Ctrl+C or --duration): flush open flows (reason 'shutdown'), score

Non-promiscuous capture still receives LAN broadcast/multicast from other
hosts. --scope own (default) scores only unicast flows with this Mac as an
endpoint: this is a host IDS, and other devices' traffic is not ours to log.
Out-of-scope packets are counted, like the IPv6 skips.
Every scored flow (endpoints, result, 53 raw features) is written to
data/live/live_<time>.csv for the Step 8 comparison with training data.

Phase 11.4: each batch's own unicast alerts -> incidents -> decisions
(risk/pipeline.py). Console shows [DECISION] lines for notifications only;
every decision goes to decisions_<time>.csv, final incidents to
incidents_<time>.csv, and runinfo_<time>.json is saved at capture start.
Phase 11 only RECOMMENDS: nothing is blocked or sent anywhere.

Usage:  python -m inference.live_detect [--iface en0] [--duration 300] [--scope own|all]
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import subprocess
import threading
import sys
import time
from collections import Counter
from pathlib import Path
from datetime import datetime

from scapy.config import conf
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.sendrecv import AsyncSniffer

from data_processing.data_loader import PROJECT_ROOT
from inference.flow_table import FlowTable
from inference.packet_parser import parse_packet
from inference.flow_table import AGE_MEMORY_US, FLOW_TIMEOUT_US
from inference.scorer import URGENT, FlowScorer
from models.features import model_features
from risk.decide import N_BLOCK, NOTIFY_CAP, NOTIFY_WINDOW, read_protected
from risk.incidents import GAP, MAX_LATENESS
from risk.livestate import LiveState
from risk.pipeline import DECISION_COLUMNS, IncidentPipeline, event_row, incident_row

BATCH_SECONDS = 1.0
MARGIN_S = 2.0                            # wall-clock sweep margin (L-2; raise once only)
LIVE_DIR = Path(os.environ.get("GUARDIAN_LIVE_DIR") or PROJECT_ROOT / "data" / "live")   # override: tests only
META_COLUMNS = ["end_time", "src", "sport", "dst", "dport", "protocol", "n_packets",
                "end_reason", "first_flags", "has_fin", "p_attack", "tier", "family"]


def has_fin(flow):
    return any("F" in p.flags for p in flow.packets)


def is_quic(flow):
    """UDP 443 in either direction (forward may be the server after a cut)."""
    return flow.protocol == "UDP" and 443 in (flow.sport, flow.dport)


def interface_addresses(iface):
    """(IPv4, its network, set of IPv6 addresses) parsed from macOS ifconfig."""
    out = subprocess.run(["ifconfig", iface], capture_output=True, text=True,
                         check=True).stdout
    m = re.search(r"inet (\S+) netmask (0x[0-9a-f]+)", out)
    if m is None:
        raise RuntimeError(f"No IPv4 address on {iface}")
    ip, prefix = m.group(1), bin(int(m.group(2), 16)).count("1")
    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    ipv6 = {str(ipaddress.ip_address(a.split("%")[0]))
            for a in re.findall(r"inet6 (\S+)", out)}
    return ip, network, ipv6


def git_commit():
    """Code version for the run-info record: {'commit', 'dirty'} or None (no git)."""
    try:
        run = lambda *a: subprocess.run(["git", *a], cwd=PROJECT_ROOT, capture_output=True,
                                        text=True, timeout=5).stdout.strip()
        commit = run("rev-parse", "--short", "HEAD")
        return {"commit": commit, "dirty": bool(run("status", "--porcelain", "--untracked-files=no"))} if commit else None
    except (OSError, subprocess.SubprocessError):
        return None


def skip_reason(pkt):
    """Why parse_packet returned None (mirrors its checks)."""
    if IPv6 in pkt:
        return "ipv6"
    if IP not in pkt:
        return "non_ip"
    if pkt[IP].frag > 0 or pkt[IP].flags.MF:
        return "fragment"
    return "other_ipv4_proto"




# BPF capture buffer: 512 KB (= macOS debug.bpf_maxbufsize) instead of Scapy's 64 KB. A 1,000-probe scan
# arrives as ~2,000 packets in ~20 ms; with 64 KB and the dashboard open the kernel dropped 116 packets
# (run 20261029_231106, 4.86%). Agreed by Samuel 2026-10-29 by the pre-set rule (docs/capture_drops.md).
# Changes only how much the kernel can hold while Python reads - not flows, features or detection.
CAPTURE_BUFFER_BYTES = 524_288


def open_capture(iface, buffer_bytes=CAPTURE_BUFFER_BYTES):
    """The BPF listen socket exactly as AsyncSniffer(iface=...) opens it (same call, same non-promiscuous
    conf), with a larger kernel buffer, kept here so its kernel counters can be read - Scapy does not
    expose the sniffer's socket."""
    from scapy.data import ETH_P_ALL
    from scapy.interfaces import resolve_iface
    try:
        from scapy.arch.bpf import supersocket as bpf      # BPF (macOS)
    except ImportError:                                     # not BPF: Scapy's default capture
        return resolve_iface(iface).l2listen()(type=ETH_P_ALL, iface=iface)
    # Scapy reads the buffer size at socket open AND caps every read() with this module constant;
    # on BSD a read() smaller than the kernel buffer fails (EINVAL) and Scapy drops it silently ->
    # the constant stays at buffer_bytes for this capture process.
    bpf.BPF_BUFFER_LENGTH = buffer_bytes
    sock = resolve_iface(iface).l2listen()(type=ETH_P_ALL, iface=iface)
    cls = type(sock)
    sock.recv_raw = lambda x=None: cls.recv_raw(sock, buffer_bytes)   # Scapy's default read size is fixed at 64 KB
    # Scapy extracts frames RECURSIVELY (one call per packet): a 512 KB buffer holds more packets than
    # Python's recursion limit -> 'maximum recursion depth exceeded' killed the capture (run 20261029_232238)
    sock.extract_frames = lambda buf: extract_frames_iterative(sock, buf)
    return sock


def extract_frames_iterative(sock, bpf_buffer):
    """Scapy's L2bpfListenSocket.extract_frames as a loop over offsets (same checks, same order,
    same (cls, frame, ts) tuples) - no recursion, no re-slicing of the buffer per packet."""
    from scapy.arch.bpf.supersocket import _NANOTIME, _bpf_hdr_len, bpf_hdr
    n, off = len(bpf_buffer), 0
    while n - off >= _bpf_hdr_len:
        h = bpf_hdr.from_buffer_copy(bpf_buffer, off)
        if h.bh_datalen == 0:
            return
        frame = bpf_buffer[off + h.bh_hdrlen:off + h.bh_hdrlen + h.bh_caplen]
        t = h.bh_tstamp
        ts = t.tv_sec + (1e-9 * t.tv_nsec if _NANOTIME else 1e-6 * t.tv_usec)
        sock.received_frames.append((sock.guessed_cls, frame, ts))
        end = sock.bpf_align(h.bh_hdrlen, h.bh_caplen)
        if n - off - end < 20:              # Scapy: next frame only if >= 20 bytes remain
            return
        off += end


def capture_stats(sock):
    """Kernel capture counters (BPF BIOCGSTATS / BIOCGBLEN): packets the kernel received for this capture,
    packets it DROPPED because the buffer was full (user space too slow), and the buffer size.
    {} if the socket type has no counters."""
    out = {}
    try:
        recv, drop = sock.get_stats()
        if recv is not None:
            out.update(capture_kernel_received=int(recv), capture_kernel_dropped=int(drop))
        blen = sock.get_blen()
        if blen:
            out["capture_buffer_bytes"] = int(blen)
    except (AttributeError, OSError, ValueError):     # ValueError: socket already closed (fd -1)
        pass
    return out

def drop_share(received, dropped):
    """Dropped share of the packets the kernel received. The BPF 'received' count INCLUDES the dropped ones
    (run 20261029_231106: Python saw 2,157 = 2,273 received - 116 dropped) -> dropped / received."""
    return f"{100 * dropped / max(received, 1):.2f}%"


class CaptureWatch:
    """Records the FIRST exception raised inside the capture loop (socket read, frame extraction, packet
    handler) or by the sniffer thread itself. Scapy catches such errors, prints a warning and closes the
    socket; without this record the reason would be lost and the run would only stop receiving packets."""

    def __init__(self):
        self.error, self.at = None, None

    def record(self, err):
        if self.error is None:
            self.error, self.at = f"{type(err).__name__}: {err}", datetime.now()

    def wrap(self, fn):
        def watched(*a, **k):
            try:
                return fn(*a, **k)
            except BaseException as err:          # incl. RecursionError; re-raised: Scapy handles it as before
                self.record(err)
                raise
        return watched


def record_kernel_counters(stats, sock, buffer=False):
    """Store the LATEST kernel snapshot in stats (assignment, never addition): the BPF counters are
    cumulative, and stats is a Counter whose update() ADDS - the 1 s poll of 0301790 summed them
    (run 20261030_010435: 'received 28,115,278', buffer 886 x 524,288). buffer=True also stores the
    buffer size (read once, at capture start). A closed socket gives no counters -> last snapshot kept."""
    snap = capture_stats(sock)
    if not buffer:
        snap.pop("capture_buffer_bytes", None)
    for k, v in snap.items():
        stats[k] = v
    return snap


def skip_breakdown(flows, results):
    """What the zero-duration-skipped flows of a batch were (LOGGING ONLY; scan accounting).
    1 packet: e.g. a SYN whose reply was never seen; 2+ packets: all in the same microsecond."""
    kept, out = {id(r.flow) for r in results}, Counter()
    for f in flows:
        if id(f) not in kept:
            one = len(f.packets) == 1
            out["skipped_zero_1pkt" if one else "skipped_zero_multipkt"] += 1
            if f.protocol == "TCP" and one and f.packets[0].flags == "S":
                out["skipped_zero_lone_syn"] += 1
    return out

class LiveDetector:
    def __init__(self, out_path, my_ip, network, my_ipv6, scope, protected, cfg=None):
        self.my_ip, self.my_ipv6, self.scope = my_ip, my_ipv6, scope
        self.broadcast = str(network.broadcast_address)
        self._special = {}                # cache: ip -> broadcast/multicast?
        self.scorer = FlowScorer()
        self.table = FlowTable()
        self.lock = threading.Lock()
        self.pending = []                 # flows finished by FIN/RST/cut rule
        self.stats = Counter()
        self.max_batch_ms = 0.0
        self.max_lag_s = 0.0              # capture lag: wall time at handling - packet time
        self.out_file = open(out_path, "w", newline="")
        # scored_at (wall clock) APPENDED: the first 66 columns are unchanged
        self.writer = csv.DictWriter(self.out_file, META_COLUMNS + model_features() + ["scored_at"])
        self.writer.writeheader()
        self.pipeline = IncidentPipeline(my_ip, str(network), protected, cfg)
        self.live = None                          # LiveState, set in main()
        self.capture_failed = None                # reason, if the capture died before the duration ended
        self.failed_at = None                     # when (datetime)
        stem = out_path.name.removeprefix("live_").removesuffix(".csv")
        self.incidents_path = out_path.with_name(f"incidents_{stem}.csv")
        self.dec_file = open(out_path.with_name(f"decisions_{stem}.csv"), "w", newline="")
        self.dec_writer = csv.DictWriter(self.dec_file, DECISION_COLUMNS)
        self.dec_writer.writeheader()

    def is_special(self, ip):
        if ip not in self._special:
            self._special[ip] = (ipaddress.ip_address(ip).is_multicast
                                 or ip in ("255.255.255.255", self.broadcast))
        return self._special[ip]

    def out_of_scope(self, p):
        if self.is_special(p.src) or self.is_special(p.dst):
            return "broadcast_multicast"
        if self.my_ip not in (p.src, p.dst):
            return "not_own"
        return None

    def handle_packet(self, pkt):         # sniffer thread
        self.stats["packets"] += 1
        self.max_lag_s = max(self.max_lag_s, time.time() - float(pkt.time))
        # This Mac's own packets (any destination), to get its IPv6 share
        if IPv6 in pkt:
            if pkt[IPv6].src in self.my_ipv6 or pkt[IPv6].dst in self.my_ipv6:
                self.stats["own_ipv6_packets"] += 1
        elif IP in pkt and self.my_ip in (pkt[IP].src, pkt[IP].dst):
            self.stats["own_ipv4_packets"] += 1

        p = parse_packet(pkt)
        if p is None:
            self.stats[f"skip_{skip_reason(pkt)}"] += 1
            return
        if self.scope == "own":
            reason = self.out_of_scope(p)
            if reason:
                self.stats[f"skip_{reason}"] += 1
                return
        self.stats["parsed"] += 1
        with self.lock:
            self.pending.extend(self.table.add(p))

    def run_batch(self, final=False):     # main thread
        with self.lock:
            flows, self.pending = self.pending, []
            flows += (self.table.flush() if final else
                      self.table.expire(round((time.time() - MARGIN_S) * 1_000_000)))
        if not flows:
            self.decide([])               # incidents may still become final
            return
        start = time.perf_counter()
        results, skipped = self.scorer.score_flows(flows)
        scored_at = datetime.now()

        for f in flows:
            self.stats[f"flows_end_{f.end_reason}"] += 1
            if f.protocol == "TCP":
                # Appendix: starts mid-connection (no SYN), contains a FIN,
                # <= 3 packets (e.g. FIN-ACK -> ACK, or ACK -> FIN)
                mid = "S" not in f.packets[0].flags
                self.stats["tcp_flows_no_syn_start"] += mid
                if mid and has_fin(f) and len(f.packets) <= 3:
                    self.stats["tcp_appendix_flows"] += 1
        self.stats["flows_finished"] += len(flows)
        self.stats["flows_skipped_zero_duration"] += skipped
        self.stats.update(skip_breakdown(flows, results))
        self.stats["flows_scored"] += len(results)

        rows = []
        for r in results:
            self.stats[f"tier_{r.tier}"] += 1
            self.stats[f"scored_end_{r.flow.end_reason}"] += 1
            self.stats[f"alerts_end_{r.flow.end_reason}"] += r.tier != "none"
            quic = is_quic(r.flow)
            self.stats["quic_flows_scored"] += quic
            if r.tier != "none":
                self.stats[f"alert_family_{r.family}"] += 1
                self.stats["quic_alerts"] += quic
                self.print_alert(r)
            rows.append(self.write_row(r, scored_at))
        self.out_file.flush()
        self.decide(rows)
        self.max_batch_ms = max(self.max_batch_ms, (time.perf_counter() - start) * 1000)

    def decide(self, rows):
        events = self.pipeline.step(rows, datetime.now())
        for e in events:
            self.stats["decision_events"] += 1
            self.stats[f"notify_{e.notify}"] += 1
            self.stats["folded"] += e.folded
            self.dec_writer.writerow(event_row(e))
            if e.notify:
                who = f"{e.remote} incident #{e.incident_id}" if e.remote else ""
                print(f"  [DECISION] {e.action} {who}: {e.reason}")
        self.dec_file.flush()
        if self.live is not None:                 # dashboard live view (every batch = heartbeat)
            self.live.add(rows, events)
            try:
                self.live.write(self.pipeline, self.stats)
            except OSError as err:                # never let the dashboard file stop detection
                self.stats["live_state_write_errors"] += 1
                if self.stats["live_state_write_errors"] == 1:
                    print(f"  (live state not written: {err})")

    def live_write(self, running):
        if self.live is not None:
            try:
                self.live.write(self.pipeline, self.stats, running=running, failed=self.capture_failed,
                                failed_at=self.failed_at)
            except OSError:
                pass

    def finish(self):
        incs = self.pipeline.finish()
        self.live_write(running=False)
        with open(self.incidents_path, "w", newline="") as f:
            rows = [incident_row(i, self.pipeline.final_action(i)) for i in incs]
            w = csv.DictWriter(f, list(rows[0]) if rows else ["id"])
            w.writeheader()
            w.writerows(rows)
        self.dec_file.close()
        self.out_file.close()
        return incs

    def print_alert(self, r):
        f = r.flow
        print(f"  [{r.tier.upper():<6}] p={r.p_attack:.2f} {r.family:<12} "
              f"{f.src}:{f.sport} -> {f.dst}:{f.dport} {f.protocol} "
              f"pkts={len(f.packets)} end={f.end_reason}")

    def write_row(self, r, scored_at):
        f = r.flow
        row = {"end_time": datetime.fromtimestamp(f.packets[-1].timestamp).isoformat(),
               "src": f.src, "sport": f.sport, "dst": f.dst, "dport": f.dport,
               "protocol": f.protocol, "n_packets": len(f.packets),
               "end_reason": f.end_reason, "first_flags": f.packets[0].flags,
               "has_fin": has_fin(f), "p_attack": round(r.p_attack, 4),
               "tier": r.tier, "family": r.family}
        row.update(r.features)
        row["scored_at"] = scored_at.isoformat()
        self.writer.writerow(row)
        return row

    def summary(self):
        s = self.stats
        scored = s["flows_scored"]
        alerts = s["tier_urgent"] + s["tier_low"]
        print(f"\n=== Summary (scope: {self.scope}) ===")
        print(f"Packets: {s['packets']:,}   parsed and in scope {s['parsed']:,}")
        if "capture_kernel_received" in s:
            rcv, drp = s["capture_kernel_received"], s["capture_kernel_dropped"]
            print(f"Capture (kernel BPF): received {rcv:,}, DROPPED {drp:,} ({drop_share(rcv, drp)}), "
                  f"buffer {s.get('capture_buffer_bytes', 0):,} bytes")
        for k in sorted(k for k in s if k.startswith("skip_")):
            print(f"  {k:<28}{s[k]:>8,}  ({100 * s[k] / max(s['packets'], 1):.1f}% of packets)")
        print(f"Flows finished: {s['flows_finished']:,}")
        for k in sorted(k for k in s if k.startswith("flows_end_")):
            print(f"  {k:<28}{s[k]:>8,}")
        print(f"  {'tcp_flows_no_syn_start':<28}{s['tcp_flows_no_syn_start']:>8,}")
        print(f"  {'tcp_appendix_flows':<28}{s['tcp_appendix_flows']:>8,}"
              "  (no SYN, has FIN, <= 3 packets)")
        print(f"  {'skipped (zero duration)':<28}{s['flows_skipped_zero_duration']:>8,}"
              f"  (1 packet {s['skipped_zero_1pkt']:,}, of them lone SYN {s['skipped_zero_lone_syn']:,}; "
              f"2+ packets in the same microsecond {s['skipped_zero_multipkt']:,})")
        print(f"  {'scored':<28}{scored:>8,}")
        print(f"Alerts: urgent {s['tier_urgent']}, low {s['tier_low']}  ->  "
              f"{100 * alerts / max(scored, 1):.3f}% of scored flows")
        for k in sorted(k for k in s if k.startswith("alert_family_")):
            print(f"  {k:<28}{s[k]:>8,}")
        print("Alert rate by end reason:")
        for k in sorted(k for k in s if k.startswith("scored_end_")):
            reason = k.removeprefix("scored_end_")
            a = s[f"alerts_end_{reason}"]
            print(f"  {reason:<12}{a:>4} / {s[k]:<6,} = {100 * a / s[k]:.3f}%")
        n_ex = scored - s["scored_end_shutdown"]
        a_ex = alerts - s["alerts_end_shutdown"]
        print(f"  excluding shutdown: {a_ex} / {n_ex:,} = {100 * a_ex / max(n_ex, 1):.3f}%")
        q, qa = s["quic_flows_scored"], s["quic_alerts"]
        other, other_a = scored - q, alerts - qa
        print(f"QUIC (UDP 443): {q:,} scored flows, {qa} alerts "
              f"({100 * qa / max(q, 1):.3f}%)   "
              f"non-QUIC: {other:,} flows, {other_a} alerts "
              f"({100 * other_a / max(other, 1):.3f}%)")
        v4, v6 = s["own_ipv4_packets"], s["own_ipv6_packets"]
        print(f"This Mac's own packets: IPv4 {v4:,}, IPv6 {v6:,}  ->  IPv6 share "
              f"{100 * v6 / max(v4 + v6, 1):.1f}%")
        print(f"Slowest batch: {self.max_batch_ms:.1f} ms")
        t = self.table
        print(f"Wall-clock sweep (MARGIN {MARGIN_S:.0f} s): late packets {t.late_packets} "
              f"(L-2: must be 0), max capture lag {self.max_lag_s:.3f} s, "
              f"wall-aged flows {t.wall_aged:,}, resumed after age {t.resumed_after_age:,} "
              f"(first packet from the other side {t.resumed_other_side:,}; D applied to all)")
        p = self.pipeline
        incs = p.tracker.incidents()
        finals = Counter(p.final_action(i) for i in incs)
        print(f"Incidents: {len(incs)} from {p.n_alerts} own alerts "
              f"(flows in incidents {sum(i.n_flows for i in incs)}); final decisions "
              f"{dict(finals) or 'none'}; notifications {s['notify_True']}, folded {s['folded']}, "
              f"decision events {s['decision_events']}; late_alerts {p.tracker.late_alerts}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="en0")
    parser.add_argument("--duration", type=float, default=300, help="seconds")
    parser.add_argument("--scope", choices=["own", "all"], default="own",
                        help="own: only unicast flows with this Mac as an endpoint")
    parser.add_argument("--simulate-capture-failure", type=float, default=None, metavar="S",
                        help=argparse.SUPPRESS)   # TEST ONLY: an exception is injected after S seconds
    parser.add_argument("--simulate-capture-failure-in", choices=["extract", "handler"], default="extract",
                        help=argparse.SUPPRESS)   # TEST ONLY: frame extraction (RecursionError) or packet handler
    args = parser.parse_args()

    conf.sniff_promisc = False            # no promiscuous mode
    global MARGIN_S
    from guardian_config import changed_from_validated, load_config
    cfg = load_config()
    MARGIN_S = cfg["capture"]["margin_s"]
    for c in changed_from_validated(cfg):
        print(f"WARNING config.yaml: {c} - results not comparable with validated runs")
    iface = args.iface
    my_ip, network, my_ipv6 = interface_addresses(iface)
    print(f"{iface}: IPv4 {my_ip}  network {network}  broadcast "
          f"{network.broadcast_address}  IPv6 {sorted(my_ipv6) or 'none'}")
    LIVE_DIR.mkdir(parents=True, exist_ok=True)
    out_path = LIVE_DIR / f"live_{datetime.now():%Y%m%d_%H%M%S}.csv"

    protected = read_protected(iface)
    print(f"Protected (never recommended for blocking): own {sorted(protected.own)}, "
          f"gateway {sorted(protected.gateway) or 'none'}, DNS {sorted(protected.dns) or 'none'}, "
          f"broadcast {sorted(protected.broadcast)}, + multicast/loopback/link-local")
    stem = out_path.name.removeprefix("live_").removesuffix(".csv")
    runinfo_path = out_path.with_name(f"runinfo_{stem}.json")
    runinfo = {
        "started_at": datetime.now().isoformat(), "iface": iface, "scope": args.scope,
        "duration_s": args.duration, "own_ip": my_ip, "network": str(network),
        "gateway": sorted(protected.gateway), "dns": sorted(protected.dns),
        "broadcast": sorted(protected.broadcast),
        "settings": {"margin_s": MARGIN_S, "batch_s": BATCH_SECONDS,
                     "flow_timeout_s": FLOW_TIMEOUT_US / 1e6, "age_memory_s": AGE_MEMORY_US / 1e6,
                     "incident_gap_s": GAP.total_seconds(),
                     "max_lateness_s": MAX_LATENESS.total_seconds(), "n_block": N_BLOCK,
                     "notify_cap": NOTIFY_CAP, "notify_window_s": NOTIFY_WINDOW.total_seconds(),
                     "urgent": URGENT}}
    detector = LiveDetector(out_path, my_ip, network, my_ipv6, args.scope, protected, cfg)
    detector.scorer.threshold = cfg["detector"]["threshold"]
    detector.scorer.urgent = cfg["detector"]["urgent"]
    runinfo["settings"].update({"urgent": detector.scorer.urgent, "config": cfg})
    runinfo["settings"]["threshold"] = detector.scorer.threshold
    runinfo["code"] = git_commit()
    runinfo_path.write_text(json.dumps(runinfo, indent=2))      # saved before capture starts
    detector.live = LiveState(stem, runinfo, LIVE_DIR)
    capture = open_capture(iface)
    handler = detector.handle_packet
    if args.simulate_capture_failure is not None:             # TEST ONLY: inject an exception into the capture loop
        fail_at = time.monotonic() + args.simulate_capture_failure
        if args.simulate_capture_failure_in == "extract":    # as run 232238: extraction raised RecursionError
            real_extract = capture.extract_frames

            def dying_extract(buf):
                if time.monotonic() >= fail_at:
                    raise RecursionError("maximum recursion depth exceeded (simulated, test)")
                return real_extract(buf)
            capture.extract_frames = dying_extract
        else:
            real_handler = handler

            def handler(pkt):
                if time.monotonic() >= fail_at:
                    raise ValueError("simulated packet handler failure (test)")
                return real_handler(pkt)
    watch = CaptureWatch()
    capture.recv = watch.wrap(capture.recv)                   # read + frame extraction
    default_hook = threading.excepthook

    def thread_hook(hook_args):                               # the sniffer thread itself dies
        watch.record(hook_args.exc_value)
        default_hook(hook_args)
    threading.excepthook = thread_hook
    sniffer = AsyncSniffer(opened_socket=capture, prn=watch.wrap(handler), store=False)
    record_kernel_counters(detector.stats, capture, buffer=True)   # buffer size: read once
    print(f"Capturing on {iface} for {args.duration:.0f} s (Ctrl+C to stop early)")
    print(f"Logging scored flows to {out_path.relative_to(PROJECT_ROOT) if out_path.is_relative_to(PROJECT_ROOT) else out_path}\n")
    sniffer.start()

    capture_failed = failed_at = None
    started = time.monotonic()
    end = started + args.duration
    try:
        while time.monotonic() < end:
            time.sleep(BATCH_SECONDS)
            record_kernel_counters(detector.stats, capture)   # latest snapshot every batch (dashboard drop banner)
            detector.run_batch()
            thread = getattr(sniffer, "thread", None)
            if not sniffer.running or (thread is not None and not thread.is_alive()):   # never silent
                failed_at = watch.at or datetime.now()
                capture_failed = (f"{watch.error or 'capture socket closed (no exception recorded)'}; "
                                  f"capture stopped after {time.monotonic() - started:.0f} s of {args.duration:.0f} s")
                print(f"\nCAPTURE FAILED: {capture_failed} - results after {failed_at:%H:%M:%S} are INCOMPLETE")
                detector.capture_failed, detector.failed_at = capture_failed, failed_at
                detector.live_write(running=False)       # dashboard: failed at once, not LIVE
                break
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        if sniffer.running:               # a dead sniffer cannot be stopped (Scapy raises) - shut down anyway
            sniffer.stop()
        record_kernel_counters(detector.stats, capture)    # final snapshot (kernel drops: measured, not inferred)
        try:
            capture.close()                                 # already closed if the capture failed
        except (OSError, ValueError):
            pass
        detector.capture_failed, detector.failed_at = capture_failed, failed_at
        detector.run_batch(final=True)
        incs = detector.finish()
        detector.summary()
        runinfo["end"] = {"ended_at": datetime.now().isoformat(),
                          "decision_events": detector.stats["decision_events"],
                          "late_alerts": detector.pipeline.tracker.late_alerts,
                          "incidents": len(incs), "own_alerts": detector.pipeline.n_alerts,
                          "stats": dict(detector.stats),   # every counter of the summary (scan accounting)
                          "capture_state": "failed" if capture_failed else "ended",
                          "capture_failed": capture_failed,
                          "capture_failed_at": failed_at.isoformat() if failed_at else None}
        runinfo_path.write_text(json.dumps(runinfo, indent=2))
        print(f"Run files: {out_path.name}, decisions_{stem}.csv, incidents_{stem}.csv, "
              f"{runinfo_path.name}  (check: python -m risk.pipeline --check {stem})")
        if capture_failed:
            print(f"CAPTURE FAILED: {capture_failed} - results after {failed_at:%H:%M:%S} are INCOMPLETE")
            sys.exit(2)


if __name__ == "__main__":
    main()
