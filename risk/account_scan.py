"""
Account for every probe of an nmap scan of the Mac in a live run (no detection change; reading only).

  python -m risk.account_scan <stamp> [--scanner 192.168.128.2] [--reference 20261027_161038]
  python -m risk.account_scan --selftest

Expected ports = the scanner's destination ports in a reference run where all 1,000 probes were scored
(nmap's default top-1000 list; identical in the 11.1 repeat, W-3 and E-3 runs). For the run:
  scored (alerted / not), missing ports (where they fall in the probe order), packet budget
  (captured packets - packets in scored flows), and, for runs from commit after 6e90c46, the live
  counters saved in runinfo end.stats: zero-duration skips split into 1-packet (lone SYN = reply never
  seen) and 2+ packets in the same microsecond.
"""

import argparse
import json

import pandas as pd

from risk.pipeline import LIVE_DIR

SCANNER, REFERENCE = "192.168.128.2", "20261027_161038"


def account(stamp, scanner=SCANNER, reference=REFERENCE, live_dir=LIVE_DIR):
    d = pd.read_csv(live_dir / f"live_{stamp}.csv")
    ref = pd.read_csv(live_dir / f"live_{reference}.csv")
    ref = ref[ref.src == scanner].sort_values("end_time")
    order = list(dict.fromkeys(ref.dport))
    vm = d[d.src == scanner]
    got, expected = set(vm.dport), set(order)
    missing = sorted(expected - got)
    info = json.loads((live_dir / f"runinfo_{stamp}.json").read_text())
    stats = info.get("end", {}).get("stats")
    packets = None
    try:
        packets = json.loads((live_dir / f"livestate_{stamp}.json").read_text())["summary"].get("packets")
    except (OSError, ValueError, KeyError):
        pass
    if stats:
        packets = stats.get("packets", packets)
    pos = [order.index(p) for p in missing]
    return {"expected": len(expected), "scored": len(got & expected), "alerted": int((vm.tier != "none").sum()),
            "missing": missing, "missing_by_tenth": [sum(10 * p // len(order) == k for p in pos) for k in range(10)],
            "unexpected": sorted(got - expected), "open_ports_scored": sorted(vm[vm.n_packets >= 3].dport),
            "packets": packets, "packets_in_scored_flows": int(d.n_packets.sum()), "stats": stats,
            "counters_invalid": info.get("end", {}).get("capture_counters_invalid")}


def report(stamp, a):
    print(f"Run {stamp}: {a['expected']} probes expected (nmap top-1000, from the reference run)")
    print(f"  scored {a['scored']} (alerted {a['alerted']}), not scored {len(a['missing'])}, "
          f"unexpected ports {len(a['unexpected'])}")
    print(f"  open-port handshakes scored: {a['open_ports_scored']}")
    if a["missing"]:
        print(f"  missing ports: {a['missing']}")
        print(f"  missing per tenth of the probe order: {a['missing_by_tenth']}")
    if a["packets"] is not None:
        print(f"  packets captured {a['packets']:,}, in scored flows {a['packets_in_scored_flows']:,}, "
              f"other {a['packets'] - a['packets_in_scored_flows']:,}")
    s = a["stats"]
    if s:
        print(f"  live counters: flows finished {s.get('flows_finished', 0):,}, scored {s.get('flows_scored', 0):,}, "
              f"zero-duration skipped {s.get('flows_skipped_zero_duration', 0):,} "
              f"(1 packet {s.get('skipped_zero_1pkt', 0):,} incl. lone SYN {s.get('skipped_zero_lone_syn', 0):,}; "
              f"2+ packets same microsecond {s.get('skipped_zero_multipkt', 0):,})")
        if a.get("counters_invalid"):
            print(f"  kernel capture counters: {a['counters_invalid']}")
        elif "capture_kernel_received" in s:
            print(f"  kernel capture: received {s['capture_kernel_received']:,}, dropped {s['capture_kernel_dropped']:,}, "
                  f"buffer {s.get('capture_buffer_bytes', 0):,} bytes")
        else:
            print("  kernel capture counters: not recorded (added after 2540922)")
    else:
        print("  live counters: NOT RECORDED for this run (saved in runinfo since the fix after 6e90c46) - "
              "the terminal summary line 'skipped (zero duration)' is the only record")


def _self_test():
    from collections import Counter

    from inference.flow_features import PacketInfo
    from inference.flow_table import Flow
    from inference.live_detect import skip_breakdown
    from inference.scorer import FlowScorer

    def pk(t, d, flags):
        return PacketInfo(timestamp=t, direction=d, payload_len=0, header_len=20, flags=flags, window=1024)

    flows = [Flow("10.0.0.2", 40000, "10.0.0.1", 22, "TCP", 0, [pk(0, "fwd", "S")], "age"),
             Flow("10.0.0.2", 40001, "10.0.0.1", 23, "TCP", 0, [pk(5, "fwd", "S"), pk(5, "bwd", "RA")], "age"),
             Flow("10.0.0.2", 40002, "10.0.0.1", 25, "TCP", 0, [pk(5, "fwd", "S"), pk(60, "bwd", "RA")], "age")]
    results, skipped = FlowScorer().score_flows(flows)
    b = skip_breakdown(flows, results)
    w3, demo = account("20261027_161038"), account("20261029_222016")
    from inference.live_detect import capture_stats, open_capture

    class NoStats:
        pass
    lo = open_capture("lo0")                # real BPF socket on loopback (own traffic only), counters read
    real = capture_stats(lo)
    lo.close()
    checks = {
        "skip breakdown: lone SYN -> 1 packet + lone SYN; SYN/RST same microsecond -> 2+ packets; normal pair scored":
            skipped == 2 and len(results) == 1
            and b == Counter(skipped_zero_1pkt=1, skipped_zero_lone_syn=1, skipped_zero_multipkt=1),
        "W-3 run: all 1,000 probes scored, open handshakes 5000 + 7000": (w3["scored"], len(w3["missing"]),
                                                                       w3["open_ports_scored"]) == (1000, 0, [5000, 7000]),
        "demo run 20261029_222016: 922 scored + 78 missing = 1,000, incl. open port 7000, spread over the scan":
            demo["scored"] == 922 and len(demo["missing"]) == 78 and 7000 in demo["missing"]
            and min(demo["missing_by_tenth"]) > 0,
    }
    checks[f"kernel capture counters readable from a real BPF socket (lo0): {real}; socket without them -> {{}}"] = (
        set(real) == {"capture_kernel_received", "capture_kernel_dropped", "capture_buffer_bytes"}
        and real["capture_kernel_dropped"] >= 0 and capture_stats(NoStats()) == {})
    # 5,000 synthetic packets in one BPF buffer: all extracted, in order (Scapy's recursion fails here)
    import ctypes

    from scapy.arch.bpf.supersocket import L2bpfListenSocket, _bpf_hdr_len, bpf_hdr
    from inference.live_detect import extract_frames_iterative

    class FakeSock:
        received_frames, guessed_cls = [], None
        bpf_align = staticmethod(L2bpfListenSocket.bpf_align)
        extract_frames = L2bpfListenSocket.extract_frames   # Scapy's recursive version (reference)
    buf = bytearray()
    for i in range(5000):
        frame = i.to_bytes(4, "big") * 15                       # 60-byte frame carrying its index
        h = bpf_hdr()
        h.bh_tstamp.tv_sec, h.bh_tstamp.tv_usec = 1000 + i, i % 1_000_000
        h.bh_caplen = h.bh_datalen = len(frame)
        h.bh_hdrlen = _bpf_hdr_len
        rec = bytes(h)[:_bpf_hdr_len] + frame
        buf += rec + b"\0" * (L2bpfListenSocket.bpf_align(_bpf_hdr_len, len(frame)) - len(rec))
    fs = FakeSock()
    extract_frames_iterative(fs, bytes(buf))
    idx = [int.from_bytes(f[1][:4], "big") for f in fs.received_frames]
    small = FakeSock(); small.received_frames = []
    ref = FakeSock(); ref.received_frames = []
    extract_frames_iterative(small, bytes(buf[:len(buf) // 100]))
    L2bpfListenSocket.extract_frames(ref, bytes(buf[:len(buf) // 100]))       # Scapy's own, 50 packets
    try:
        rec_fail = False
        r2 = FakeSock(); r2.received_frames = []
        L2bpfListenSocket.extract_frames(r2, bytes(buf))
    except RecursionError:
        rec_fail = True
    checks[f"iterative extraction: 5,000 packets in one buffer ({len(buf):,} B) -> {len(idx):,} frames, in order; "
           f"identical to Scapy's on 50 packets; Scapy's recursion fails on 5,000: {rec_fail}"] = (
        idx == list(range(5000)) and fs.received_frames[4999][2] == 1000 + 4999 + 4999e-6
        and small.received_frames == ref.received_frames and len(ref.received_frames) == 50 and rec_fail)

    # the read path really delivers: a real loopback capture with the 512 KB buffer, 20 UDP datagrams to
    # ourselves -> Python must see every packet the kernel received (a too-small read() fails SILENTLY)
    import socket
    import time as _t

    from scapy.sendrecv import AsyncSniffer
    cap = open_capture("lo0")
    got = []
    sn = AsyncSniffer(opened_socket=cap, prn=got.append, store=False)
    sn.start()
    _t.sleep(0.5)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        for i in range(20):
            u.sendto(b"guardian-selftest", ("127.0.0.1", 9))      # discard port; nothing listens
    _t.sleep(1.0)
    sn.stop()
    st = capture_stats(cap)
    cap.close()
    ours = sum(1 for p in got if bytes(p).endswith(b"guardian-selftest"))
    checks[f"capture buffer {st.get('capture_buffer_bytes', 0):,} B (= 524,288): loopback capture delivered "
           f"{ours} / 20 test datagrams; Python saw {len(got)} of {st.get('capture_kernel_received')} kernel packets, "
           f"dropped {st.get('capture_kernel_dropped')}"] = (
        st.get("capture_buffer_bytes") == 524_288 and ours == 20
        and len(got) == st.get("capture_kernel_received") and st.get("capture_kernel_dropped") == 0)
    # kernel counters polled like live_detect's main loop (>= 30 polls into one Counter, as in a run):
    # the stored values must stay a SNAPSHOT. 0301790 summed them (Counter.update adds) -> run 6 bug
    from collections import Counter as _C

    from inference.live_detect import record_kernel_counters
    cap = open_capture("lo0")
    stats, seen = _C(), []
    sn = AsyncSniffer(opened_socket=cap, prn=seen.append, store=False)
    sn.start()
    record_kernel_counters(stats, cap, buffer=True)
    polls = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        for i in range(40):
            u.sendto(b"guardian-selftest", ("127.0.0.1", 9))
            _t.sleep(0.05)
            record_kernel_counters(stats, cap)
            polls += 1
    _t.sleep(0.5)
    sn.stop()
    record_kernel_counters(stats, cap)
    polls += 1
    cap.close()
    after_close = dict(record_kernel_counters(stats, cap))           # closed socket: no counters, snapshot kept
    rcv, drp = stats["capture_kernel_received"], stats["capture_kernel_dropped"]
    checks[f"kernel counters polled {polls}x (>= 30): received {rcv} within [Python {len(seen)}, Python + dropped "
           f"{drp} + 10]; buffer {stats['capture_buffer_bytes']:,} == 524,288 (read once); closed socket keeps "
           f"the last snapshot"] = (
        polls >= 30 and len(seen) <= rcv <= len(seen) + drp + 10 and len(seen) >= 40
        and stats["capture_buffer_bytes"] == 524_288 and after_close == {})
    # negative control: the 0301790 code (Counter.update) on the same polls fails this check
    bad = _C()
    for _ in range(polls):
        bad.update({"capture_kernel_received": rcv, "capture_buffer_bytes": 524_288})
    checks[f"negative control: summing {polls} polls (the 0301790 bug) -> received {bad['capture_kernel_received']}, "
           f"buffer {bad['capture_buffer_bytes']:,} -> fails the check"] = not (
        bad["capture_kernel_received"] <= len(seen) + drp + 10 and bad["capture_buffer_bytes"] == 524_288)
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stamp", nargs="?")
    ap.add_argument("--scanner", default=SCANNER)
    ap.add_argument("--reference", default=REFERENCE)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest or not a.stamp:
        _self_test()
    else:
        report(a.stamp, account(a.stamp, a.scanner, a.reference))
