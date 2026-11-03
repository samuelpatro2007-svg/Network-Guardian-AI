"""
Phase 11.5 - apply E-3 (rules fixed in docs/DECISION_RECORD.md before the runs).

Slow scan: PASS iff exactly 1 incident for the VM, final RECOMMEND_BLOCK, and the
first RECOMMEND_BLOCK within 125 s of the 10th inbound scan flow's last packet.
Inbound scan flow = flow from the VM whose first packet is a pure SYN; the 10th =
10th DISTINCT port by last-packet time. Standing rules: late_alerts 0, W-2.

Usage:  python -m risk.evaluate_e3 <stamp> [--vm 192.168.128.2]
"""

import argparse
import json

import pandas as pd

from risk.incidents import is_pure_syn
from risk.pipeline import LIVE_DIR

LIMIT_S = 125.0

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stamp")
    ap.add_argument("--vm", default="192.168.128.2")
    a = ap.parse_args()
    f = pd.read_csv(LIVE_DIR / f"live_{a.stamp}.csv")
    inc = pd.read_csv(LIVE_DIR / f"incidents_{a.stamp}.csv")
    dec = pd.read_csv(LIVE_DIR / f"decisions_{a.stamp}.csv")
    info = json.loads((LIVE_DIR / f"runinfo_{a.stamp}.json").read_text())
    f["end"] = pd.to_datetime(f.end_time)

    vm_inc = inc[inc.remote == a.vm]
    inb = f[(f.src == a.vm) & f.first_flags.map(is_pure_syn)].sort_values("end")
    first_per_port = inb.drop_duplicates("dport")
    tenth = first_per_port.end.iloc[9] if len(first_per_port) >= 10 else None
    rb = pd.to_datetime(dec[(dec.action == "RECOMMEND_BLOCK") & (dec.remote == a.vm)].decided_at)
    latency = (rb.min() - tenth).total_seconds() if tenth is not None and len(rb) else None

    checks = {
        f"exactly 1 incident for {a.vm} (got {len(vm_inc)})": len(vm_inc) == 1,
        f"final decision RECOMMEND_BLOCK (got {list(vm_inc.final_action)})":
            list(vm_inc.final_action) == ["RECOMMEND_BLOCK"],
        f"latency {latency if latency is None else round(latency, 2)} s <= {LIMIT_S} s":
            latency is not None and latency <= LIMIT_S,
        f"late_alerts 0 (got {info['end']['late_alerts']})": info["end"]["late_alerts"] == 0,
    }
    print(f"E-3 slow scan, run {a.stamp}:")
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    vm = f[(f.src == a.vm) | (f.dst == a.vm)]
    print(f"Info: VM flows scored {len(vm)}, alerted {(vm.tier != 'none').sum()}, inbound pure-SYN "
          f"{len(inb)} ({inb.dport.nunique()} ports); scan span {inb.end.min()} -> {inb.end.max()}")
    print(f"Info: decision events {len(dec)} {dec.action.value_counts().to_dict()}; notification lines "
          f"{int(dec.notify.sum())}: " + "; ".join(f"{r.decided_at} {r.action}"
                                                   for r in dec[dec.notify].itertuples()))
    quiet = f[f.tier == "none"]
    print(f"Info: non-alerted scored flows ({len(quiet)}):")
    for r in quiet.itertuples():
        print(f"  {r.src}:{r.sport} -> {r.dst}:{r.dport} {r.protocol} pkts={r.n_packets} "
              f"first={r.first_flags} end={r.end_reason} p={r.p_attack}")
    print("\n[E-3 slow scan PASS]" if all(checks.values()) else "\n[E-3 slow scan FAIL]")
