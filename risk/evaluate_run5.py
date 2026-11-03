"""
Run 5 (E-3 benign part, hostel Wi-Fi, en0, scope own, 900 s) - alert analysis.

Rule (fixed by Samuel 2026-10-29 BEFORE this analysis; the E-3 pass rule
"0 RECOMMEND_BLOCK" was already applied: PASS):
  per alert, from the CSV forward direction (forward = sender of the flow's first packet):
    own-initiated   : forward src = the Mac                      -> FALSE ALARM
    possible probe  : forward src = remote, dst = the Mac, TCP, first packet a pure SYN
                      -> possible real probe (NOT confirmable; reported as such)
    unclear         : anything else
  per incident: the class of its alerts (if they differ: "mixed", listed).
False-alarm rate both ways (main metric = own flows excl. shutdown, exact 95% CI):
  A) every alert counted as a false alarm (the run 3/4 convention: browsing run)
  B) possible probes removed from the numerator (denominator unchanged)
Also: does the NOTIFY remote (SUSPECT) appear in other runs?

Run 6 (2026-10-30, iPhone hotspot) uses the same rule and code: python -m risk.evaluate_run5 20261030_010435.
Added for run 6 (same rule, more views): rates over ALL scored flows too, and C) every alert of a
possible-probe HOST removed (not only its probe alerts). Section [4] (the run 5 suspect) runs for run 5 only.

Usage:  python -m risk.evaluate_run5 [stamp]      (default: run 5)
"""

import sys

import json

import pandas as pd

from risk.evaluate_q2 import exact_ci
from risk.incidents import is_pure_syn, own_alerts
from risk.pipeline import LIVE_DIR

STAMP = "20261029_204220"
from risk.known import known

SUSPECT = known("run5_suspect")                          # private known answers (data/live)
COMPARE = {"run 3 (9 Oct, scope all)": ("20261009_204349", 4, 1124),     # published main metrics
           "run 4 (12 Oct, scope own)": ("20261012_224746", 2, 1762)}
OTHER_RUNS = {"run 1 (8 Oct)": "20261008_220616", "run 2 (8 Oct)": "20261008_221706",
              "9 Oct 00:16 run": "20261009_001616"}


def classify(r, my_ip):
    if r.src == my_ip:
        return "own-initiated"
    if r.dst == my_ip and r.protocol == "TCP" and is_pure_syn(r.first_flags):
        return "possible probe"
    return "unclear"


def rate(k, n):
    lo, hi = exact_ci(k, n)
    return f"{k} / {n:,} = {100 * k / n:.3f}%  (exact 95% CI {100 * lo:.2f}-{100 * hi:.2f}%)"


def main(stamp=STAMP):
    STAMP = stamp
    info = json.loads((LIVE_DIR / f"runinfo_{STAMP}.json").read_text())
    my_ip = info["own_ip"]
    d = pd.read_csv(LIVE_DIR / f"live_{STAMP}.csv")
    a = own_alerts(d, my_ip, info["network"])
    a["cls"] = [classify(r, my_ip) for r in a.itertuples()]
    print(f"Run {STAMP}: own IP {my_ip}, {len(d):,} scored flows, {len(a)} own alerts\n")

    print("[1] All alerts (CSV row order)")
    cols = ["time", "remote", "cls", "src", "sport", "dst", "dport", "protocol", "first_flags",
            "n_packets", "p_attack", "tier", "family", "end_reason"]
    t = a[cols].copy()
    t["time"] = t.time.dt.strftime("%H:%M:%S")
    print(t.to_string(index=False), "\n")

    print("[2] Per incident (incidents CSV + class of its alerts)")
    inc = pd.read_csv(LIVE_DIR / f"incidents_{STAMP}.csv")
    for r in inc.itertuples():
        classes = sorted(set(a.loc[a.remote == r.remote, "cls"]))
        label = classes[0] if len(classes) == 1 else "mixed " + "/".join(classes)
        print(f"  #{r.id} {r.remote:<16} {r.n_flows} flow{'' if r.n_flows == 1 else 's'} {r.tier:<7} max p {r.max_p:.2f} "
              f"{r.families:<17} inbound {r.n_inbound_ports}  {r.final_action:<6} -> {label}")
    print()

    print("[3] False-alarm rate, main metric (own flows excl. shutdown)")
    ex = d[d.end_reason != "shutdown"]
    own_ex = ex[(ex.src == my_ip) | (ex.dst == my_ip)]
    n = len(own_ex)
    ax = a[a.end_reason != "shutdown"]
    probes = int((ax.cls == "possible probe").sum())
    print(f"  own scored excl. shutdown: {n:,} (all scored excl. shutdown: {len(ex):,})")
    print(f"  A) every alert = false alarm:        {rate(len(ax), n)}")
    print(f"  B) possible probes ({probes}) removed:     {rate(len(ax) - probes, n)}")
    print(f"     own-initiated only (info):         {rate(int((ax.cls == 'own-initiated').sum()), n)}")
    hosts = set(a.loc[a.cls == "possible probe", "remote"])
    print(f"  C) possible-probe hosts {sorted(hosts) or 'none'} removed: "
          f"{rate(int((~ax.remote.isin(hosts)).sum()), n)}")
    own_all = d[(d.src == my_ip) | (d.dst == my_ip)]
    print(f"  all own scored incl. shutdown: {len(own_all):,} flows")
    print(f"  A) every alert = false alarm:        {rate(len(a), len(own_all))}")
    print(f"  B) possible probes removed:          {rate(len(a) - int((a.cls == 'possible probe').sum()), len(own_all))}")
    print(f"  C) possible-probe hosts removed:     {rate(int((~a.remote.isin(hosts)).sum()), len(own_all))}")
    print(f"  tiers {a.tier.value_counts().to_dict()}; classes {a.cls.value_counts().to_dict()}")
    for name, (stamp, k, nn) in COMPARE.items():
        print(f"  {name}: {rate(k, nn)}")
    print()

    dec = pd.read_csv(LIVE_DIR / f"decisions_{STAMP}.csv")
    print(f"[3b] decisions: notifications {int(dec.notify.astype(str).eq('True').sum())}, final actions "
          f"{inc.final_action.value_counts().to_dict() if len(inc) else {}}, RECOMMEND_BLOCK incidents "
          f"{int((inc.final_action == 'RECOMMEND_BLOCK').sum()) if len(inc) else 0} -> E-3 benign rule "
          f"(0 RECOMMEND_BLOCK): {'PASS' if not len(inc) or not (inc.final_action == 'RECOMMEND_BLOCK').any() else 'FAIL'}\n")
    if STAMP != "20261029_204220":
        return
    print(f"[4] {SUSPECT} in other runs (any flow, scored or not alerted)")
    for name, stamp in {**{k: v[0] for k, v in COMPARE.items()}, **OTHER_RUNS}.items():
        o = pd.read_csv(LIVE_DIR / f"live_{stamp}.csv")
        m = o[(o.src == SUSPECT) | (o.dst == SUSPECT)]
        kinds = (m.protocol + ":" + m.dport.astype(str)).value_counts().to_dict()
        print(f"  {name:<26} {len(m):>3} flow{'' if len(m) == 1 else 's'}, alerts {(m.tier != 'none').sum()}  {kinds}")


if __name__ == "__main__":
    main(*sys.argv[1:2])
