"""
Phase 11.1b K-5 - flipped resumed flows in a live CSV (rule set before the run).

Flipped = a scored flow whose key matches an earlier AGE-ended flow, starting
within (120 s, 120 s + 3600 s] after that flow's start, whose forward
(src, sport) differs from it. PASS iff 0 flipped (and late packets 0, from
the live_detect summary). Counts only if the summary shows resumed_after_age
> 0; otherwise K-5 is NOT EXERCISED and the run is repeated.

Only scored flows are in the CSV, so a resumed flow whose predecessor was
skipped (zero duration) is not matched; the live_detect counters give the
full resumed count.

Usage:  python -m inference.check_resumed data/live/live_<time>.csv
"""

import sys

import pandas as pd

from inference.flow_table import AGE_MEMORY_US, FLOW_TIMEOUT_US

if __name__ == "__main__":
    d = pd.read_csv(sys.argv[1])
    d["end"] = pd.to_datetime(d.end_time)
    d["start"] = d.end - pd.to_timedelta(d.flow_duration, unit="us")
    d["key"] = [(p,) + tuple(sorted([(a, b), (c, e)]))
                for p, a, b, c, e in zip(d.protocol, d.src, d.sport, d.dst, d.dport)]
    lo = pd.Timedelta(microseconds=FLOW_TIMEOUT_US)
    hi = lo + pd.Timedelta(microseconds=AGE_MEMORY_US)

    rows = []
    for _, g in d.sort_values("start").groupby("key"):
        g = g.reset_index(drop=True)
        for i in range(1, len(g)):
            prev, cur = g.loc[i - 1], g.loc[i]
            if prev.end_reason == "age" and lo < cur.start - prev.start <= hi:
                rows.append({"protocol": cur.protocol, "src": cur.src, "sport": cur.sport,
                             "dst": cur.dst, "dport": cur.dport, "tier": cur.tier,
                             "flipped": (cur.src, cur.sport) != (prev.src, prev.sport)})
    r = pd.DataFrame(rows, columns=["protocol", "src", "sport", "dst", "dport", "tier", "flipped"])

    print(f"{sys.argv[1]}: {len(d):,} scored flows")
    print(f"  resumed flows matched (scored, predecessor scored): {len(r)}")
    if len(r):
        print("  by protocol: " + ", ".join(f"{k} {v}" for k, v in r.protocol.value_counts().items()))
        print("  tiers: " + ", ".join(f"{k} {v}" for k, v in r.tier.value_counts().items()))
    flipped = r[r.flipped]
    for _, x in flipped.iterrows():
        print(f"    FLIPPED {x.src}:{x.sport} -> {x.dst}:{x.dport} {x.protocol} tier {x.tier}")
    print(f"  flipped: {len(flipped)}  -> K-5 {'PASS' if flipped.empty else 'FAIL'} "
          "(also needs late packets 0 AND resumed_after_age > 0 in the live_detect summary; "
          "resumed_after_age 0 -> NOT EXERCISED, repeat)")
