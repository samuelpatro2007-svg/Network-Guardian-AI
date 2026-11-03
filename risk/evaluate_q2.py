"""
Phase 10 Q2 step 3 - apply the pre-set rules to run 4 + the two scans.

Rules (docs/DECISION_RECORD.md, agreed 2026-10-12 before any scan; D1/D2 already applied):
  Main metric: own flows excl. shutdown, alerts / scored, exact (Clopper-Pearson)
  95% CI as for run 3. Run 4 is normal browsing -> every alert = false alarm.
  G1: a low-tier alert is SHOWN only if the same remote has >= 2 alerts within
      5 min (another alert with |dt| <= 300 s); urgent always shown.
      Pass: hides >= 75% of run 4's own low-tier false alarms AND the scan
      incident stays visible. If run 4 has < 4 own low-tier false alarms:
      counts only, INCONCLUSIVE.
  Incident = alerts of one remote, starting at its first alert and lasting
  5 min (the next alert after that starts a new incident). Alert time =
  end_time (last packet of the flow).

TCP alert check (hypothesis set before running: an abandoned connection - few
packets, long idle, no FIN - resembling slow DoS). Reference = training rows
with the SAME fwd/bwd packet split. SUPPORTED only if all three hold:
  a. no FIN and <= 3 packets
  b. at least one idle / IAT / duration feature outside BENIGN 1st-99th pct
  c. among its 20 nearest training rows, >= 1 attack row and >= 50% of the
     attack rows are DoS slowloris / DoS Slowhttptest
(a and b were visible in the CSV row before the rule was written; c is the test.)

Usage:  python -m risk.evaluate_q2
"""

import numpy as np
import pandas as pd
from scipy.stats import beta
from sklearn.neighbors import NearestNeighbors

from data_processing.data_loader import PROCESSED_DIR, PROJECT_ROOT
from inference.check_live_vs_training import to_raw
from inference.preprocess import Preprocessor
from models.features import model_features

LIVE_DIR = PROJECT_ROOT / "data" / "live"
RUN4_CSV = LIVE_DIR / "live_20261012_224746.csv"       # en0, scope own, 900 s
SCAN_OFF_CSV = LIVE_DIR / "live_20261012_215023.csv"   # Part 3, stealth OFF
SCAN_ON_CSV = LIVE_DIR / "live_20261012_223403.csv"    # Part 4, stealth ON
from risk.known import known

RUN4_MY_IP = known("run4_my_ip")                         # private known answers (data/live)
BRIDGE_MY_IP = "192.168.128.1"
SCANNER_IP = "192.168.128.2"

WINDOW = pd.Timedelta(minutes=5)
G1_HIDE = 0.75
G1_MIN_FA = 4
K = 20
SLOW_DOS = {"DoS slowloris", "DoS Slowhttptest"}
TIME_PREFIXES = ("idle_", "flow_iat_", "fwd_iat_", "bwd_iat_", "flow_duration")


def load_alerts(path, my_ip):
    d = pd.read_csv(path)
    d["time"] = pd.to_datetime(d.end_time)
    d["remote"] = d.dst.where(d.src == my_ip, d.src)
    return d


def exact_ci(k, n):
    lo = beta.ppf(0.025, k, n - k + 1) if k > 0 else 0.0
    hi = beta.ppf(0.975, k + 1, n - k) if k < n else 1.0
    return lo, hi


def g1_shown(alerts):
    """Boolean Series: is each alert shown under G1?"""
    shown = pd.Series(False, index=alerts.index)
    for _, g in alerts.groupby("remote"):
        for i, r in g.iterrows():
            others = (g.time - r.time).abs()[g.index != i]
            shown[i] = r.tier == "urgent" or (others <= WINDOW).any()
    return shown


def incidents(alerts):
    """List of (remote, first time, n alerts, n shown) - 5-min windows per remote."""
    out = []
    for remote, g in alerts.sort_values("time").groupby("remote"):
        start, rows = None, []
        for _, r in g.iterrows():
            if start is None or r.time - start > WINDOW:
                if rows:
                    out.append((remote, start, len(rows), sum(rows)))
                start, rows = r.time, []
            rows.append(bool(r.shown))
        out.append((remote, start, len(rows), sum(rows)))
    return out


def main_metric(d):
    print("[1] Run 4 main metric (own, excl. shutdown; all alerts = false alarms)")
    ex = d[d.end_reason != "shutdown"]
    k, n = int((ex.tier != "none").sum()), len(ex)
    lo, hi = exact_ci(k, n)
    print(f"  {k} / {n:,} = {100 * k / n:.3f}%   exact 95% CI {100 * lo:.2f}% - {100 * hi:.2f}%")
    band = "go on" if k / n <= 0.001 else "inspect" if k / n <= 0.01 else "debug skew"
    print(f"  band: {band} (<= 0.1% go on, 0.1-1% inspect, > 1% skew)")
    a = (d.tier != "none")
    print(f"  overall incl. shutdown: {a.sum()} / {len(d):,} = {100 * a.mean():.3f}%")
    for label, part in (("all", d), ("excl. shutdown", ex)):
        tcp = part[part.protocol == "TCP"]
        print(f"  own TCP ({label}): {(tcp.tier != 'none').sum()} / {len(tcp):,}")
    print("  every alert:")
    for _, r in d[a].iterrows():
        print(f"    {r.tier:<7}p={r.p_attack:.2f} {r.family:<9}{r.src}:{r.sport} -> "
              f"{r.dst}:{r.dport} {r.protocol} pkts={r.n_packets} end={r.end_reason}")


def g1(run4, scans):
    print("\n[2] G1 (low shown only if same remote has >= 2 alerts in 5 min; urgent always)")
    a = run4[run4.tier != "none"].copy()
    a["shown"] = g1_shown(a)
    low = a[a.tier == "low"]
    low_ex = low[low.end_reason != "shutdown"]
    hidden = int((~low.shown).sum())
    print(f"  run 4 own low-tier false alarms: {len(low)} (excl. shutdown {len(low_ex)})")
    print(f"  G1 would hide {hidden} / {len(low)}"
          f" ({100 * hidden / max(len(low), 1):.0f}%; pass needs >= {G1_HIDE:.0%})")
    for remote, start, n, shown in incidents(a):
        print(f"    remote {remote:<16}{start:%H:%M:%S}  alerts {n}  shown {shown}")

    visible = []
    for name, (path, my_ip) in scans.items():
        s = load_alerts(path, my_ip)
        s = s[s.tier != "none"].copy()
        s["shown"] = g1_shown(s)
        for remote, start, n, shown in incidents(s):
            urgent = int((s[s.remote == remote].tier == "urgent").sum())
            print(f"  {name}: remote {remote}  {start:%H:%M:%S.%f}  alerts {n} "
                  f"(urgent {urgent})  shown {shown}  -> {'VISIBLE' if shown else 'HIDDEN'}")
            if remote == SCANNER_IP:
                visible.append(shown > 0)

    if len(low) < G1_MIN_FA:
        print(f"  -> G1 verdict: COUNTS ONLY, INCONCLUSIVE ({len(low)} < {G1_MIN_FA} own "
              f"low-tier false alarms; excl. shutdown {len(low_ex)})")
    else:
        ok = hidden / len(low) >= G1_HIDE and all(visible)
        print(f"  -> G1 verdict: {'PASS' if ok else 'FAIL'}")
    print(f"  scan incidents visible: {sum(visible)} / {len(visible)}")


def tcp_alert_check(run4, pre):
    print("\n[3] TCP alert: abandoned connection resembling slow DoS?")
    r = run4[(run4.tier != "none") & (run4.protocol == "TCP")].iloc[0]
    nf, nb = int(r.total_fwd_packets), int(r.total_backward_packets)
    print(f"  {r.src}:{r.sport} -> {r.dst}:{r.dport}  pkts {r.n_packets} ({nf} fwd + {nb} bwd), "
          f"first flags {r.first_flags}, FIN {r.has_fin}, end {r.end_reason}, p {r.p_attack:.2f}")

    feats = model_features()
    t = pd.read_parquet(PROCESSED_DIR / "features" / "train.parquet",
                        columns=feats + ["label", "is_attack"])
    fwd = to_raw(t.total_fwd_packets, pre, "total_fwd_packets").round()
    bwd = to_raw(t.total_backward_packets, pre, "total_backward_packets").round()
    t = t[(fwd == nf) & (bwd == nb)].reset_index(drop=True)
    benign = t[t.is_attack == 0]
    print(f"  training rows with split {nf}+{nb}: {len(t):,} (benign {len(benign):,}, "
          f"attack {len(t) - len(benign):,})")
    att = t[t.is_attack == 1].label.astype(str).value_counts()
    print("    attack labels: " + ", ".join(f"{k} {v}" for k, v in att.items()))

    z = pre.transform(r[feats].to_dict()).iloc[0]
    lo, hi = benign[feats].quantile(0.01), benign[feats].quantile(0.99)
    out = [c for c in feats if z[c] < lo[c] or z[c] > hi[c]]
    print(f"\n  features outside BENIGN 1st-99th pct (same split): {len(out)}")
    for c in out:
        ref = to_raw(benign[c], pre, c)
        print(f"    {c:<28} live {r[c]:>14,.1f}   benign 1/50/99% "
              f"{np.percentile(ref, 1):,.1f} / {np.percentile(ref, 50):,.1f} / "
              f"{np.percentile(ref, 99):,.1f}")

    nn = NearestNeighbors(n_neighbors=K, algorithm="brute").fit(t[feats].to_numpy())
    dist, idx = nn.kneighbors(z[feats].to_numpy().reshape(1, -1))
    labels = t.label.astype(str).iloc[idx[0]]
    print(f"\n  {K} nearest training rows (same split), mean distance {dist.mean():.3f}:")
    print("    " + ", ".join(f"{k} {v}" for k, v in labels.value_counts().items()))

    attack = labels[labels != "BENIGN"]
    a = r.n_packets <= 3 and not r.has_fin
    b = any(c.startswith(TIME_PREFIXES) for c in out)
    c = len(attack) >= 1 and attack.isin(SLOW_DOS).mean() >= 0.5
    print(f"\n  a. no FIN, <= 3 packets: {a}")
    print(f"  b. idle/IAT/duration feature out of benign range: {b}")
    print(f"  c. >= 50% of attack neighbours slow DoS: {c} "
          f"({attack.isin(SLOW_DOS).sum()} of {len(attack)} attack neighbours)")
    print(f"  -> hypothesis {'SUPPORTED' if a and b and c else 'NOT SUPPORTED'}")


if __name__ == "__main__":
    pre = Preprocessor()
    run4 = load_alerts(RUN4_CSV, RUN4_MY_IP)
    print(f"Run 4: {RUN4_CSV.name}, {len(run4):,} scored own flows\n")
    main_metric(run4)
    g1(run4, {"Part 3 (stealth OFF)": (SCAN_OFF_CSV, BRIDGE_MY_IP),
              "Part 4 (stealth ON)": (SCAN_ON_CSV, BRIDGE_MY_IP)})
    tcp_alert_check(run4, pre)
