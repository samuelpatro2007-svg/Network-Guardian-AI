"""
Phase 8 Step 8 - why are live 2-packet flows alerted? Skew, shift, or label noise?

Live: 2-packet flows of a live CSV, excluding 'shutdown'. Groups:
  genuine probe = inbound TCP SYN answered by RST (reported separately)
  false alarm   = every other alerted flow
  quiet         = 2-packet flows that were not alerted (contrast)
Training: 2-packet rows of train.parquet (the deployed models were retrained
on all of it). Packet counts recovered by inverting the scaling. Each live flow
is compared with training rows of the SAME fwd/bwd split. Signed log + scaling
is monotonic, so percentile ranks are the same in scaled and raw units.

Rules (set before running):
  1. Percentile: a feature is OUT OF RANGE if > 50% of false alarms fall outside
     the 1st-99th percentile of training BENIGN rows with the same split.
  2. Neighbours: 20 nearest training 2-packet rows (53 scaled features).
     close = mean 20-NN distance <= 99th pct of the same for training BENIGN
     2-packet rows (self excluded).
       LABEL NOISE         close and >= 30% attack neighbours (30% = threshold)
       OUT OF DISTRIBUTION not close
       UNEXPLAINED         close and < 30% attack neighbours
  3. A cause is DOMINANT if it covers >= 50% of false alarms (also reported
     per distinct feature vector).

Usage:  python -m inference.check_live_vs_training [live_csv]
"""

import sys

import numpy as np
import pandas as pd
from sklearn.neighbors import NearestNeighbors

from data_processing.data_loader import PROCESSED_DIR, PROJECT_ROOT
from inference.preprocess import Preprocessor
from models.features import model_features

K = 20
ATTACK_SHARE = 0.30
REF_SAMPLE = 2000
RANDOM_STATE = 42
LIVE_DIR = PROJECT_ROOT / "data" / "live"


def to_raw(z, pre, col):
    """Invert scaling + signed log for one column (for display and counts)."""
    i = pre.columns.index(col)
    y = np.asarray(z, dtype=np.float64) * pre.scale[i] + pre.mean[i]
    return np.sign(y) * np.expm1(np.abs(y))


def load_live(path, pre):
    d = pd.read_csv(path)
    d = d[(d.n_packets == 2) & (d.end_reason != "shutdown")].reset_index(drop=True)
    alerted = d.tier != "none"
    probe = (alerted & (d.protocol == "TCP") & (d.first_flags == "S")
             & (d.end_reason == "RST"))
    d["group"] = np.where(probe, "probe", np.where(alerted, "false_alarm", "quiet"))
    d["split"] = [f"{int(a)}+{int(b)}" for a, b in
                  zip(d.total_fwd_packets, d.total_backward_packets)]
    Z = pre.transform(d[model_features()].to_dict("records"))
    return d, Z


def load_train_2pkt(pre):
    cols = model_features() + ["label", "attack_family", "is_attack"]
    t = pd.read_parquet(PROCESSED_DIR / "features" / "train.parquet", columns=cols)
    fwd = to_raw(t.total_fwd_packets, pre, "total_fwd_packets")
    bwd = to_raw(t.total_backward_packets, pre, "total_backward_packets")
    # float32 limits precision for huge counts (> 1,000 packets: error up to 0.25);
    # the 2-packet filter only needs small counts to be exact
    small = (fwd.round() <= 10) & (bwd.round() <= 10)
    err = max(np.abs(fwd - fwd.round())[small].max(),
              np.abs(bwd - bwd.round())[small].max())
    keep = (fwd.round() + bwd.round()) == 2
    t = t[keep].reset_index(drop=True)
    t["split"] = [f"{int(a)}+{int(b)}" for a, b in
                  zip(fwd.round()[keep], bwd.round()[keep])]
    return t, err


def percentile_check(d, Z, t, pre):
    """Per feature: share of each live group outside BENIGN 1st-99th pct (same split)."""
    feats = model_features()
    benign = t[t.is_attack == 0]
    outside = np.zeros((len(d), len(feats)), dtype=bool)
    for split, idx in d.groupby("split").groups.items():
        ref = benign[benign.split == split][feats]
        if len(ref) == 0:
            outside[idx] = True
            continue
        lo, hi = ref.quantile(0.01).to_numpy(), ref.quantile(0.99).to_numpy()
        z = Z.loc[idx, feats].to_numpy()
        outside[idx] = (z < lo) | (z > hi)
    return pd.DataFrame(outside, columns=feats)


def neighbour_check(Z_query, t):
    feats = model_features()
    X = t[feats].to_numpy()
    nn = NearestNeighbors(n_neighbors=K + 1, algorithm="brute", n_jobs=-1).fit(X)

    # Reference "close" distance: training BENIGN 2-packet rows, self excluded
    benign_idx = np.flatnonzero(t.is_attack.to_numpy() == 0)
    rng = np.random.default_rng(RANDOM_STATE)
    sample = rng.choice(benign_idx, size=min(REF_SAMPLE, len(benign_idx)), replace=False)
    ref_dist, _ = nn.kneighbors(X[sample])
    close_limit = np.percentile(ref_dist[:, 1:].mean(axis=1), 99)

    dist, idx = nn.kneighbors(Z_query[feats].to_numpy(), n_neighbors=K)
    attack = t.is_attack.to_numpy()[idx]
    family = t.attack_family.astype(str).to_numpy()[idx]
    return dist.mean(axis=1), attack.mean(axis=1), family, close_limit


def verdict(mean_dist, attack_share, close_limit):
    if mean_dist > close_limit:
        return "OUT OF DISTRIBUTION"
    return "LABEL NOISE" if attack_share >= ATTACK_SHARE else "UNEXPLAINED"


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else sorted(LIVE_DIR.glob("live_*.csv"))[-1]
    pre = Preprocessor()

    print(f"[1] Live: {path}")
    d, Z = load_live(path, pre)
    print(d.group.value_counts().to_string())
    print("  splits (fwd, bwd) of false alarms:",
          d[d.group == "false_alarm"].split.value_counts().to_dict())
    for _, r in d[d.group == "probe"].iterrows():
        print(f"  GENUINE PROBE (intent unknown): {r.src}:{r.sport} -> {r.dst}:{r.dport} "
              f"p={r.p_attack:.2f} {r.family}")

    print("\n[2] Training 2-packet rows (train.parquet)...")
    t, err = load_train_2pkt(pre)
    print(f"  max distance from whole numbers (counts <= 10): {err:.1e}")
    g = t.groupby("split").is_attack.agg(["size", "sum"])
    g["attack %"] = 100 * g["sum"] / g["size"]
    print(g.rename(columns={"size": "rows", "sum": "attack rows"}).to_string())

    print("\n[3] Rule 1 - features out of range (> 50% of false alarms outside "
          "BENIGN 1st-99th pct, same split)")
    out = percentile_check(d, Z, t, pre)
    fa, quiet = (d.group == "false_alarm").to_numpy(), (d.group == "quiet").to_numpy()
    share_fa, share_q = out[fa].mean(), out[quiet].mean()
    flagged = share_fa[share_fa > 0.5].sort_values(ascending=False)
    print(f"  {len(flagged)} feature(s) flagged")
    benign = t[t.is_attack == 0]
    for c in flagged.index:
        ref = to_raw(benign[c], pre, c)
        live = to_raw(Z.loc[fa, c], pre, c)
        print(f"  {c:<26} FA outside {share_fa[c]:>4.0%}  quiet outside {share_q[c]:>4.0%}  "
              f"FA median {np.median(live):>14,.1f}  BENIGN 1-99% "
              f"[{np.percentile(ref, 1):,.1f}, {np.percentile(ref, 99):,.1f}] (all splits)")

    print(f"\n[4] Rule 2 - {K} nearest training 2-packet rows")
    query = d.group.isin(["false_alarm", "quiet", "probe"]).to_numpy()
    mean_dist, attack_share, family, close_limit = neighbour_check(Z[query], t)
    d.loc[query, "nn_dist"] = mean_dist
    d.loc[query, "nn_attack"] = attack_share
    d["verdict"] = [verdict(m, a, close_limit) for m, a in zip(d.nn_dist, d.nn_attack)]
    print(f"  close limit (99th pct of BENIGN 20-NN mean distance): {close_limit:.3f}")

    fam_rows = dict(zip(np.flatnonzero(query), family))
    print(f"\n  {'flow':<52}{'p':>5}{'dist':>7}{'attack nb':>11}  top neighbour families / verdict")
    for i, r in d[d.group != "quiet"].iterrows():
        fams = pd.Series(fam_rows[i]).value_counts().head(3)
        top = ", ".join(f"{k} {v}" for k, v in fams.items())
        name = f"{r.src}:{r.sport}->{r.dst}:{r.dport} {r.protocol} {r.end_reason}"
        print(f"  {name:<52}{r.p_attack:>5.2f}{r.nn_dist:>7.2f}{r.nn_attack:>10.0%}  "
              f"{top}  [{r.verdict}]{'  (PROBE)' if r.group == 'probe' else ''}")

    q = d[d.group == "quiet"]
    print(f"\n  quiet flows (contrast, {len(q)}): median attack neighbours "
          f"{q.nn_attack.median():.0%}, share close {(q.nn_dist <= close_limit).mean():.0%}")

    print("\n[5] Rule 3 - dominant cause among false alarms")
    f = d[d.group == "false_alarm"]
    distinct = f.drop_duplicates(subset=model_features())
    for name, part in (("all false alarms", f), ("distinct feature vectors", distinct)):
        counts = part.verdict.value_counts()
        print(f"  {name} ({len(part)}): " +
              ", ".join(f"{k} {v}" for k, v in counts.items()))
        top, n = counts.index[0], counts.iloc[0]
        print(f"    -> {'DOMINANT: ' + top if n >= len(part) / 2 else 'no dominant cause'}")
