"""
Known-answer checks of CICFlowMeter conventions on the TRAINING data.

Source reading (FlowGenerator.java / BasicFlow.java, commit eaa853d, 2018-02-13)
suggested several conventions; each is tested here against train.parquet
before our feature code is changed. Rule for every check: a convention is
decided when it matches >= 99% of the test rows (within 0.1%).

  1 fwd stats once:  fwd_packet_length_mean == total_length_of_fwd / total_fwd
                     (rows with >= 2 fwd packets and fwd min != max)
  2 fwd total once:  1+1 rows (a > 0): total_length_of_fwd == a, not 2a
  3 bwd stats once:  as 1 for bwd
  4 act_data_pkt_fwd excludes the first packet (H): 1-fwd-packet rows with
                     payload >= 1 -> 0 (excluded) or 1 (counted)
  5 final active period: flows with >= 2 packets, duration > 0, no gap > 5 s
                     -> active_mean 0 (never added) or ~ flow_duration (added)
  6 packet_length_variance == packet_length_std ** 2

Not testable on aggregates (rests on the source): G Init_Win_bytes_backward is
overwritten by every backward packet (= LAST backward window).
"""

import joblib
import numpy as np
import pandas as pd

from data_processing.data_loader import PROCESSED_DIR
from inference.preprocess import SCALER_PATH
from models.features import engineered_features

DECIDE = 0.99
REL_TOL = 1e-3


def load_raw(cols):
    """Raw values of train.parquet columns (inverse of scaling + signed log)."""
    sc, eng = joblib.load(SCALER_PATH), engineered_features()
    t = pd.read_parquet(PROCESSED_DIR / "features" / "train.parquet", columns=cols)
    out = {}
    for c in cols:
        i = eng.index(c)
        y = t[c].to_numpy(np.float64) * sc.scale_[i] + sc.mean_[i]
        out[c] = np.sign(y) * np.expm1(np.abs(y))
    return pd.DataFrame(out)


def close(v, f):
    return np.abs(v - f) <= REL_TOL * np.maximum(np.abs(f), 1)


def decide(name, n, shares):
    """shares: {convention: share of rows matching}."""
    print(f"\n{name}  ({n:,} rows)")
    for conv, s in shares.items():
        print(f"  {conv:<34} {s:7.2%}")
    winner = [c for c, s in shares.items() if s >= DECIDE]
    print(f"  -> {'DECIDED: ' + winner[0] if winner else 'UNDECIDED (inspect rows)'}")
    return winner[0] if winner else None


if __name__ == "__main__":
    cols = ["total_fwd_packets", "total_backward_packets",
            "total_length_of_fwd_packets", "total_length_of_bwd_packets",
            "fwd_packet_length_max", "fwd_packet_length_min", "fwd_packet_length_mean",
            "bwd_packet_length_max", "bwd_packet_length_min", "bwd_packet_length_mean",
            "act_data_pkt_fwd", "flow_duration", "flow_iat_max", "active_mean",
            "packet_length_std", "packet_length_variance"]
    r = load_raw(cols)
    nf, nb = r.total_fwd_packets.round(), r.total_backward_packets.round()

    for d, n in (("fwd", nf), ("bwd", nb)):
        prefix = "fwd" if d == "fwd" else "bwd"
        total = "total_length_of_fwd_packets" if d == "fwd" else "total_length_of_bwd_packets"
        m = (n >= 2) & ~close(r[f"{prefix}_packet_length_min"], r[f"{prefix}_packet_length_max"])
        decide(f"[{1 if d == 'fwd' else 3}] {d} stats: mean == total / count (min != max)",
               m.sum(), {"once (mean == total/count)":
                         close(r[f"{prefix}_packet_length_mean"][m], (r[total] / n)[m]).mean()})

    a = r.fwd_packet_length_max.round()
    m = (nf == 1) & (nb == 1) & (a > 0)
    decide("[2] 1+1 rows: total_length_of_fwd vs fwd max", m.sum(),
           {"once (== a)": close(r.total_length_of_fwd_packets[m], a[m]).mean(),
            "doubled (== 2a)": close(r.total_length_of_fwd_packets[m], 2 * a[m]).mean()})

    m = (nf == 1) & (r.fwd_packet_length_max.round() >= 1)
    act = r.act_data_pkt_fwd.round()[m]
    decide("[4] act_data_pkt_fwd, 1 fwd packet with payload >= 1", m.sum(),
           {"first packet excluded (== 0)": (act == 0).mean(),
            "first packet counted (== 1)": (act == 1).mean()})

    m = (nf + nb >= 2) & (r.flow_duration > 0) & (r.flow_iat_max <= 5_000_000)
    x = r[m]
    zero, full = x.active_mean.abs() < 1, close(x.active_mean, x.flow_duration)
    if decide("[5] final active period (no gap > 5 s)", m.sum(),
              {"never added (active_mean == 0)": zero.mean(),
               "added (active_mean ~ duration)": full.mean(),
               "other": (~zero & ~full).mean()}) is None:
        print(x[~zero & ~full][["flow_duration", "flow_iat_max", "active_mean"]]
              .head(8).round(0).to_string())

    decide("[6] packet_length_variance == std^2", len(r),
           {"variance == std^2": close(r.packet_length_variance, r.packet_length_std ** 2).mean()})
