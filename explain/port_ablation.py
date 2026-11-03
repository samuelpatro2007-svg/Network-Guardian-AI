"""
Phase 16 - destination_port: fit-only permutation (2b) and ablation (2c). REPORT ONLY:
the deployed detector is not changed.

Fit-RF = train_detection.train_random_forest on the FIT part only (as Phase 9's
eval_sets; sanity: must reproduce Phase 9's 124 false alarms / 29 missed at 0.3 on
validation). Validation rows are then truly held out.

2b (same rule as step 2): shuffle destination_port across validation rows, 5 seeds;
   "relies heavily" if missed attacks rise > 50% (mean of seeds) vs the fit-RF baseline.
2c (rule set before running): retrain the RF on the fit part WITHOUT destination_port,
   threshold 0.3 on validation. "Port can be removed" iff missed attacks rise <= 20% AND
   false alarms rise <= 20% vs the fit-RF baseline; otherwise "port is needed by this model".

Usage:  python -m explain.port_ablation      (appends to docs/port_reliance.md)
"""

import time

import numpy as np
import pandas as pd

from anomaly.eval_sets import load_train, make_sets
from data_processing.data_loader import PROJECT_ROOT
from models.features import model_features
from models.train_detection import train_random_forest

THR = 0.3
SEEDS = [0, 1, 2, 3, 4]
OUT = PROJECT_ROOT / "docs" / "port_reliance.md"


def evaluate(rf, X, y, fam):
    flag = rf.predict_proba(X)[:, 1] >= THR
    miss = ~flag & (y == 1)
    per = {f: int((miss & (fam == f)).sum()) for f in sorted(set(fam[y == 1]))}
    return int(miss.sum()), int((flag & (y == 0)).sum()), per


def pct(new, old):
    return 100 * (new - old) / max(old, 1)


if __name__ == "__main__":
    train = load_train()
    fit_idx, val_idx, _, _ = make_sets(train)
    feats = model_features()
    y = train["is_attack"].to_numpy()
    fam = train["attack_family"].astype(str).to_numpy()
    Xf, yf = train[feats].iloc[fit_idx], y[fit_idx]
    Xv, yv, fv = train[feats].iloc[val_idx].reset_index(drop=True), y[val_idx], fam[val_idx]

    t = time.time()
    rf = train_random_forest(Xf, yf)
    print(f"fit-RF trained in {time.time() - t:.0f} s")
    b_miss, b_fa, b_fam = evaluate(rf, Xv, yv, fv)
    sanity = (b_fa, b_miss) == (124, 29)
    print(f"fit-RF baseline: missed {b_miss}, false alarms {b_fa}  (Phase 9: 29 / 124 -> "
          f"{'reproduced' if sanity else 'NOT reproduced'})")

    perm = []
    for s in SEEDS:
        Xp = Xv.copy()
        Xp["destination_port"] = np.random.default_rng(s).permutation(Xp["destination_port"].to_numpy())
        perm.append(evaluate(rf, Xp, yv, fv))
        print(f"  2b seed {s}: missed {perm[-1][0]}, false alarms {perm[-1][1]}")
    p_miss, p_fa = np.mean([p[0] for p in perm]), np.mean([p[1] for p in perm])
    p_fam = {f: np.mean([p[2][f] for p in perm]) for f in b_fam}
    v2b = "RELIES HEAVILY" if pct(p_miss, b_miss) > 50 else "does NOT rely heavily"

    no_port = [c for c in feats if c != "destination_port"]
    t = time.time()
    rf2 = train_random_forest(Xf[no_port], yf)
    print(f"no-port RF trained in {time.time() - t:.0f} s")
    a_miss, a_fa, a_fam = evaluate(rf2, Xv[no_port], yv, fv)
    removable = pct(a_miss, b_miss) <= 20 and pct(a_fa, b_fa) <= 20
    v2c = "PORT CAN BE REMOVED" if removable else "PORT IS NEEDED BY THIS MODEL"
    print(f"2c no-port RF: missed {a_miss} ({pct(a_miss, b_miss):+.0f}%), false alarms {a_fa} "
          f"({pct(a_fa, b_fa):+.0f}%) -> {v2c}")
    print(f"2b fit-RF permutation: missed {p_miss:.1f} ({pct(p_miss, b_miss):+.0f}%), false alarms "
          f"{p_fa:.1f} ({pct(p_fa, b_fa):+.0f}%) -> {v2b}")

    lines = [
        "", "## 2b. Permutation with the fit-only RF (held-out validation)", "",
        "Same rule as above (relies heavily if missed attacks rise > 50%, mean of 5 seeds). The fit-RF was trained "
        f"on the fit part only, so validation is held out. Sanity: baseline {b_miss} missed / {b_fa} false alarms "
        f"({'reproduces' if sanity else 'does NOT reproduce'} Phase 9's 29 / 124).", "",
        "| | missed attacks | false alarms |", "|---|---:|---:|",
        f"| fit-RF baseline | {b_miss} | {b_fa} |",
        *[f"| seed {s} | {p[0]} | {p[1]} |" for s, p in zip(SEEDS, perm)],
        f"| **mean of 5 seeds** | **{p_miss:.1f}** ({pct(p_miss, b_miss):+.0f}%) | **{p_fa:.1f}** ({pct(p_fa, b_fa):+.0f}%) |", "",
        f"**Reading: the fit-RF {v2b} on destination_port.**", "",
        "## 2c. Ablation: RF retrained WITHOUT destination_port (fit part, 52 features)", "",
        "Rule set before running: port can be removed iff missed attacks rise <= 20% AND false alarms rise <= 20% "
        "vs the fit-RF baseline (threshold 0.3, validation). Report only - the deployed model is unchanged.", "",
        "| | missed attacks | false alarms |", "|---|---:|---:|",
        f"| fit-RF (53 features) | {b_miss} | {b_fa} |",
        f"| fit-RF without destination_port (52) | {a_miss} ({pct(a_miss, b_miss):+.0f}%) | {a_fa} ({pct(a_fa, b_fa):+.0f}%) |", "",
        f"**Reading: {v2c}.**", "",
        "Missed attacks by family:", "",
        "| family | fit-RF | port shuffled (mean) | without port |", "|---|---:|---:|---:|",
        *[f"| {f} | {b_fam[f]} | {p_fam[f]:.1f} | {a_fam[f]} |" for f in b_fam], "",
        "Note: shuffling breaks the port's link to the other features (unrealistic flows); the ablation instead "
        "lets the forest re-learn without the port, so it measures whether the port is NEEDED, not just USED.",
    ]
    text = OUT.read_text().split("\n## 2b.")[0].rstrip("\n") + "\n" + "\n".join(lines) + "\n"
    OUT.write_text(text)
    print(f"appended to {OUT.relative_to(PROJECT_ROOT)}")
