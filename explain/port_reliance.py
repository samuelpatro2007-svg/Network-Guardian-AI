"""
Phase 16 - does the detector rely on destination_port? Permutation test, no retraining.

Rule (set by Samuel BEFORE running): shuffle destination_port across the validation
rows (5 seeds), keep every other feature, re-score with the DEPLOYED detector at the
deployed threshold. "Relies heavily" if missed attacks rise by > 50% (mean of the
5 seeds vs the unshuffled baseline). Report either way.

Data: validation part of train (10%, stratify=attack_family, rs=42, as train_detection;
from anomaly/eval_sets). CAVEAT: the deployed RF was retrained on fit + validation,
so these rows are IN-SAMPLE for it (baseline misses are optimistic); the test still
measures how much this model's decisions depend on the port. Test set untouched.

Usage:  python -m explain.port_reliance      (writes docs/port_reliance.md)
"""

import json

import joblib
import numpy as np

from anomaly.eval_sets import load_sets, load_train
from data_processing.data_loader import PROJECT_ROOT
from models.features import model_features

SEEDS = [0, 1, 2, 3, 4]
HEAVY = 0.50
OUT = PROJECT_ROOT / "docs" / "port_reliance.md"


def score(rf, X, y, thr):
    p = rf.predict_proba(X)[:, 1]
    flag = p >= thr
    return int((~flag & (y == 1)).sum()), int((flag & (y == 0)).sum()), flag


if __name__ == "__main__":
    rf = joblib.load(PROJECT_ROOT / "models" / "detection_rf.joblib")
    rf.n_jobs = -1
    thr = json.loads((PROJECT_ROOT / "models" / "detection_rf.json").read_text())["threshold"]
    train, sets = load_train(), load_sets()
    val = train[(sets.part == "val").to_numpy()].reset_index(drop=True)
    X, y, fam = val[model_features()].copy(), val["is_attack"].to_numpy(), val["attack_family"].astype(str)
    base_miss, base_fa, base_flag = score(rf, X, y, thr)
    print(f"validation rows {len(val):,} (attacks {int(y.sum()):,}); threshold {thr}")
    print(f"baseline: missed {base_miss}, false alarms {base_fa}")
    runs = []
    for s in SEEDS:
        Xp = X.copy()
        Xp["destination_port"] = np.random.default_rng(s).permutation(Xp["destination_port"].to_numpy())
        miss, fa, flag = score(rf, Xp, y, thr)
        per_fam = {f: int((~flag & (y == 1) & (fam == f).to_numpy()).sum()) for f in sorted(fam[y == 1].unique())}
        runs.append((s, miss, fa, per_fam))
        print(f"seed {s}: missed {miss}, false alarms {fa}")
    mean_miss = np.mean([r[1] for r in runs])
    mean_fa = np.mean([r[2] for r in runs])
    rise = (mean_miss - base_miss) / max(base_miss, 1)
    verdict = "RELIES HEAVILY" if rise > HEAVY else "does NOT rely heavily"
    base_fam = {f: int((~base_flag & (y == 1) & (fam == f).to_numpy()).sum()) for f in sorted(fam[y == 1].unique())}
    mean_fam = {f: np.mean([r[3][f] for r in runs]) for f in base_fam}
    lines = [
        "# destination_port reliance (permutation test, Phase 16)", "",
        "Rule set before running: shuffle `destination_port` across validation rows (5 seeds), re-score with the "
        f"deployed detector at threshold {thr}; **relies heavily if missed attacks rise by > 50%** (mean of seeds).", "",
        f"Validation rows: {len(val):,} ({int(y.sum()):,} attacks). Caveat: the deployed RF was trained on fit + "
        "validation, so these rows are in-sample (optimistic baseline). Test set untouched.", "",
        "| | missed attacks | false alarms |", "|---|---:|---:|",
        f"| baseline | {base_miss} | {base_fa} |",
        *[f"| seed {s} | {m} | {fa} |" for s, m, fa, _ in runs],
        f"| **mean of 5 seeds** | **{mean_miss:.1f}** | **{mean_fa:.1f}** |", "",
        f"Missed-attack change: {base_miss} -> {mean_miss:.1f} ({100 * rise:+.0f}%). "
        f"False-alarm change: {base_fa} -> {mean_fa:.1f} ({100 * (mean_fa - base_fa) / max(base_fa, 1):+.0f}%).", "",
        f"**Reading: the detector {verdict} on destination_port** (threshold for 'heavily': +50% missed).", "",
        "Missed attacks by family (baseline -> mean of seeds):", "",
        "| family | baseline | shuffled (mean) |", "|---|---:|---:|",
        *[f"| {f} | {base_fam[f]} | {mean_fam[f]:.1f} |" for f in base_fam],
    ]
    OUT.write_text("\n".join(lines) + "\n")
    print(f"mean missed {mean_miss:.1f} ({100 * rise:+.0f}%), mean false alarms {mean_fa:.1f} -> {verdict}")
    print(f"written {OUT.relative_to(PROJECT_ROOT)}")
