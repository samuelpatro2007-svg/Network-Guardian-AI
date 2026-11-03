"""
Phase 9 step 9a.1 - evaluation sets and the fit-RF baseline.

  fit / val  : the split train_detection.py uses (test_size=0.1,
               stratify=attack_family, random_state=42)
  calib/eval : benign validation rows split in half (random_state=42);
               calib sets the anomaly threshold, eval measures false alarms
  fit-RF     : train_detection.train_random_forest on the FIT part only
               (the deployed RF also saw validation, so its misses there
               would be misses on its own training data)

Saves data/processed/anomaly/eval_sets.parquet: one row per train.parquet
row with its part, benign half, and the fit-RF probability (val rows only).
The test set is not touched.
"""

import time

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from data_processing.data_loader import PROCESSED_DIR
from models.features import model_features
from models.train_detection import (DETECTION_THRESHOLD, TARGET,
                                    threshold_sweep, train_random_forest)

TRAIN_PATH = PROCESSED_DIR / "features" / "train.parquet"
SETS_PATH = PROCESSED_DIR / "anomaly" / "eval_sets.parquet"
RANDOM_STATE = 42


def load_train():
    return pd.read_parquet(TRAIN_PATH, columns=model_features() + ["attack_family", TARGET])


def make_sets(train):
    """Same rows as train_detection.py's split (indices depend only on n, stratify, seed)."""
    idx = np.arange(len(train))
    fit_idx, val_idx = train_test_split(idx, test_size=0.1, stratify=train["attack_family"],
                                        random_state=RANDOM_STATE)
    val_benign = val_idx[train[TARGET].to_numpy()[val_idx] == 0]
    calib_idx, eval_idx = train_test_split(val_benign, test_size=0.5,
                                           random_state=RANDOM_STATE)
    return fit_idx, val_idx, calib_idx, eval_idx


def load_sets():
    """For later steps: the saved split and fit-RF validation probabilities."""
    return pd.read_parquet(SETS_PATH)


if __name__ == "__main__":
    checks = {}
    print("[1] Loading train.parquet...")
    train = load_train()
    fit_idx, val_idx, calib_idx, eval_idx = make_sets(train)
    print(f"  train {len(train):,}   fit {len(fit_idx):,}   val {len(val_idx):,}")
    checks["fit 1,797,664 / val 199,741 (as train_detection)"] = (
        (len(fit_idx), len(val_idx)) == (1_797_664, 199_741))

    print("\n[2] Families (stratification check: val = 10% of each family, +-1 row)")
    fam = train["attack_family"].astype(str).to_numpy()
    print(f"  {'Family':<14}{'Train':>11}{'Fit':>11}{'Val':>9}")
    strat_ok = True
    for f in pd.Series(fam).value_counts().index:
        n, nv = (fam == f).sum(), (fam[val_idx] == f).sum()
        strat_ok &= abs(nv - 0.1 * n) <= 1
        print(f"  {f:<14}{n:>11,}{n - nv:>11,}{nv:>9,}")
    checks["every family's val share = 10% (+-1 row)"] = bool(strat_ok)

    val_benign = set(val_idx[train[TARGET].to_numpy()[val_idx] == 0])
    print(f"\n  benign val {len(val_benign):,} -> calib {len(calib_idx):,}, eval {len(eval_idx):,}")
    checks["calib and eval disjoint, together = benign val"] = (
        not set(calib_idx) & set(eval_idx) and set(calib_idx) | set(eval_idx) == val_benign)
    print(f"  R1 budget 0.05% of eval = {0.0005 * len(eval_idx):.0f} extra false alarms")

    print("\n[3] Training the fit-RF on the fit part only...")
    X, y = train[model_features()], train[TARGET]
    start = time.time()
    rf = train_random_forest(X.iloc[fit_idx], y.iloc[fit_idx])
    print(f"  trained in {time.time() - start:.0f} s")
    threshold_sweep(rf, X.iloc[val_idx], y.iloc[val_idx], train["attack_family"].iloc[val_idx])

    proba = rf.predict_proba(X.iloc[val_idx])[:, 1]
    flagged = proba >= DETECTION_THRESHOLD
    yv, fv = y.to_numpy()[val_idx], fam[val_idx]
    print(f"\n  At threshold {DETECTION_THRESHOLD}: false alarms {int((flagged & (yv == 0)).sum())}, "
          f"missed {int((~flagged & (yv == 1)).sum())}")
    print(f"  {'Family':<14}{'Val rows':>9}{'Missed':>8}")
    for f in pd.Series(fv[yv == 1]).value_counts().index:
        m = fv == f
        print(f"  {f:<14}{m.sum():>9,}{int((~flagged & m).sum()):>8}")

    print("\n[4] Saving evaluation sets...")
    sets = pd.DataFrame({"part": "fit", "benign_half": "", "fit_rf_proba": np.nan},
                        index=pd.RangeIndex(len(train), name="train_row"))
    sets.iloc[val_idx, sets.columns.get_loc("part")] = "val"
    sets.iloc[calib_idx, sets.columns.get_loc("benign_half")] = "calib"
    sets.iloc[eval_idx, sets.columns.get_loc("benign_half")] = "eval"
    sets.iloc[val_idx, sets.columns.get_loc("fit_rf_proba")] = proba
    SETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    sets.to_parquet(SETS_PATH)
    back = load_sets()
    checks["saved file reloads: rows, val probabilities intact"] = (
        len(back) == len(train) and (back.part == "val").sum() == len(val_idx)
        and np.array_equal(back.fit_rf_proba.to_numpy()[val_idx], proba))

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
