"""
Phase 9 step 9a.2 - Isolation Forest on benign traffic; rules R1 and R2.

  fit       : IsolationForest(n_estimators=200, max_samples=256, random_state=42)
              on FIT-part BENIGN rows only (53 scaled features); no tuning
  anomaly   : -score_samples (higher = more anomalous)
  threshold : on the CALIB half, among benign rows the fit-RF does NOT flag,
              the (1 - CALIB_TARGET) quantile -> ~29 extra alarms of 82,869
  R1        : extra false alarms on the EVAL half (IF yes, fit-RF no)
              <= 0.05% (41 rows)
  R2        : of the 29 val attacks the fit-RF misses, how many the IF flags
              (counts by family; supporting evidence only)

Saves models/anomaly_if.joblib + anomaly_if.json (threshold, settings, results).
"""

import json
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from anomaly.eval_sets import load_sets, load_train
from data_processing.data_loader import PROJECT_ROOT
from models.features import model_features
from models.train_detection import DETECTION_THRESHOLD, TARGET

MODEL_PATH = PROJECT_ROOT / "models" / "anomaly_if.joblib"
META_PATH = PROJECT_ROOT / "models" / "anomaly_if.json"
BUDGET = 0.0005          # R1: extra false alarms on eval
CALIB_TARGET = 0.00035   # 29 + 2*sqrt(29) ~ 40 <= 41: keeps R1 from being a coin flip
PARAMS = dict(n_estimators=200, max_samples=256, random_state=42, n_jobs=-1)


def anomaly_score(model, X):
    return -model.score_samples(X)


if __name__ == "__main__":
    checks = {}
    print("[1] Loading train + evaluation sets...")
    train, sets = load_train(), load_sets()
    X = train[model_features()]
    y = train[TARGET].to_numpy()
    fam = train["attack_family"].astype(str).to_numpy()
    part, half = sets.part.to_numpy(), sets.benign_half.to_numpy()
    rf_flag = sets.fit_rf_proba.to_numpy() >= DETECTION_THRESHOLD     # NaN (fit rows) -> False

    fit_benign = (part == "fit") & (y == 0)
    print(f"  IF training rows (fit part, BENIGN): {fit_benign.sum():,}")
    checks["IF trains on fit-part BENIGN only (1,491,648 rows)"] = fit_benign.sum() == 1_491_648

    print("\n[2] Fitting Isolation Forest...")
    start = time.time()
    model = IsolationForest(**PARAMS).fit(X[fit_benign])
    print(f"  fitted in {time.time() - start:.1f} s")

    val = part == "val"
    score = np.full(len(train), np.nan)
    score[val] = anomaly_score(model, X[val])

    print("\n[3] Threshold on the CALIB half (benign rows the fit-RF does not flag)")
    calib = half == "calib"
    calib_pool = calib & ~rf_flag
    threshold = float(np.quantile(score[calib_pool], 1 - CALIB_TARGET))
    if_flag = score > threshold                                          # NaN -> False
    calib_extra = int((calib_pool & if_flag).sum())
    print(f"  pool {calib_pool.sum():,} (calib {calib.sum():,} minus {int((calib & rf_flag).sum())} "
          f"RF-flagged)   threshold {threshold:.4f}   extra alarms on calib: {calib_extra}")
    checks["calib extra alarms ~ 0.035% of pool (by construction)"] = (
        abs(calib_extra - CALIB_TARGET * calib_pool.sum()) <= 2)

    print("\n[4] R1 - false alarms on the EVAL half")
    ev = half == "eval"
    rf_fa, if_extra = int((ev & rf_flag).sum()), int((ev & if_flag & ~rf_flag).sum())
    budget_rows = BUDGET * ev.sum()
    print(f"  eval rows {ev.sum():,}: fit-RF false alarms {rf_fa}, IF EXTRA false alarms {if_extra} "
          f"({100 * if_extra / ev.sum():.3f}%), budget {budget_rows:.0f}")
    print(f"  combined RF + IF: {rf_fa + if_extra} ({100 * (rf_fa + if_extra) / ev.sum():.3f}%)")
    r1 = if_extra <= budget_rows
    print(f"  -> R1 {'PASS' if r1 else 'FAIL'}")

    print("\n[5] R2 - val attacks missed by the fit-RF (supporting evidence, counts)")
    missed = val & (y == 1) & ~rf_flag
    print(f"  {'Family':<14}{'Missed by RF':>13}{'Caught by IF':>14}")
    for f in pd.Series(fam[missed]).value_counts().index:
        m = missed & (fam == f)
        print(f"  {f:<14}{m.sum():>13}{int((m & if_flag).sum()):>14}")
    print(f"  {'total':<14}{missed.sum():>13}{int((missed & if_flag).sum()):>14}")
    checks["R2 pool = the 29 attacks missed in 9a.1"] = missed.sum() == 29

    print("\n[6] Info - IF flag rate on ALL val attacks by family (what the IF sees at all)")
    for f in [f for f in pd.Series(fam[val & (y == 1)]).value_counts().index]:
        m = val & (fam == f)
        print(f"  {f:<14}{m.sum():>8,} rows  IF flags {100 * if_flag[m].mean():6.2f}%")

    joblib.dump(model, MODEL_PATH)
    meta = {"params": {k: v for k, v in PARAMS.items() if k != "n_jobs"},
            "trained_on": "fit-part BENIGN rows of train.parquet (53 scaled features)",
            "score": "-score_samples (higher = more anomalous)", "threshold": threshold,
            "calib_target": CALIB_TARGET, "budget": BUDGET,
            "r1": {"eval_rows": int(ev.sum()), "if_extra_false_alarms": if_extra,
                   "rf_false_alarms": rf_fa, "pass": bool(r1)},
            "r2": {"rf_missed": int(missed.sum()), "if_caught": int((missed & if_flag).sum())}}
    META_PATH.write_text(json.dumps(meta, indent=2))
    checks["model + metadata saved"] = MODEL_PATH.exists() and META_PATH.exists()

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
