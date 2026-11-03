"""
Phase 9 sensitivity analysis - INFORMATION ONLY, does not change the 9a decision.
For the report and as a starting point for Phase 10.

For the IF and the AE, at extra-false-alarm budgets 0.05%, 0.1%, 0.5%, 1%:
  threshold = (1 - budget) quantile of the score on the CALIB half's benign rows
              that the fit-RF does not flag (same pool as 9a)
  measured  = extra false alarms on the EVAL half (score > threshold, fit-RF no)
  reported  = share of each family's TRAIN rows flagged; Infiltration as a count;
              how many of the 29 fit-RF validation misses are flagged
Difference from 9a: thresholds are calibrated AT the budget (no safety margin),
because nothing passes or fails here. So the 0.05% row is slightly looser than
9a's (calibrated at 0.035%).
"""

import joblib
import numpy as np
import pandas as pd

from anomaly.autoencoder import MODEL_PATH as AE_PATH
from anomaly.autoencoder import recon_error
from anomaly.eval_sets import load_sets, load_train
from anomaly.isolation_forest import MODEL_PATH as IF_PATH
from anomaly.isolation_forest import anomaly_score as if_score
from models.features import model_features
from models.train_detection import DETECTION_THRESHOLD, TARGET

BUDGETS = (0.0005, 0.001, 0.005, 0.01)
FAMILIES = ["DoS", "DDoS", "PortScan", "Brute Force", "Web Attack", "Bot"]

if __name__ == "__main__":
    train, sets = load_train(), load_sets()
    X = train[model_features()]
    y = train[TARGET].to_numpy()
    fam = train["attack_family"].astype(str).to_numpy()
    part, half = sets.part.to_numpy(), sets.benign_half.to_numpy()
    rf_flag = sets.fit_rf_proba.to_numpy() >= DETECTION_THRESHOLD
    rows = (part == "val") | (fam != "BENIGN")
    calib_pool = (half == "calib") & ~rf_flag
    ev = half == "eval"
    missed = (part == "val") & (y == 1) & ~rf_flag
    infil = fam == "Infiltration"

    scorers = {"Isolation Forest": lambda Z: if_score(joblib.load(IF_PATH), Z),
               "Autoencoder": lambda Z: recon_error(joblib.load(AE_PATH), Z)}
    print("SENSITIVITY ANALYSIS (information only - does not change the 9a decision)")
    for name, fn in scorers.items():
        score = np.full(len(train), np.nan)
        score[rows] = fn(X[rows])
        print(f"\n{name}: share of each family's TRAIN rows flagged")
        head = "".join(f"{f[:10]:>11}" for f in FAMILIES)
        print(f"  {'budget':>7}{'eval FA':>9}{head}{'Infiltr.':>10}{'RF misses':>11}")
        for b in BUDGETS:
            flag = score > np.quantile(score[calib_pool], 1 - b)
            eval_fa = (ev & flag & ~rf_flag).sum() / ev.sum()
            shares = "".join(f"{100 * flag[fam == f].mean():>10.2f}%" for f in FAMILIES)
            print(f"  {100 * b:>6.2f}%{100 * eval_fa:>8.3f}%{shares}"
                  f"{int(flag[infil].sum()):>6} / {infil.sum()}"
                  f"{int(flag[missed].sum()):>6} / {missed.sum()}")
