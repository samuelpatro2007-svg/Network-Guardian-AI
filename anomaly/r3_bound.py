"""
Phase 9 step 9a.3 - exact upper bound for R3 from the saved Isolation Forest.

R3 added catch = share of a family's TRAIN rows missed by the LOFO-RF AND
flagged by the IF, so it can never exceed the IF's flag rate on that family.
The IF is benign-only and identical in every LOFO run, so this bound is exact.

Rule (set before running): if every family with >= 30 rows has an IF flag rate
< 20%, R3 fails by this bound (no LOFO retraining). Families >= 20% would get
the real LOFO test. Infiltration (29 rows): count only, too small to decide on.
Info only: ROC AUC of the IF score, each family vs the benign EVAL half.
"""

import json

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from anomaly.eval_sets import load_sets, load_train
from anomaly.isolation_forest import META_PATH, MODEL_PATH, anomaly_score
from models.features import model_features

R3_POINTS = 0.20
MIN_ROWS = 30

if __name__ == "__main__":
    train, sets = load_train(), load_sets()
    model, threshold = joblib.load(MODEL_PATH), json.loads(META_PATH.read_text())["threshold"]
    fam = train["attack_family"].astype(str).to_numpy()
    attack = fam != "BENIGN"
    eval_benign = (sets.benign_half == "eval").to_numpy()

    print("Scoring all attack rows + benign eval half...")
    rows = attack | eval_benign
    score = np.full(len(train), np.nan)
    score[rows] = anomaly_score(model, train.loc[rows, model_features()])
    flag = score > threshold

    print(f"\n{'Family':<14}{'Train rows':>11}{'IF flags':>10}{'Rate':>9}{'AUC (info)':>12}  R3 bound")
    needs_lofo, decidable = [], 0
    for f in pd.Series(fam[attack]).value_counts().index:
        m = fam == f
        rate = flag[m].mean()
        y = np.r_[np.ones(m.sum()), np.zeros(eval_benign.sum())]
        auc = roc_auc_score(y, np.r_[score[m], score[eval_benign]])
        if m.sum() < MIN_ROWS:
            verdict = "too small to decide on (count only)"
        elif rate >= R3_POINTS:
            verdict = "bound >= 20% -> needs real LOFO test"
            needs_lofo.append(f)
        else:
            verdict = "< 20% -> cannot pass R3"
        decidable += m.sum() >= MIN_ROWS
        print(f"{f:<14}{m.sum():>11,}{int(flag[m].sum()):>10,}{100 * rate:>8.2f}%{auc:>12.3f}  {verdict}")

    print(f"\nFamilies with >= {MIN_ROWS} rows: {decidable}; needing a real LOFO test: {needs_lofo or 'none'}")
    print("-> R3 FAILS by the exact bound (no family can reach 20 points)" if not needs_lofo
          else f"-> run LOFO for: {needs_lofo}")
