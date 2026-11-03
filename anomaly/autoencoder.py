"""
Phase 9 step 9a.4 - the one autoencoder attempt (design fixed 2026-10-12, no tuning).

  model     : MLPRegressor 53-32-8-32-53, ReLU, Adam, batch 1024, lr 1e-3,
              max_iter=10 (epochs), random_state=42, no early stopping;
              input = target = 53 scaled features
  training  : fixed random 300,000 of the FIT-part BENIGN rows (seed 42)
  score     : mean squared reconstruction error per flow
  rules     : identical to the Isolation Forest -
              threshold: 0.035% extra alarms on the CALIB half (benign rows the
              fit-RF does not flag); R1: extra false alarms on EVAL <= 41;
              R2: counts of fit-RF misses caught; R3: exact bound (flag rate on
              each family's TRAIN rows; < 20% for every family with >= 30 rows
              -> R3 fails, no LOFO). AUC per family vs benign eval: info only,
              printed next to the IF's.
A ConvergenceWarning (10 epochs) is expected.
Saves models/anomaly_ae.joblib + anomaly_ae.json.
"""

import json
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPRegressor

from anomaly.eval_sets import load_sets, load_train
from anomaly.isolation_forest import BUDGET, CALIB_TARGET
from anomaly.isolation_forest import MODEL_PATH as IF_PATH
from anomaly.isolation_forest import anomaly_score as if_score
from data_processing.data_loader import PROJECT_ROOT
from models.features import model_features
from models.train_detection import DETECTION_THRESHOLD, TARGET

MODEL_PATH = PROJECT_ROOT / "models" / "anomaly_ae.joblib"
META_PATH = PROJECT_ROOT / "models" / "anomaly_ae.json"
N_TRAIN = 300_000
SEED = 42
PARAMS = dict(hidden_layer_sizes=(32, 8, 32), activation="relu", solver="adam",
              batch_size=1024, learning_rate_init=1e-3, max_iter=10,
              early_stopping=False, random_state=SEED)
R3_POINTS, MIN_ROWS = 0.20, 30


def recon_error(model, X):
    X = np.asarray(X, dtype=np.float32)
    return ((model.predict(X) - X) ** 2).mean(axis=1)


if __name__ == "__main__":
    checks = {}
    print("[1] Loading train + evaluation sets...")
    train, sets = load_train(), load_sets()
    X = train[model_features()].to_numpy(np.float32)
    y = train[TARGET].to_numpy()
    fam = train["attack_family"].astype(str).to_numpy()
    part, half = sets.part.to_numpy(), sets.benign_half.to_numpy()
    rf_flag = sets.fit_rf_proba.to_numpy() >= DETECTION_THRESHOLD

    fit_benign = np.flatnonzero((part == "fit") & (y == 0))
    train_idx = np.random.default_rng(SEED).choice(fit_benign, size=N_TRAIN, replace=False)
    checks["300,000 training rows, all fit-part BENIGN"] = (
        len(set(train_idx)) == N_TRAIN and set(train_idx) <= set(fit_benign))

    print(f"\n[2] Training the autoencoder on {N_TRAIN:,} rows (10 epochs)...")
    start = time.time()
    model = MLPRegressor(**PARAMS).fit(X[train_idx], X[train_idx])
    print(f"  trained in {time.time() - start:.0f} s, final training loss {model.loss_:.4f}")

    attack, val = fam != "BENIGN", part == "val"
    rows = val | attack
    score = np.full(len(train), np.nan)
    score[rows] = recon_error(model, X[rows])

    print("\n[3] Threshold on the CALIB half (benign rows the fit-RF does not flag)")
    calib_pool = (half == "calib") & ~rf_flag
    threshold = float(np.quantile(score[calib_pool], 1 - CALIB_TARGET))
    flag = score > threshold
    calib_extra = int((calib_pool & flag).sum())
    print(f"  pool {calib_pool.sum():,}   threshold {threshold:.4f}   extra alarms on calib: {calib_extra}")
    checks["calib extra alarms ~ 0.035% of pool (by construction)"] = (
        abs(calib_extra - CALIB_TARGET * calib_pool.sum()) <= 2)

    print("\n[4] R1 - false alarms on the EVAL half")
    ev = half == "eval"
    rf_fa, extra = int((ev & rf_flag).sum()), int((ev & flag & ~rf_flag).sum())
    budget_rows = BUDGET * ev.sum()
    r1 = extra <= budget_rows
    print(f"  fit-RF false alarms {rf_fa}, AE EXTRA false alarms {extra} "
          f"({100 * extra / ev.sum():.3f}%), budget {budget_rows:.0f}  -> R1 {'PASS' if r1 else 'FAIL'}")

    print("\n[5] R2 - val attacks missed by the fit-RF (counts)")
    missed = val & (y == 1) & ~rf_flag
    for f in pd.Series(fam[missed]).value_counts().index:
        m = missed & (fam == f)
        print(f"  {f:<14} missed {m.sum():>3}  caught by AE {int((m & flag).sum()):>3}")
    print(f"  {'total':<14} missed {missed.sum():>3}  caught by AE {int((missed & flag).sum()):>3}")
    checks["R2 pool = the 29 attacks missed in 9a.1"] = missed.sum() == 29

    print("\n[6] R3 exact bound (AE flag rate on TRAIN rows) + AUC vs benign eval (info: IF | AE)")
    if_model = joblib.load(IF_PATH)
    if_s = np.full(len(train), np.nan)
    if_s[attack | ev] = if_score(if_model, train.loc[attack | ev, model_features()])
    print(f"  {'Family':<14}{'Rows':>9}{'AE flags':>10}{'Rate':>9}{'AUC IF':>9}{'AUC AE':>9}  R3 bound")
    needs_lofo = []
    for f in pd.Series(fam[attack]).value_counts().index:
        m = fam == f
        rate = flag[m].mean()
        lab = np.r_[np.ones(m.sum()), np.zeros(ev.sum())]
        auc_if = roc_auc_score(lab, np.r_[if_s[m], if_s[ev]])
        auc_ae = roc_auc_score(lab, np.r_[score[m], score[ev]])
        if m.sum() < MIN_ROWS:
            verdict = "too small to decide on (count only)"
        elif rate >= R3_POINTS:
            verdict = "bound >= 20% -> needs real LOFO test"
            needs_lofo.append(f)
        else:
            verdict = "< 20% -> cannot pass R3"
        print(f"  {f:<14}{m.sum():>9,}{int(flag[m].sum()):>10,}{100 * rate:>8.2f}%"
              f"{auc_if:>9.3f}{auc_ae:>9.3f}  {verdict}")
    print("  -> R3 FAILS by the exact bound" if not needs_lofo
          else f"  -> run LOFO for: {needs_lofo}")

    joblib.dump(model, MODEL_PATH)
    META_PATH.write_text(json.dumps({
        "params": PARAMS, "n_train": N_TRAIN,
        "trained_on": "random 300,000 fit-part BENIGN rows (seed 42), 53 scaled features",
        "score": "mean squared reconstruction error", "threshold": threshold,
        "calib_target": CALIB_TARGET, "budget": BUDGET,
        "r1": {"eval_extra_false_alarms": extra, "pass": bool(r1)},
        "r2": {"rf_missed": int(missed.sum()), "ae_caught": int((missed & flag).sum())},
        "r3_needs_lofo": needs_lofo}, indent=2))
    checks["model + metadata saved"] = MODEL_PATH.exists() and META_PATH.exists()

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
