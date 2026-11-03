"""
Phase 10 step 10.1 - scores for the Q1 evaluation (no decisions here).

Saves data/processed/risk/scores.parquet, one row per train.parquet row in
validation or Infiltration (index = train_row):
  fit_rf_proba   fit-RF (9a.1) probability, validation rows only
  noinf_rf_proba RF retrained on the FIT part WITHOUT Infiltration
                 (train_detection.train_random_forest); val + all 29 Infiltration
  ae_score       saved Phase 9 autoencoder reconstruction error
Saves data/processed/risk/run3_own.parquet: run 3 own flows excl. shutdown,
with the DEPLOYED detector's probability and the AE score (R4, acceptance only).
Test set untouched.
"""

import ipaddress
import json
import time

import joblib
import numpy as np
import pandas as pd

from anomaly.autoencoder import META_PATH as AE_META
from anomaly.autoencoder import MODEL_PATH as AE_PATH
from anomaly.autoencoder import recon_error
from anomaly.eval_sets import load_sets, load_train, make_sets
from data_processing.data_loader import PROCESSED_DIR, PROJECT_ROOT
from inference.preprocess import Preprocessor
from inference.scorer import FlowScorer
from models.features import model_features
from models.train_detection import DETECTION_THRESHOLD, TARGET, train_random_forest

OUT_DIR = PROCESSED_DIR / "risk"
SCORES_PATH = OUT_DIR / "scores.parquet"
RUN3_PATH = OUT_DIR / "run3_own.parquet"
RUN3_CSV = PROJECT_ROOT / "data" / "live" / "live_20261009_204349.csv"
from risk.known import known

RUN3_MY_IP = known("run3_my_ip")                         # from run 3's startup line (private known answers)
RUN3_NETWORK = ipaddress.ip_network(known("hostel_network")) if known("hostel_network") else None


def is_special(ip):
    return (ipaddress.ip_address(ip).is_multicast
            or ip in ("255.255.255.255", str(RUN3_NETWORK.broadcast_address)))


def run3_own_flows():
    """Run 3 own unicast flows excluding shutdown (the Phase 8 main-metric set)."""
    d = pd.read_csv(RUN3_CSV)
    own = (((d.src == RUN3_MY_IP) | (d.dst == RUN3_MY_IP))
           & ~d.src.map(is_special) & ~d.dst.map(is_special))
    return d[own & (d.end_reason != "shutdown")].reset_index(drop=True)


if __name__ == "__main__":
    checks = {}
    print("[1] Loading train + evaluation sets...")
    train, sets = load_train(), load_sets()
    X = train[model_features()]
    y = train[TARGET].to_numpy()
    fam = train["attack_family"].astype(str).to_numpy()
    part = sets.part.to_numpy()
    val, infil = part == "val", fam == "Infiltration"
    keep = val | infil
    print(f"  validation {val.sum():,}   Infiltration {infil.sum()} "
          f"(val {(infil & val).sum()}, fit {(infil & ~val).sum()})")
    checks["val 199,741 rows; Infiltration 29 (3 val + 26 fit)"] = (
        val.sum() == 199_741 and infil.sum() == 29 and (infil & val).sum() == 3)

    fit_rf = sets.fit_rf_proba.to_numpy()
    misses = val & (y == 1) & (fit_rf < DETECTION_THRESHOLD)
    checks["fit-RF misses at 0.3 reproduce 29"] = misses.sum() == 29

    print("\n[2] Autoencoder scores (saved Phase 9 model)...")
    ae = np.full(len(train), np.nan)
    ae[keep] = recon_error(joblib.load(AE_PATH), X[keep])
    ae_meta = json.loads(AE_META.read_text())
    ev = (sets.benign_half == "eval").to_numpy()
    extra = int((ev & (ae > ae_meta["threshold"]) & (fit_rf < DETECTION_THRESHOLD)).sum())
    print(f"  AE extra alarms on eval at the Phase 9 threshold: {extra} (Phase 9: "
          f"{ae_meta['r1']['eval_extra_false_alarms']})")
    checks["AE scores reproduce Phase 9 (eval extra alarms)"] = (
        extra == ae_meta["r1"]["eval_extra_false_alarms"])

    print("\n[3] RF on the fit part WITHOUT Infiltration...")
    # same (shuffled) row order the fit-RF was trained in, minus Infiltration
    fit_idx = make_sets(train)[0]
    fit_noinf = fit_idx[~infil[fit_idx]]
    checks["no-Infiltration RF: 1,797,638 rows, 0 Infiltration"] = (
        len(fit_noinf) == 1_797_638 and not infil[fit_noinf].any())
    start = time.time()
    rf = train_random_forest(X.iloc[fit_noinf], train[TARGET].iloc[fit_noinf])
    print(f"  trained in {time.time() - start:.0f} s")
    noinf = np.full(len(train), np.nan)
    noinf[keep] = rf.predict_proba(X[keep])[:, 1]
    print(f"  Info - at 0.3: Infiltration caught {int((noinf[infil] >= 0.3).sum())} / 29, "
          f"false alarms on eval {int((ev & (noinf >= 0.3)).sum())}")

    out = pd.DataFrame({
        "part": part[keep], "benign_half": sets.benign_half.to_numpy()[keep],
        "family": fam[keep], "is_attack": y[keep], "fit_rf_proba": fit_rf[keep],
        "noinf_rf_proba": noinf[keep], "ae_score": ae[keep]},
        index=pd.Index(np.flatnonzero(keep), name="train_row"))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out.to_parquet(SCORES_PATH)

    print("\n[4] Run 3 own flows (deployed detector + AE)...")
    d = run3_own_flows()
    feats = d[model_features()].to_dict("records")
    proba, _, _ = FlowScorer().score_features(feats)
    Z = Preprocessor().transform(feats)
    run3 = pd.DataFrame({"p_deployed": proba, "ae_score": recon_error(joblib.load(AE_PATH), Z),
                         "p_attack_csv": d.p_attack, "src": d.src, "dst": d.dst,
                         "sport": d.sport, "dport": d.dport, "protocol": d.protocol,
                         "n_packets": d.n_packets})
    run3.to_parquet(RUN3_PATH)
    print(f"  own flows excl. shutdown: {len(run3):,}   alerted by deployed RF at 0.3: "
          f"{int((proba >= DETECTION_THRESHOLD).sum())}")
    checks["run 3 own flows excl. shutdown = 1,124"] = len(run3) == 1_124
    checks["deployed-RF probabilities match the CSV (4-decimal rounding)"] = bool(
        (np.abs(proba - d.p_attack) <= 5e-5 + 1e-9).all())
    checks["run 3 alerts at 0.3 = 4 (Phase 8 main metric)"] = (
        int((proba >= DETECTION_THRESHOLD).sum()) == 4)

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
