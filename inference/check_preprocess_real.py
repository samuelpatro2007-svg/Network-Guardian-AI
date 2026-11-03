"""
Phase 8 Step 6 - real-data check of the live preprocessor.

Check 1: 2,000 rows of cicids2017_clean.csv through
  (a) the original Phase 5 pipeline: 60 cols -> float32 -> signed log
      -> scaler.transform -> keep the 53 model features
  (b) the live path: one dict per row -> Preprocessor.transform
  Pass rule (set before running): max |a - b| < 1e-4 and same column order.

Check 2: both versions through detector (threshold 0.3, n_jobs=1) and
  classifier (flagged rows only; unflagged = BENIGN).
  Pass rules (set before running):
    - live and reference predictions identical on every row
    - sanity floors vs true labels: detector accuracy >= 98%,
      two-stage family accuracy >= 97% (catch gross skew only)

Note: most of these rows were in the training set, so this proves the two
paths agree - it is NOT a performance estimate. Nothing is tuned on it.
"""

import json

import joblib
import numpy as np
import pandas as pd

from data_processing.data_loader import PROCESSED_DIR, PROJECT_ROOT
from features.feature_engineering import FAMILY_MAP, signed_log_inplace
from inference.preprocess import SCALER_PATH, Preprocessor
from models.features import engineered_features, model_features

N_ROWS = 2000
PER_FAMILY = 250        # cap per attack family; BENIGN fills the rest
RANDOM_STATE = 42
TOLERANCE = 1e-4
MODELS_DIR = PROJECT_ROOT / "models"
MIN_DETECT_ACC = 0.98
MIN_FAMILY_ACC = 0.97
URGENT = 0.5


def load_sample():
    """Up to 250 rows per attack family, topped up with BENIGN to 2,000."""
    cols = engineered_features() + ["label"]
    df = pd.read_csv(PROCESSED_DIR / "cicids2017_clean.csv", usecols=cols)
    df["attack_family"] = df["label"].map(FAMILY_MAP)

    attacks = df[df["attack_family"] != "BENIGN"]
    parts = [g.sample(n=min(PER_FAMILY, len(g)), random_state=RANDOM_STATE)
             for _, g in attacks.groupby("attack_family")]
    n_benign = N_ROWS - sum(len(p) for p in parts)
    parts.append(df[df["attack_family"] == "BENIGN"]
                 .sample(n=n_benign, random_state=RANDOM_STATE))
    return pd.concat(parts).reset_index(drop=True)


def reference_transform(df):
    """Phase 5 exactly: all 60 columns through the saved scaler, then keep 53."""
    scaler = joblib.load(SCALER_PATH)
    X = signed_log_inplace(df[engineered_features()].to_numpy(dtype=np.float32))
    X = scaler.transform(X)
    return pd.DataFrame(X, columns=engineered_features())[model_features()]


def live_transform(df):
    """Live path: one feature dict per flow, like compute_features() returns."""
    flows = df[model_features()].to_dict("records")
    return Preprocessor().transform(flows)


def load_models():
    """Detector, classifier and the saved threshold; n_jobs=1 as in live use."""
    detector = joblib.load(MODELS_DIR / "detection_rf.joblib")
    classifier = joblib.load(MODELS_DIR / "classifier_rf.joblib")
    detector.n_jobs = classifier.n_jobs = 1
    with open(MODELS_DIR / "detection_rf.json") as f:
        threshold = json.load(f)["threshold"]
    return detector, classifier, threshold


def two_stage_predict(X, detector, classifier, threshold):
    """p(attack) for all rows; family for flagged rows, BENIGN for the rest."""
    proba = detector.predict_proba(X)[:, 1]
    flagged = proba >= threshold
    family = np.full(len(X), "BENIGN", dtype=object)
    if flagged.any():
        family[flagged] = classifier.predict(X[flagged])
    return proba, flagged, family


def run_check_1(df):
    print("\n[2] Check 1: transforming both ways...")
    ref = reference_transform(df)
    live = live_transform(df)
    diff = np.abs(ref.to_numpy(dtype=np.float64) - live.to_numpy(dtype=np.float64))
    worst_col = ref.columns[diff.max(axis=0).argmax()]

    checks = {
        f"rows = {N_ROWS}": len(df) == N_ROWS,
        "shapes equal (2000 x 53)": ref.shape == live.shape == (N_ROWS, 53),
        "column order = model_features()": list(live.columns) == model_features(),
        "all values finite": bool(np.isfinite(live.to_numpy()).all()),
        f"max diff {diff.max():.2e} < {TOLERANCE:.0e} (worst: {worst_col})":
            diff.max() < TOLERANCE,
        "bit-identical to Phase 5 (max diff exactly 0)": bool(diff.max() == 0),
    }
    return ref, live, checks


def run_check_2(df, ref, live):
    print("\n[3] Check 2: detector + classifier...")
    detector, classifier, threshold = load_models()
    print(f"  Threshold from detection_rf.json: {threshold}")
    p_ref, f_ref, fam_ref = two_stage_predict(ref, detector, classifier, threshold)
    p_live, f_live, fam_live = two_stage_predict(live, detector, classifier, threshold)

    truth_attack = (df["attack_family"] != "BENIGN").to_numpy()
    truth_family = df["attack_family"].to_numpy()
    detect_acc = (f_live == truth_attack).mean()
    family_acc = (fam_live == truth_family).mean()

    print(f"\n  {'Family':<14}{'Rows':>6}{'Flagged':>9}{'Correct family':>16}")
    print("  " + "-" * 45)
    for fam in df["attack_family"].value_counts().index:
        m = truth_family == fam
        print(f"  {fam:<14}{m.sum():>6}{f_live[m].sum():>9}"
              f"{(fam_live[m] == fam).sum():>16}")

    false_alarms = int((f_live & ~truth_attack).sum())
    missed = int((~f_live & truth_attack).sum())
    urgent = p_live >= URGENT
    low = f_live & ~urgent
    print(f"\n  False alarms: {false_alarms}   Missed attacks: {missed}")
    print(f"  Urgent (p >= {URGENT}): {urgent.sum()} ({(urgent & truth_attack).sum()} real)"
          f"   Low ({threshold}-{URGENT}): {low.sum()} ({(low & truth_attack).sum()} real)")

    return {
        f"detector proba max diff live vs ref = 0 ({np.abs(p_ref - p_live).max():.2e})":
            bool(np.abs(p_ref - p_live).max() == 0),
        "flags identical live vs ref (all rows)": bool((f_ref == f_live).all()),
        "families identical live vs ref (all rows)": bool((fam_ref == fam_live).all()),
        f"detector accuracy {detect_acc:.2%} >= {MIN_DETECT_ACC:.0%}":
            detect_acc >= MIN_DETECT_ACC,
        f"two-stage family accuracy {family_acc:.2%} >= {MIN_FAMILY_ACC:.0%}":
            family_acc >= MIN_FAMILY_ACC,
    }


def print_checks(title, checks):
    print(f"\n{title}:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")


if __name__ == "__main__":
    print("[1] Loading sample...")
    df = load_sample()
    print(f"  Rows: {len(df):,}")
    print(df["attack_family"].value_counts().to_string())

    ref, live, checks1 = run_check_1(df)
    print_checks("Check 1", checks1)
    checks2 = run_check_2(df, ref, live)
    print_checks("Check 2", checks2)

    for name, checks in (("Check 1", checks1), ("Check 2", checks2)):
        print(f"[SUCCESS] {name} passed." if all(checks.values())
              else f"[ERROR] {name} failed.")
