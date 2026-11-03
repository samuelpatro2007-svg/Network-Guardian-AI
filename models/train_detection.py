import json
import time
import joblib
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)

from data_processing.data_loader import PROJECT_ROOT, PROCESSED_DIR
from models.features import model_features

FEATURES_DIR = PROCESSED_DIR / "features"
MODELS_DIR = PROJECT_ROOT / "models"
TARGET = "is_attack"
DETECTION_THRESHOLD = 0.3   # chosen on the validation set (step 3)

def load_data():
    """Load train/test and split each into X (features) and y (target)."""
    feature_cols = model_features()

    from data_processing.data_loader import require
    for name in ("train.parquet", "test.parquet"):
        require(FEATURES_DIR / name, "run python -m features.feature_engineering first (see README, Quick start)")
    train = pd.read_parquet(FEATURES_DIR / "train.parquet")
    test = pd.read_parquet(FEATURES_DIR / "test.parquet")

    X_train, y_train = train[feature_cols], train[TARGET]
    X_test, y_test = test[feature_cols], test[TARGET]
    return X_train, y_train, X_test, y_test, train["attack_family"], test["attack_family"]


def evaluate(name, y_true, y_pred):
    """Print the 4 key binary metrics."""
    print(f"\n  {name}")
    print(f"    Accuracy : {accuracy_score(y_true, y_pred):.4f}")
    print(f"    Precision: {precision_score(y_true, y_pred, zero_division=0):.4f}")
    print(f"    Recall   : {recall_score(y_true, y_pred):.4f}")
    print(f"    F1       : {f1_score(y_true, y_pred, zero_division=0):.4f}")
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }


def train_random_forest(X_train, y_train):
    """100 trees, each trained on a random 30% of rows (faster, less memory)."""
    model = RandomForestClassifier(
        n_estimators=100,
        max_samples=0.3,
        n_jobs=-1,          # use every CPU core
        random_state=42,
    )
    model.fit(X_train, y_train)
    return model


def show_confusion(y_true, y_pred):
    """The 4 possible outcomes of a binary prediction."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    print("\n    Confusion matrix:")
    print(f"                       Predicted benign   Predicted attack")
    print(f"      Actual benign  {tn:>16,}   {fp:>16,}   <- false alarms")
    print(f"      Actual attack  {fn:>16,}   {tp:>16,}")
    print(f"                       ^ missed attacks")


def detection_rate_by_family(y_pred, test_family):
    """For each family: how many test flows were flagged as attacks?"""
    df = pd.DataFrame({"family": test_family.astype(str).to_numpy(), "flagged": y_pred})
    stats = df.groupby("family")["flagged"].agg(["count", "sum"])
    stats["rate"] = 100 * stats["sum"] / stats["count"]

    print(f"\n    {'Family':<15}{'Test rows':>11}{'Flagged':>10}{'Rate':>9}")
    print("    " + "-" * 45)
    for family, row in stats.sort_values("count", ascending=False).iterrows():
        note = "  (false alarm rate)" if family == "BENIGN" else ""
        print(f"    {family:<15}{int(row['count']):>11,}{int(row['sum']):>10,}"
              f"{row['rate']:>8.2f}%{note}")



def threshold_sweep(model, X_val, y_val, family_val,
                    thresholds=(0.5, 0.4, 0.3, 0.2, 0.1)):
    """Show how each threshold trades false alarms against missed attacks."""
    proba = model.predict_proba(X_val)[:, 1]   # probability of 'attack'
    y = y_val.to_numpy()
    family = family_val.astype(str).to_numpy()

    print(f"\n    {'Thresh':>6}{'False alarms':>14}{'Missed':>8}"
          f"{'Precision':>11}{'Recall':>9}{'Bot':>8}{'Infiltr.':>10}")
    print("    " + "-" * 66)
    for t in thresholds:
        pred = (proba >= t).astype(int)
        false_alarms = int(((pred == 1) & (y == 0)).sum())
        missed = int(((pred == 0) & (y == 1)).sum())
        bot = 100 * pred[family == "Bot"].mean()
        infiltration = 100 * pred[family == "Infiltration"].mean()
        print(f"    {t:>6.1f}{false_alarms:>14,}{missed:>8,}"
              f"{precision_score(y, pred):>11.4f}{recall_score(y, pred):>9.4f}"
              f"{bot:>7.1f}%{infiltration:>9.1f}%")



def save_detection_model(model, threshold, metrics):
    """Save the trained model plus a JSON record of how it was built."""
    model_path = MODELS_DIR / "detection_rf.joblib"
    info_path = MODELS_DIR / "detection_rf.json"

    joblib.dump(model, model_path, compress=3)

    info = {
        "model": "RandomForestClassifier",
        "target": TARGET,
        "threshold": threshold,
        "features": list(model.feature_names_in_),
        "params": model.get_params(),
        "test_metrics": metrics,
    }
    with open(info_path, "w") as f:
        json.dump(info, f, indent=2, default=str)

    return model_path, info_path

if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Phase 6: Detection Engine Training")
    print("=" * 70)

    print("\n[1] Loading features...")
    X_train, y_train, X_test, y_test, train_family, test_family = load_data()
    print(f"  X_train: {X_train.shape}   X_test: {X_test.shape}")

    print("\n[2] Splitting off a validation set (10% of train, stratified)...")
    X_fit, X_val, y_fit, y_val, fam_fit, fam_val = train_test_split(
        X_train, y_train, train_family,
        test_size=0.1, stratify=train_family, random_state=42,
    )
    print(f"  Fit: {len(X_fit):,}   Validation: {len(X_val):,}")
    print(f"  Validation contains {(fam_val == 'Bot').sum()} Bot and "
          f"{(fam_val == 'Infiltration').sum()} Infiltration rows")

    print("\n[3] Training Random Forest on the 90% fit set...")
    start = time.time()
    rf = train_random_forest(X_fit, y_fit)
    print(f"  Trained in {time.time() - start:.1f} s")

    print("\n[4] Threshold sweep on the VALIDATION set:")
    threshold_sweep(rf, X_val, y_val, fam_val)
        
    print("\n[5] Retraining on the FULL training set (fit + validation)...")
    start = time.time()
    rf = train_random_forest(X_train, y_train)
    print(f"  Trained in {time.time() - start:.1f} s")

    print(f"\n[6] FINAL test evaluation (threshold = {DETECTION_THRESHOLD})")
    proba = rf.predict_proba(X_test)[:, 1]
    y_pred = (proba >= DETECTION_THRESHOLD).astype(int)
    metrics = evaluate("Random Forest - final", y_test, y_pred)
    show_confusion(y_test, y_pred)
    detection_rate_by_family(y_pred, test_family)

    print("\n[7] Saving model...")
    model_path, info_path = save_detection_model(rf, DETECTION_THRESHOLD, metrics)
    size_mb = model_path.stat().st_size / (1024 * 1024)
    print(f"  {model_path.relative_to(PROJECT_ROOT)}  ({size_mb:.1f} MB)")
    print(f"  {info_path.relative_to(PROJECT_ROOT)}")
    print("\n[SUCCESS] Detection engine trained and saved.")