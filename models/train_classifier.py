import json
import time

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from data_processing.data_loader import PROJECT_ROOT, PROCESSED_DIR
from models.features import model_features

FEATURES_DIR = PROCESSED_DIR / "features"
MODELS_DIR = PROJECT_ROOT / "models"
TARGET = "attack_family"


def load_attack_data():
    """Load train/test, keeping ONLY attack rows (the detector already filtered benign)."""
    feature_cols = model_features()
    from data_processing.data_loader import require
    for name in ("train.parquet", "test.parquet"):
        require(FEATURES_DIR / name, "run python -m features.feature_engineering first (see README, Quick start)")
    train = pd.read_parquet(FEATURES_DIR / "train.parquet")
    test = pd.read_parquet(FEATURES_DIR / "test.parquet")

    train = train[train["is_attack"] == 1]
    test = test[test["is_attack"] == 1]

    # astype(str) drops the now-unused 'BENIGN' category
    return (train[feature_cols], train[TARGET].astype(str),
            test[feature_cols], test[TARGET].astype(str))


def train_rf(X, y, class_weight=None):
    """Random Forest for the 7 attack families."""
    model = RandomForestClassifier(
        n_estimators=100,
        n_jobs=-1,
        random_state=42,
        class_weight=class_weight,
    )
    model.fit(X, y)
    return model


def report(name, y_true, y_pred):
    """Per-family precision, recall, F1, plus macro and weighted averages."""
    print(f"\n  {name}\n")
    print(classification_report(y_true, y_pred, digits=4, zero_division=0))


def compare_models(models, X_val, y_val):
    """Side-by-side per-family F1 on validation, plus macro F1."""
    labels = sorted(y_val.unique())
    preds = {name: m.predict(X_val) for name, m in models.items()}

    print(f"\n    {'Family':<15}" + "".join(f"{name:>16}" for name in models))
    print("    " + "-" * (15 + 16 * len(models)))
    f1s = {name: f1_score(y_val, p, labels=labels, average=None)
           for name, p in preds.items()}
    for i, label in enumerate(labels):
        print(f"    {label:<15}" + "".join(f"{f1s[n][i]:>16.4f}" for n in models))
    print("    " + "-" * (15 + 16 * len(models)))
    print(f"    {'MACRO F1':<15}" + "".join(
        f"{f1_score(y_val, preds[n], average='macro'):>16.4f}" for n in models))
    return preds


def show_errors(name, y_true, y_pred):
    """List every kind of mistake: actual family -> predicted family."""
    labels = sorted(y_true.unique())
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    print(f"\n    {name} - mistakes:")
    found = False
    for i, actual in enumerate(labels):
        for j, predicted in enumerate(labels):
            if i != j and cm[i, j] > 0:
                print(f"      {actual:<14} -> {predicted:<14}{cm[i, j]:>4}")
                found = True
    if not found:
        print("      none")


def save_classifier(model, metrics):
    """Save the classifier and a JSON record of how it was built."""
    model_path = MODELS_DIR / "classifier_rf.joblib"
    info_path = MODELS_DIR / "classifier_rf.json"
    joblib.dump(model, model_path, compress=3)
    info = {
        "model": "RandomForestClassifier",
        "target": TARGET,
        "trained_on": "attack rows only (two-stage design)",
        "classes": list(model.classes_),
        "features": list(model.feature_names_in_),
        "params": model.get_params(),
        "test_metrics": metrics,
    }
    with open(info_path, "w") as f:
        json.dump(info, f, indent=2, default=str)
    return model_path


def evaluate_two_stage(classifier):
    """Run EVERY test flow through detector -> classifier, as in production."""
    feature_cols = model_features()
    with open(MODELS_DIR / "detection_rf.json") as f:
        threshold = json.load(f)["threshold"]
    detector = joblib.load(MODELS_DIR / "detection_rf.joblib")

    test = pd.read_parquet(FEATURES_DIR / "test.parquet")
    X, y_true = test[feature_cols], test["attack_family"].astype(str)

    # Stage 1: is it an attack?
    flagged = detector.predict_proba(X)[:, 1] >= threshold

    # Stage 2: if so, which family? Everything else stays BENIGN.
    final = pd.Series("BENIGN", index=X.index)
    final[flagged] = classifier.predict(X[flagged])

    print(f"  Flows: {len(X):,}   Flagged by detector: {flagged.sum():,}")
    report("TWO-STAGE SYSTEM - TEST (8 classes incl. BENIGN)", y_true, final)
    show_errors("Two-stage system", y_true, final)


if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Phase 6: Threat Classifier Training")
    print("=" * 70)

    print("\n[1] Loading attack rows only...")
    X_train, y_train, X_test, y_test = load_attack_data()
    print(f"  Train: {len(X_train):,} attacks   Test: {len(X_test):,} attacks")
    print(f"  Features used: {X_train.shape[1]}\n")
    counts = pd.DataFrame({"train": y_train.value_counts(),
                           "test": y_test.value_counts()})
    for family, row in counts.iterrows():
        print(f"    {family:<15}{row['train']:>10,}{row['test']:>9,}")

    print("\n[2] Splitting off validation (10% of train, stratified)...")
    X_fit, X_val, y_fit, y_val = train_test_split(
        X_train, y_train, test_size=0.1, stratify=y_train, random_state=42,
    )
    print(f"  Fit: {len(X_fit):,}   Validation: {len(X_val):,}")

    print("\n[3] Decision (from validation): no class weights - tied, simpler")
    print("    Retraining on the FULL training set...")
    start = time.time()
    clf = train_rf(X_train, y_train)
    print(f"    Trained in {time.time() - start:.1f} s")

    print("\n[4] FINAL classifier evaluation on TEST (attack rows only)")
    y_pred = clf.predict(X_test)
    report("Threat classifier - TEST", y_test, y_pred)
    show_errors("Threat classifier", y_test, y_pred)
    metrics = {
        "macro_f1": float(f1_score(y_test, y_pred, average="macro")),
        "weighted_f1": float(f1_score(y_test, y_pred, average="weighted")),
    }

    print("\n[5] Saving classifier...")
    path = save_classifier(clf, metrics)
    print(f"  {path.relative_to(PROJECT_ROOT)}  "
          f"({path.stat().st_size / (1024 * 1024):.1f} MB)")

    print("\n[6] Evaluating the COMPLETE two-stage system on TEST...")
    evaluate_two_stage(clf)

    print("\n[SUCCESS] Threat classifier trained and saved.")