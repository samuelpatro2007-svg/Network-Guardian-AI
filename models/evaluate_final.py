import json
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score

from data_processing.data_loader import PROJECT_ROOT, PROCESSED_DIR
from models.features import model_features

FEATURES_DIR = PROCESSED_DIR / "features"
MODELS_DIR = PROJECT_ROOT / "models"
FIGURES_DIR = PROJECT_ROOT / "reports" / "figures"
CLASS_ORDER = ["BENIGN", "DoS", "DDoS", "PortScan", "Brute Force",
               "Web Attack", "Bot", "Infiltration"]
URGENT_THRESHOLD = 0.5    # high-confidence alerts (Phase 7 decision, see Step 2)


def load_system():
    """Load the saved detector, classifier, feature order, and threshold."""
    feature_cols = model_features()
    with open(MODELS_DIR / "detection_rf.json") as f:
        threshold = json.load(f)["threshold"]
    detector = joblib.load(MODELS_DIR / "detection_rf.joblib")
    classifier = joblib.load(MODELS_DIR / "classifier_rf.joblib")
    return detector, classifier, feature_cols, threshold


def run_two_stage(detector, classifier, X, threshold):
    """Stage 1 scores every flow; stage 2 names the family of flagged flows."""
    proba = detector.predict_proba(X)[:, 1]
    flagged = proba >= threshold
    final = np.full(len(X), "BENIGN", dtype=object)
    final[flagged] = classifier.predict(X[flagged])
    return proba, final


def alert_tiers(proba, y_true, threshold, urgent=URGENT_THRESHOLD):
    """Split alerts into urgent and low-priority tiers, and count what's in each."""
    is_attack = y_true != "BENIGN"
    tiers = {
        f"Urgent  (>= {urgent})": proba >= urgent,
        f"Low     ({threshold} - {urgent})": (proba >= threshold) & (proba < urgent),
        f"Not alerted (< {threshold})": proba < threshold,
    }
    print(f"\n    {'Tier':<26}{'Flows':>10}{'Real attacks':>14}{'False alarms':>14}{'% real':>9}")
    print("    " + "-" * 73)
    for name, mask in tiers.items():
        real = int((mask & is_attack).sum())
        false = int((mask & ~is_attack).sum())
        total = int(mask.sum())
        pct = 100 * real / total if total else 0
        print(f"    {name:<26}{total:>10,}{real:>14,}{false:>14,}{pct:>8.1f}%")


def time_single_flows(detector, classifier, X, n=200):
    """Average milliseconds to judge ONE flow at a time (the real-time case)."""
    rows = [X.iloc[[i]] for i in range(n)]
    start = time.perf_counter()
    for row in rows:
        detector.predict_proba(row)
        classifier.predict(row)      # worst case: classify every flow
    return 1000 * (time.perf_counter() - start) / n



def plot_confusion(y_true, final, path):
    """8x8 grid: each row = actual class, showing % (and count) per prediction."""
    cm = confusion_matrix(y_true, final, labels=CLASS_ORDER)
    pct = 100 * cm / cm.sum(axis=1, keepdims=True)

    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(pct, cmap="Blues", vmin=0, vmax=100)
    ax.set_xticks(range(8))
    ax.set_yticks(range(8))
    ax.set_xticklabels(CLASS_ORDER, rotation=45, ha="right")
    ax.set_yticklabels(CLASS_ORDER)
    for i in range(8):
        for j in range(8):
            if cm[i, j] > 0:
                colour = "white" if pct[i, j] > 50 else "black"
                ax.text(j, i, f"{pct[i, j]:.1f}%\n({cm[i, j]:,})",
                        ha="center", va="center", fontsize=8, color=colour)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Two-stage system - confusion matrix (test set)")
    fig.colorbar(im, ax=ax, label="% of actual class")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_threshold_tradeoff(proba, y_true, chosen, path):
    """False alarms and missed attacks at every detector threshold."""
    is_attack = y_true != "BENIGN"
    thresholds = np.round(np.arange(0.05, 0.96, 0.05), 2)
    false_alarms = [int(((proba >= t) & ~is_attack).sum()) for t in thresholds]
    missed = [int(((proba < t) & is_attack).sum()) for t in thresholds]

    fig, ax = plt.subplots(figsize=(10, 6))
    ax.plot(thresholds, false_alarms, marker="o", label="False alarms")
    ax.plot(thresholds, missed, marker="s", label="Missed attacks")
    ax.axvline(chosen, linestyle="--", color="gray")
    ax.text(chosen + 0.01, ax.get_ylim()[1] * 0.5, f"chosen = {chosen}", color="gray")
    ax.set_yscale("log")
    ax.set_xlabel("Detector threshold")
    ax.set_ylabel("Number of flows (log scale)")
    ax.set_title("Detection threshold trade-off (test set)")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_feature_importance(detector, feature_cols, path, top=20):
    """Bar chart of the detector's most important features; returns the ranking."""
    importance = pd.Series(detector.feature_importances_, index=feature_cols)
    top_features = importance.sort_values().tail(top)

    fig, ax = plt.subplots(figsize=(10, 8))
    ax.barh(top_features.index, top_features.values)
    ax.set_xlabel("Importance (mean decrease in impurity)")
    ax.set_title(f"Detection engine - top {top} features")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return importance.sort_values(ascending=False)

if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Phase 7: Final Evaluation")
    print("=" * 70)

    print("\n[1] Loading saved models and test set...")
    detector, classifier, feature_cols, threshold = load_system()
    from data_processing.data_loader import require
    require(FEATURES_DIR / "test.parquet", "run python -m features.feature_engineering first (see README, Quick start)")
    test = pd.read_parquet(FEATURES_DIR / "test.parquet")
    X, y_true = test[feature_cols], test["attack_family"].astype(str).to_numpy()
    print(f"  Test flows: {len(X):,}   Detector threshold: {threshold}")

    print("\n[2] Dimension 1 - detection quality (reproducibility check)")
    proba, final = run_two_stage(detector, classifier, X, threshold)
    macro = f1_score(y_true, final, average="macro")
    print(f"  Two-stage macro F1: {macro:.4f}   (Phase 6 reported 0.9382)")

    print("\n[3] Dimension 2 - operations: alert tiers on TEST")
    alert_tiers(proba, y_true, threshold)

    print("\n[4] Dimension 3 - deployment: speed for ONE flow at a time")
    sample = X.iloc[:1000]
    ms_parallel = time_single_flows(detector, classifier, sample)
    print(f"  n_jobs=-1 (all cores) : {ms_parallel:6.2f} ms per flow")

    detector.set_params(n_jobs=1)
    classifier.set_params(n_jobs=1)
    ms_single = time_single_flows(detector, classifier, sample)
    print(f"  n_jobs=1  (one core)  : {ms_single:6.2f} ms per flow")
    print(f"  => about {1000 / ms_single:,.0f} flows/second one at a time")
        
    print("\n[5] Saving report charts...")
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    plot_confusion(y_true, final, FIGURES_DIR / "confusion_matrix_two_stage.png")
    plot_threshold_tradeoff(proba, y_true, threshold,
                            FIGURES_DIR / "threshold_tradeoff.png")
    importance = plot_feature_importance(detector, feature_cols,
                                         FIGURES_DIR / "feature_importance_detector.png")
    print(f"  Saved 3 charts to {FIGURES_DIR.relative_to(PROJECT_ROOT)}/")

    print("\n  Top 10 detector features:")
    for rank, (name, value) in enumerate(importance.head(10).items(), start=1):
        print(f"    {rank:>2}. {name:<30}{value:.4f}")