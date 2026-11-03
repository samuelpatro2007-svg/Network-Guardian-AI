import time
import numpy as np
import pandas as pd
RUN_DETECTION_COMPARISON = False   # decided: Random Forest (Phase 7, step 1)
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split

from models.train_detection import load_data


def detection_candidates():
    """The algorithms competing to be the detection engine."""
    return {
        "Logistic Regression": LogisticRegression(max_iter=300),
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_samples=0.3, n_jobs=-1, random_state=42),
        "Hist Gradient Boosting": HistGradientBoostingClassifier(
            max_iter=300, random_state=42),
    }


def compare_detection(X_fit, y_fit, X_val, y_val, fam_val):
    """Train each candidate on the fit set; score it on validation."""
    family = fam_val.astype(str).to_numpy()
    rows = []
    probas = {}
    for name, model in detection_candidates().items():
        print(f"  Training {name}...", flush=True)
        start = time.time()
        model.fit(X_fit, y_fit)
        train_s = time.time() - start

        start = time.time()
        proba = model.predict_proba(X_val)[:, 1]
        predict_s = time.time() - start
        pred = (proba >= 0.5).astype(int)
        probas[name] = proba
        rows.append({
            "Model": name,
            "PR-AUC": average_precision_score(y_val, proba),
            "F1@0.5": f1_score(y_val, pred),
            "Precision": precision_score(y_val, pred),
            "Recall": recall_score(y_val, pred),
            "Bot %": 100 * pred[family == "Bot"].mean(),
            "Train s": train_s,
            "Flows/s": len(X_val) / predict_s,
        })
        print(f"    done in {train_s:.1f} s")

    return pd.DataFrame(rows).set_index("Model"), probas



def compare_at_equal_false_alarms(probas, y_val, fam_val, target_fa=123):
    """Give every model the same false-alarm budget, then compare missed attacks."""
    y = y_val.to_numpy()
    family = fam_val.astype(str).to_numpy()

    print(f"\n    {'Model':<24}{'Thresh':>8}{'False al.':>11}{'Missed':>8}"
          f"{'Recall':>9}{'Bot %':>8}")
    print("    " + "-" * 66)
    for name, proba in probas.items():
        # The (target_fa+1)-th highest benign score: anything above it is an alert,
        # so about target_fa benign flows get flagged
        benign_scores = np.sort(proba[y == 0])[::-1]
        threshold = benign_scores[target_fa]
        pred = (proba > threshold).astype(int)

        false_alarms = int(((pred == 1) & (y == 0)).sum())
        missed = int(((pred == 0) & (y == 1)).sum())
        print(f"    {name:<24}{threshold:>8.3f}{false_alarms:>11,}{missed:>8,}"
              f"{recall_score(y, pred):>9.4f}{100 * pred[family == 'Bot'].mean():>7.1f}%")


def compare_classifier_designs(X_fit, y_fit, fam_fit, X_val, fam_val, threshold=0.3):
    """Run the full two-stage pipeline on validation with each classifier design."""
    fam_fit = fam_fit.astype(str)
    y_true = fam_val.astype(str).to_numpy()

    print("  Training detector (stage 1)...", flush=True)
    detector = RandomForestClassifier(
        n_estimators=100, max_samples=0.3, n_jobs=-1, random_state=42)
    detector.fit(X_fit, y_fit)
    flagged = detector.predict_proba(X_val)[:, 1] >= threshold

    attack = (y_fit == 1).to_numpy()
    designs = {
        "A: attacks only (7)": (X_fit[attack], fam_fit[attack]),
        "B: with BENIGN (8)": (X_fit, fam_fit),
    }

    print(f"\n    {'Design':<22}{'Macro F1':>9}{'False al.':>11}{'Missed':>8}"
          f"{'Bot prec':>10}{'Bot rec':>9}")
    print("    " + "-" * 69)
    for name, (X_train_c, y_train_c) in designs.items():
        clf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42)
        clf.fit(X_train_c, y_train_c)

        final = np.full(len(X_val), "BENIGN", dtype=object)
        final[flagged] = clf.predict(X_val[flagged])

        false_alarms = int(((y_true == "BENIGN") & (final != "BENIGN")).sum())
        missed = int(((y_true != "BENIGN") & (final == "BENIGN")).sum())
        bot_prec = precision_score(y_true, final, labels=["Bot"], average="micro",
                                   zero_division=0)
        bot_rec = recall_score(y_true, final, labels=["Bot"], average="micro")
        print(f"    {name:<22}{f1_score(y_true, final, average='macro'):>9.4f}"
              f"{false_alarms:>11,}{missed:>8,}{bot_prec:>10.4f}{bot_rec:>9.4f}")

if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Phase 7: Model Comparison")
    print("=" * 70)

    print("\n[1] Loading data and recreating the SAME validation split...")
    X_train, y_train, X_test, y_test, train_family, test_family = load_data()
    X_fit, X_val, y_fit, y_val, fam_fit, fam_val = train_test_split(
        X_train, y_train, train_family,
        test_size=0.1, stratify=train_family, random_state=42,
    )
    print(f"  Fit: {len(X_fit):,}   Validation: {len(X_val):,}")
    if RUN_DETECTION_COMPARISON:
        print("\n[2] Comparing detection algorithms (this takes a few minutes)...")
        results, probas = compare_detection(X_fit, y_fit, X_val, y_val, fam_val)

        print("\n[3] Detection comparison on VALIDATION:\n")
        print(results.to_string(formatters={
            "PR-AUC": "{:.4f}".format, "F1@0.5": "{:.4f}".format,
            "Precision": "{:.4f}".format, "Recall": "{:.4f}".format,
            "Bot %": "{:.1f}".format, "Train s": "{:.1f}".format,
            "Flows/s": "{:,.0f}".format,
        }))
        
        print("\n[4] Same false-alarm budget (about 123) on VALIDATION:")
        compare_at_equal_false_alarms(probas, y_val, fam_val) 
              
    print("\n[5] Classifier designs - full two-stage pipeline on VALIDATION")
    print("    (detector threshold 0.3, this takes 1-2 minutes)...")
    compare_classifier_designs(X_fit, y_fit, fam_fit, X_val, fam_val)