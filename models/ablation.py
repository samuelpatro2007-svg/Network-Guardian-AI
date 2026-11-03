"""Ablation: does the model need the features whose CICFlowMeter meaning is unclear?"""

import time

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split

from models.compare_models import compare_at_equal_false_alarms
from models.train_detection import load_data

FLAG_FEATURES = ["fwd_psh_flags", "fwd_urg_flags", "fin_flag_count", "rst_flag_count",
                 "psh_flag_count", "ack_flag_count", "urg_flag_count"]
HEADER_FEATURES = ["fwd_header_length", "bwd_header_length", "min_seg_size_forward"]

VARIANTS = {
    "All 60": [],
    "No flags (53)": FLAG_FEATURES,
    "No headers (57)": HEADER_FEATURES,
    "No flags+headers (50)": FLAG_FEATURES + HEADER_FEATURES,
}


if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Phase 8: Feature Ablation")
    print("=" * 70)

    X_train, y_train, _, _, train_family, _ = load_data()
    X_fit, X_val, y_fit, y_val, fam_fit, fam_val = train_test_split(
        X_train, y_train, train_family,
        test_size=0.1, stratify=train_family, random_state=42,
    )
    attack_fit = (y_fit == 1).to_numpy()
    attack_val = (y_val == 1).to_numpy()

    probas, macro_f1 = {}, {}
    for name, dropped in VARIANTS.items():
        cols = [c for c in X_fit.columns if c not in dropped]
        print(f"\n  {name}: training on {len(cols)} features...", flush=True)
        start = time.time()

        detector = RandomForestClassifier(
            n_estimators=100, max_samples=0.3, n_jobs=-1, random_state=42)
        detector.fit(X_fit[cols], y_fit)
        probas[name] = detector.predict_proba(X_val[cols])[:, 1]

        classifier = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42)
        classifier.fit(X_fit.loc[attack_fit, cols], fam_fit[attack_fit].astype(str))
        pred = classifier.predict(X_val.loc[attack_val, cols])
        macro_f1[name] = f1_score(fam_val[attack_val].astype(str), pred, average="macro")
        print(f"    done in {time.time() - start:.1f} s")

    print("\n[1] DETECTOR - same false-alarm budget (about 123) on VALIDATION:")
    compare_at_equal_false_alarms(probas, y_val, fam_val)

    print("\n[2] CLASSIFIER - macro F1 on VALIDATION (attack rows only):\n")
    base = macro_f1["All 60"]
    for name, score in macro_f1.items():
        print(f"    {name:<24}{score:.4f}   ({score - base:+.4f} vs all 60)")