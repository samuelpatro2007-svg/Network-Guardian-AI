"""
Phase 8 Step 7c - score finished flows with the two-stage models.

Flow -> compute_features -> is_scorable -> Preprocessor -> detector
(threshold from detection_rf.json, n_jobs=1) -> classifier on flagged
flows only -> tier: urgent (p >= 0.5), low (threshold <= p < 0.5), none.

Zero-duration flows are counted as skipped, not scored (training removed them).
"""

import json
from dataclasses import dataclass

import joblib
import numpy as np

from data_processing.data_loader import PROJECT_ROOT
from inference.flow_features import compute_features
from inference.preprocess import Preprocessor, is_scorable

MODELS_DIR = PROJECT_ROOT / "models"
URGENT = 0.5


@dataclass
class FlowResult:
    flow: object          # the Flow from flow_table (endpoints, packets, end_reason)
    p_attack: float
    tier: str             # "urgent", "low", "none"
    family: str           # "BENIGN" when not flagged
    features: dict        # the 53 raw features (logged for Step 8)


class FlowScorer:
    def __init__(self):
        from data_processing.data_loader import require
        for name, how in (("detection_rf.joblib", "python -m models.train_detection"),
                          ("classifier_rf.joblib", "python -m models.train_classifier")):
            require(MODELS_DIR / name, f"the trained model is missing: run {how} (see README)")
        self.pre = Preprocessor()
        self.detector = joblib.load(MODELS_DIR / "detection_rf.joblib")
        self.classifier = joblib.load(MODELS_DIR / "classifier_rf.joblib")
        # n_jobs=1: 3.66 ms per flow vs 7.5x slower with n_jobs=-1 (Phase 7)
        self.detector.n_jobs = self.classifier.n_jobs = 1

        with open(MODELS_DIR / "detection_rf.json") as f:
            det_meta = json.load(f)
        with open(MODELS_DIR / "classifier_rf.json") as f:
            clf_meta = json.load(f)
        self.threshold = det_meta["threshold"]
        self.urgent = URGENT            # config.yaml may set it (Phase 17)

        # Fail loudly on skew before scoring anything
        for name, meta in (("detector", det_meta), ("classifier", clf_meta)):
            if meta["features"] != self.pre.columns:
                raise ValueError(f"{name} feature order differs from Preprocessor")
        if list(self.detector.classes_) != [0, 1]:
            raise ValueError(f"detector classes {self.detector.classes_}, expected [0, 1]")

    def score_features(self, features):
        """Feature dicts -> (p_attack, tier, family) arrays."""
        if not features:
            empty = np.array([], dtype=object)
            return np.array([]), empty, empty
        X = self.pre.transform(features)
        proba = self.detector.predict_proba(X)[:, 1]
        flagged = proba >= self.threshold
        family = np.full(len(X), "BENIGN", dtype=object)
        if flagged.any():
            family[flagged] = self.classifier.predict(X[flagged])
        tier = np.where(proba >= self.urgent, "urgent", np.where(flagged, "low", "none"))
        return proba, tier, family

    def score_flows(self, flows):
        """Finished Flows -> (list of FlowResult, number skipped as zero-duration)."""
        kept, features = [], []
        for flow in flows:
            f = compute_features(flow.packets, flow.dport)
            if is_scorable(f):
                kept.append(flow)
                features.append(f)
        proba, tier, family = self.score_features(features)
        results = [FlowResult(fl, float(p), str(t), str(fam), f)
                   for fl, p, t, fam, f in zip(kept, proba, tier, family, features)]
        return results, len(flows) - len(kept)


if __name__ == "__main__":
    import time

    from inference.check_preprocess_real import (live_transform, load_models,
                                                 load_sample, two_stage_predict)
    from inference.flow_table import FlowTable
    from inference.packet_parser import ParsedPacket
    from models.features import model_features

    checks = {}
    scorer = FlowScorer()
    checks["models load; feature order and classes verified"] = True

    # 1. Packet-level flows: the HTTP flow (scorable) + a lone SYN (duration 0)
    T = 1_700_000_000.0
    C, S = ("10.0.0.1", 50000), ("10.0.0.2", 80)

    def pk(t, frm, to, payload, hdr, flags, window):
        return ParsedPacket(frm[0], to[0], frm[1], to[1], "TCP", t,
                            payload, hdr, flags, window)

    table = FlowTable()
    for row in [(0.000, C, S, 0, 40, "S", 64240), (0.010, S, C, 0, 40, "SA", 65160),
                (0.011, C, S, 0, 32, "A", 502), (0.012, C, S, 300, 32, "PA", 502),
                (0.050, S, C, 1460, 32, "A", 509), (0.051, S, C, 1460, 32, "A", 509),
                (0.052, S, C, 800, 32, "PA", 509), (0.053, C, S, 0, 32, "A", 501)]:
        table.add(pk(T + row[0], *row[1:]))
    table.add(pk(T + 1, ("10.0.0.7", 40000), ("10.0.0.2", 22), 0, 40, "S", 64240))
    flows = table.flush()

    results, skipped = scorer.score_flows(flows)
    checks["2 flows in -> 1 scored, 1 skipped (lone SYN, duration 0)"] = (
        len(flows) == 2 and len(results) == 1 and skipped == 1)
    r = results[0]
    checks["scored flow is the HTTP flow (dport 80, 8 packets)"] = (
        r.flow.dport == 80 and len(r.flow.packets) == 8)
    expected_tier = ("urgent" if r.p_attack >= URGENT
                     else "low" if r.p_attack >= scorer.threshold else "none")
    checks["tier matches p_attack; family BENIGN iff tier none"] = (
        0 <= r.p_attack <= 1 and r.tier == expected_tier
        and (r.family == "BENIGN") == (r.tier == "none"))
    checks["empty batch -> no results, 0 skipped"] = scorer.score_flows([]) == ([], 0)

    # 2. Reproduce Step 6 Check 2 exactly on the same 2,000 rows
    print("Loading the Step 6 sample (2,000 rows)...")
    df = load_sample()
    feats = df[model_features()].to_dict("records")
    start = time.perf_counter()
    proba, tier, family = scorer.score_features(feats)
    elapsed = time.perf_counter() - start

    detector, classifier, threshold = load_models()
    p_ref, _, fam_ref = two_stage_predict(live_transform(df), detector, classifier, threshold)
    checks["probabilities identical to Check 2 (all rows)"] = bool((proba == p_ref).all())
    checks["families identical to Check 2 (all rows)"] = bool((fam_ref == family).all())
    n_urgent, n_low = int((tier == "urgent").sum()), int((tier == "low").sum())
    checks[f"tiers: urgent {n_urgent} (expect 1482), low {n_low} (expect 43)"] = (
        n_urgent == 1482 and n_low == 43)

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")

    print(f"\nInfo: HTTP test flow -> p_attack {r.p_attack:.2f}, tier {r.tier}, "
          f"family {r.family} (synthetic flow, not a pass rule)")
    print(f"Info: 2,000 flows scored in {elapsed * 1000:.0f} ms "
          f"({elapsed * 1000 / 2000:.2f} ms per flow, one batch, n_jobs=1)")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
