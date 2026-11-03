"""
Phase 16 - model-based explanations: tree-path (Saabas) contributions of the
deployed detector Random Forest, implemented directly on the sklearn trees.

For one tree and one flow, follow the decision path root -> leaf. Each split on
feature f moves the node's attack fraction from v(parent) to v(child); that
change is credited to f. So  leaf value = v(root) + sum of the changes.
Averaged over the 100 trees (sklearn's predict_proba is the mean of the tree
leaf values):  p_attack = bias + sum_f contribution_f,  bias = mean v(root).
Exact by construction; the self-test checks it numerically (|diff| < 1e-6).

Caveat: Saabas contributions are path-dependent (not Shapley values); they show
how THIS forest's splits moved the probability for THIS flow.

Usage:  python -m explain.tree_contrib      self-test (additivity on 500 live flows)
"""

import joblib
import numpy as np
import pandas as pd

from data_processing.data_loader import PROJECT_ROOT
from inference.preprocess import Preprocessor
from models.features import model_features

MODEL_PATH = PROJECT_ROOT / "models" / "detection_rf.joblib"
TOP_K = 5
_cache = {}


def _model():
    if "rf" not in _cache:
        rf = joblib.load(MODEL_PATH)
        rf.n_jobs = 1
        trees = []
        for est in rf.estimators_:
            t = est.tree_
            v = t.value[:, 0, :]
            val = v[:, 1] / v.sum(axis=1)                 # attack fraction per node
            parent = np.full(t.node_count, -1)
            for side in (t.children_left, t.children_right):
                kids = np.flatnonzero(side >= 0)
                parent[side[kids]] = kids
            trees.append((est, val, parent, t.feature))
        _cache["rf"], _cache["trees"], _cache["pre"] = rf, trees, Preprocessor()
    return _cache["rf"], _cache["trees"], _cache["pre"]


def contributions(X):
    """X: preprocessed DataFrame (n x 53) -> (bias, contrib n x 53, p from predict_proba)."""
    rf, trees, _ = _model()
    Xv = np.asarray(X, dtype=np.float32)
    contrib = np.zeros((len(Xv), Xv.shape[1]))
    bias = 0.0
    for est, val, parent, feature in trees:
        rows, nodes = est.decision_path(Xv).nonzero()
        keep = nodes != 0                                  # every non-root node on a path
        rows, nodes = rows[keep], nodes[keep]
        par = parent[nodes]
        np.add.at(contrib, (rows, feature[par]), val[nodes] - val[par])
        bias += val[0]
    n = len(trees)
    Xdf = pd.DataFrame(Xv, columns=model_features())    # keep feature names (no sklearn warning)
    return bias / n, contrib / n, rf.predict_proba(Xdf)[:, 1]


def explain_flow(features, k=TOP_K):
    """53 raw features -> p, bias and the k largest contributions (+ raises p, - lowers it)."""
    _, _, pre = _model()
    X = pre.transform(features)
    bias, c, p = contributions(X)
    order = np.argsort(-np.abs(c[0]))[:k]
    cols = model_features()
    return {"p_attack": float(p[0]), "bias": float(bias), "sum_contributions": float(c[0].sum()),
            "top": [{"feature": cols[i], "value": float(features[cols[i]]),
                     "contribution": round(float(c[0][i]), 4)} for i in order]}


def _self_test():
    live = PROJECT_ROOT / "data" / "live"
    feats = model_features()
    parts = []
    for stamp, n in (("20261027_170042", 250), ("20261027_155523", 250)):   # scan + browsing
        d = pd.read_csv(live / f"live_{stamp}.csv")
        parts.append(d.sample(min(n, len(d)), random_state=42))
    d = pd.concat(parts, ignore_index=True)
    _, _, pre = _model()
    X = pre.transform(d[feats].to_dict("records"))
    bias, c, p = contributions(X)
    diff = np.abs(bias + c.sum(axis=1) - p)
    e = explain_flow(d.iloc[0][feats].to_dict())
    tops = [abs(t["contribution"]) for t in e["top"]]
    checks = {
        f"{len(d)} live flows ({(d.tier != 'none').sum()} alerts): max |bias + sum - p| = {diff.max():.1e} < 1e-6":
            len(d) == 500 and diff.max() < 1e-6,
        "p equals the CSV's p_attack (rounded to 4 dp)": np.allclose(np.round(p, 4), d.p_attack, atol=1e-4),
        "explain_flow: 5 features sorted by |contribution|, additive":
            len(tops) == 5 and tops == sorted(tops, reverse=True)
            and abs(e["bias"] + e["sum_contributions"] - e["p_attack"]) < 1e-6,
    }
    print(f"bias (mean root attack fraction) = {bias:.4f}")
    print(f"example flow p = {e['p_attack']:.3f}: " + ", ".join(f"{t['feature']} {t['contribution']:+.3f}" for t in e["top"]))
    for k_, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k_}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    _self_test()
