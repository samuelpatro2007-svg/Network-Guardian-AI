"""
Phase 16 - simple per-alert explanations: which features are furthest from benign.

For each of the 53 model features (in the model's input space: signed log +
scaling), the BENIGN training rows' mean and std are computed ONCE and saved to
models/benign_profile.json (with the raw benign median for display). An alert's
explanation = its 5 features with the largest |z| = |x - benign mean| / benign std.

Caveat (say this in the viva): this is distance from typical benign traffic, NOT
the model's own attribution (not SHAP); a feature can be unusual yet unused by
the forest.

Usage:  python -m explain.benign_distance --build   compute + save the profile
        python -m explain.benign_distance           self-test on a W-3 scan flow
"""

import argparse
import json

import numpy as np
import pandas as pd

from data_processing.data_loader import PROCESSED_DIR, PROJECT_ROOT
from inference.check_live_vs_training import to_raw
from inference.preprocess import Preprocessor
from models.features import model_features

PROFILE_PATH = PROJECT_ROOT / "models" / "benign_profile.json"
TOP_K = 5
_pre = None
_profile = None


def build_profile():
    pre, feats = Preprocessor(), model_features()
    t = pd.read_parquet(PROCESSED_DIR / "features" / "train.parquet", columns=feats + ["is_attack"])
    b = t[t.is_attack == 0]
    prof = {"n_benign_rows": int(len(b)), "features": {}}
    for c in feats:
        x = b[c].to_numpy(np.float64)
        prof["features"][c] = {"mean": float(x.mean()), "std": float(x.std()),
                               "raw_median": float(np.median(to_raw(x, pre, c)))}
    PROFILE_PATH.write_text(json.dumps(prof, indent=1))
    return prof


def explain(features, k=TOP_K):
    """features: dict of the 53 raw features -> list of the k features furthest from benign."""
    global _pre, _profile
    _pre = _pre or Preprocessor()
    _profile = _profile or json.loads(PROFILE_PATH.read_text())
    z_in = _pre.transform(features).iloc[0]
    out = []
    for c, p in _profile["features"].items():
        z = (float(z_in[c]) - p["mean"]) / p["std"] if p["std"] > 0 else 0.0
        out.append({"feature": c, "value": float(features[c]), "benign_median": p["raw_median"],
                    "z": round(z, 2)})
    return sorted(out, key=lambda d: -abs(d["z"]))[:k]


def _self_test():
    flows = pd.read_csv(PROJECT_ROOT / "data" / "live" / "live_20261027_161038.csv", nrows=1)
    feats = flows.iloc[0][model_features()].to_dict()
    top = explain(feats)
    again = explain(feats)
    zs = [abs(d["z"]) for d in top]
    checks = {
        f"profile from {_profile['n_benign_rows']:,} benign rows, 53 features":
            len(_profile["features"]) == 53 and _profile["n_benign_rows"] > 1_000_000,
        "W-3 scan flow -> 5 features, sorted by |z| descending": len(top) == 5 and zs == sorted(zs, reverse=True),
        "deterministic (same input -> same output)": top == again,
        "all z finite": all(np.isfinite(zs)),
    }
    print("W-3 scan flow (SYN -> RST) explanation:")
    for d in top:
        print(f"  {d['feature']:<28} value {d['value']:>12,.1f}  benign median {d['benign_median']:>12,.1f}  z {d['z']:+.2f}")
    for k_, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k_}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    if ap.parse_args().build or not PROFILE_PATH.exists():
        p = build_profile()
        print(f"saved {PROFILE_PATH.name} ({p['n_benign_rows']:,} benign rows)")
    _self_test()
