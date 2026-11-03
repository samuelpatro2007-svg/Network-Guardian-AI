"""
Turn raw flow features (from flow_features.py) into model input.

Repeats Phase 5's transform exactly:
  float32 -> signed log -> StandardScaler (train mean/std)

The scaler was fitted on 60 columns; the models use 53. StandardScaler treats
each column independently, so we keep only the 53 columns' mean/std.
"""

import joblib
import numpy as np
import pandas as pd

from data_processing.data_loader import PROJECT_ROOT
from features.feature_engineering import signed_log_inplace
from models.features import engineered_features, model_features

SCALER_PATH = PROJECT_ROOT / "models" / "scaler.joblib"


def is_scorable(features):
    """Training removed zero-duration flows (their rates were Inf)."""
    return features["flow_duration"] > 0


class Preprocessor:
    """Loads the scaler once; transforms one or many flows."""

    def __init__(self, scaler_path=SCALER_PATH):
        scaler = joblib.load(scaler_path)
        engineered = engineered_features()
        self.columns = model_features()
        if scaler.n_features_in_ != len(engineered):
            raise ValueError(f"Scaler expects {scaler.n_features_in_} columns, "
                             f"metadata lists {len(engineered)}")

        # float32 like sklearn's transform on float32 input, so live values
        # are bit-identical to the training parquet (not just close)
        idx = [engineered.index(c) for c in self.columns]
        self.mean = scaler.mean_[idx].astype(np.float32)
        self.scale = scaler.scale_[idx].astype(np.float32)

    def transform(self, flows):
        """flows: one feature dict or a list of them -> DataFrame (n x 53)."""
        if isinstance(flows, dict):
            flows = [flows]
        missing = sorted(set(self.columns) - set(flows[0]))
        if missing:
            raise KeyError(f"Missing features: {missing}")

        # Same dtype as training: float32 before the log
        X = np.array([[f[c] for c in self.columns] for f in flows], dtype=np.float32)
        X = signed_log_inplace(X)
        X = (X - self.mean) / self.scale
        return pd.DataFrame(X, columns=self.columns)


if __name__ == "__main__":
    from inference.flow_features import PacketInfo, compute_features

    pre = Preprocessor()
    print(f"Columns: {len(pre.columns)}  (target: 53)")

    # Same hand-made HTTP flow as flow_features.py
    test_flow = [
        PacketInfo(0.000, "fwd",    0, 40, "S",  64240),
        PacketInfo(0.010, "bwd",    0, 40, "SA", 65160),
        PacketInfo(0.011, "fwd",    0, 32, "A",  502),
        PacketInfo(0.012, "fwd",  300, 32, "PA", 502),
        PacketInfo(0.050, "bwd", 1460, 32, "A",  509),
        PacketInfo(0.051, "bwd", 1460, 32, "A",  509),
        PacketInfo(0.052, "bwd",  800, 32, "PA", 509),
        PacketInfo(0.053, "fwd",    0, 32, "A",  501),
    ]
    raw = compute_features(test_flow, destination_port=80)
    X = pre.transform(raw)

    checks = {}
    checks["shape is 1 x 53"] = X.shape == (1, 53)
    checks["column order matches model"] = list(X.columns) == pre.columns
    checks["all values finite"] = bool(np.isfinite(X.to_numpy()).all())

    # Reference: the full 60-column scaler with flags filled in, then drop flags
    scaler = joblib.load(SCALER_PATH)
    full = {c: raw.get(c, 0) for c in engineered_features()}
    X60 = signed_log_inplace(np.array([[full[c] for c in engineered_features()]],
                                      dtype=np.float32))
    ref = pd.DataFrame(scaler.transform(X60), columns=engineered_features())[pre.columns]
    max_diff = float(np.abs(ref.to_numpy() - X.to_numpy()).max())
    checks[f"equals 60-col scaler (max diff {max_diff:.1e})"] = max_diff < 1e-5

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")

    print("\nSample (raw -> scaled):")
    for c in ("destination_port", "flow_duration", "flow_bytes_per_s",
              "init_win_bytes_forward", "idle_mean"):
        print(f"  {c:<24}{raw[c]:>14,.1f}  ->  {X.at[0, c]:+.3f}")

    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
