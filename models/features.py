"""Single source of truth: which features the models use."""

import json

from data_processing.data_loader import PROJECT_ROOT
from inference.flow_features import DROPPED_FLAG_FEATURES

METADATA_PATH = PROJECT_ROOT / "models" / "feature_metadata.json"


def engineered_features():
    """All 60 features from Phase 5, in the order the scaler was fitted."""
    with open(METADATA_PATH) as f:
        return json.load(f)["feature_columns"]


def model_features():
    """The 53 features the models use (the 7 flag features removed)."""
    return [c for c in engineered_features() if c not in DROPPED_FLAG_FEATURES]