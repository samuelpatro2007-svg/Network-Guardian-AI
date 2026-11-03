import time
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib
from data_processing.data_loader import PROJECT_ROOT, PROCESSED_DIR
from data_processing.eda import load_clean_data

# Proven >= 99.99% identical to another column in eda.py step [4].
# For each pair, we keep the first name and drop the second.
COPY_COLUMNS = [
    "subflow_fwd_packets",    # = total_fwd_packets
    "subflow_bwd_packets",    # = total_backward_packets
    "subflow_fwd_bytes",      # = total_length_of_fwd_packets
    "subflow_bwd_bytes",      # = total_length_of_bwd_packets
    "avg_fwd_segment_size",   # = fwd_packet_length_mean
    "avg_bwd_segment_size",   # = bwd_packet_length_mean
    "syn_flag_count",         # = fwd_psh_flags
    "cwe_flag_count",         # = fwd_urg_flags
    "ece_flag_count",         # = rst_flag_count
]

# Original label -> attack family (used for threat classification)
FAMILY_MAP = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "Heartbleed": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
}

TARGET_COLUMNS = ["label", "attack_family", "is_attack"]

FEATURES_DIR = PROCESSED_DIR / "features"
MODELS_DIR = PROJECT_ROOT / "models"

def drop_copy_columns(df):
    """Remove columns that duplicate another column's values."""
    missing = [c for c in COPY_COLUMNS if c not in df.columns]
    if missing:
        raise KeyError(f"Expected columns not found: {missing}")
    return df.drop(columns=COPY_COLUMNS)



def remove_duplicates_and_conflicts(df):
    """De-duplicate at the precision the model will train on (float32)."""
    feature_cols = [c for c in df.columns if c != "label"]

    # Exact duplicates: same features AND same label, so keep the first
    is_dup = df.duplicated()

    # Conflicts: same features but more than one label, so drop all of them
    feature_hash = pd.util.hash_pandas_object(df[feature_cols], index=False).to_numpy()
    labels_per_hash = df["label"].astype(str).groupby(feature_hash).nunique()
    conflict_hashes = labels_per_hash[labels_per_hash > 1].index
    is_conflict = pd.Series(feature_hash).isin(conflict_hashes).to_numpy()

    remove = is_dup.to_numpy() | is_conflict
    removed_by_label = df.loc[remove, "label"].value_counts()
    removed_by_label = removed_by_label[removed_by_label > 0]

    df = df.loc[~remove].reset_index(drop=True)
    n_dup = int(is_dup.sum())
    n_conflict = int((is_conflict & ~is_dup.to_numpy()).sum())
    return df, n_dup, n_conflict, removed_by_label



def add_target_columns(df):
    """Add a binary target (is_attack) and a family target (attack_family)."""
    labels = df["label"].astype(str)

    unmapped = set(labels.unique()) - set(FAMILY_MAP)
    if unmapped:
        raise KeyError(f"Labels missing from FAMILY_MAP: {unmapped}")

    df["attack_family"] = labels.map(FAMILY_MAP).astype("category")
    df["is_attack"] = (labels != "BENIGN").astype("int8")
    return df



def split_train_test(df, test_size=0.2, random_state=42):
    """Stratified split: every attack family keeps the same % in train and test."""
    train_df, test_df = train_test_split(
        df,
        test_size=test_size,
        stratify=df["attack_family"],
        random_state=random_state,
    )
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True)



def get_feature_columns(df):
    """Every column except the target (answer) columns."""
    return [c for c in df.columns if c not in TARGET_COLUMNS]


def signed_log_inplace(x):
    """sign(x) * log(1 + |x|), computed in place to save memory."""
    signs = np.sign(x)
    np.abs(x, out=x)
    np.log1p(x, out=x)
    x *= signs
    return x


def scale_features(train_df, test_df):
    """Signed-log transform, then StandardScaler fitted on TRAIN ONLY."""
    feature_cols = get_feature_columns(train_df)
    scaler = StandardScaler(copy=False)

    X_train = signed_log_inplace(train_df[feature_cols].to_numpy(dtype=np.float32))
    X_train = scaler.fit_transform(X_train)        # learn mean/std from train

    X_test = signed_log_inplace(test_df[feature_cols].to_numpy(dtype=np.float32))
    X_test = scaler.transform(X_test)              # reuse train's mean/std

    def rebuild(X, original):
        out = pd.DataFrame(X, columns=feature_cols)
        for col in TARGET_COLUMNS:
            out[col] = original[col]
        return out

    return rebuild(X_train, train_df), rebuild(X_test, test_df), scaler, feature_cols



def save_outputs(train_df, test_df, scaler, feature_cols):
    """Save the datasets, the fitted scaler, and a record of every setting."""
    FEATURES_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    paths = {
        "train": FEATURES_DIR / "train.parquet",
        "test": FEATURES_DIR / "test.parquet",
        "scaler": MODELS_DIR / "scaler.joblib",
        "metadata": MODELS_DIR / "feature_metadata.json",
    }

    train_df.to_parquet(paths["train"], index=False)
    test_df.to_parquet(paths["test"], index=False)
    joblib.dump(scaler, paths["scaler"])

    metadata = {
        "feature_columns": feature_cols,        # the ORDER matters for the model
        "target_columns": TARGET_COLUMNS,
        "family_map": FAMILY_MAP,
        "dropped_copy_columns": COPY_COLUMNS,
        "transform": "signed_log(x) = sign(x)*log1p(|x|), then StandardScaler fit on train only",
        "test_size": 0.2,
        "random_state": 42,
        "train_rows": len(train_df),
        "test_rows": len(test_df),
    }
    with open(paths["metadata"], "w") as f:
        json.dump(metadata, f, indent=2)

    return paths

if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Feature Engineering")
    print("=" * 70)

    print("\n[1] Loading clean dataset...")
    start = time.time()
    df = load_clean_data()
    print(f"  Shape: {df.shape[0]:,} rows x {df.shape[1]} columns "
          f"({time.time() - start:.1f} s)")

    print("\n[2] Dropping copy columns...")
    df = drop_copy_columns(df)
    print(f"  Features: {df.shape[1] - 1}  (+ 1 label column)")

    print("\n[3] Removing float32 duplicates and conflicts...")
    rows_before = len(df)
    df, n_dup, n_conflict, removed = remove_duplicates_and_conflicts(df)
    print(f"  Duplicates removed : {n_dup:,}")
    print(f"  Conflicts removed  : {n_conflict:,}")
    print(f"  Rows: {rows_before:,} -> {len(df):,}")

    print("\n  Removed by label:")
    for label, c in removed.items():
        print(f"    {label:<30}{c:>8,}")

    print("\n  Rare classes now:")
    counts = df["label"].value_counts()
    for label in ["Heartbleed", "Infiltration", "Web Attack - Sql Injection",
                  "Web Attack - XSS", "Bot"]:
        print(f"    {label:<30}{counts.get(label, 0):>8,}")

    print(f"\n  Safety check - duplicates left: {df.duplicated().sum()}")
        
    print("\n[4] Adding target columns...")
    df = add_target_columns(df)

    print("\n  is_attack (detection engine):")
    for value, c in df["is_attack"].value_counts().sort_index().items():
        name = "attack" if value == 1 else "benign"
        print(f"    {value} = {name:<8}{c:>12,}  {100 * c / len(df):6.2f}%")

    print("\n  attack_family (threat classification):")
    for family, c in df["attack_family"].value_counts().items():
        print(f"    {family:<15}{c:>12,}  {100 * c / len(df):7.3f}%")
            
    print("\n[5] Stratified train/test split (80/20)...")
    train_df, test_df = split_train_test(df)
    print(f"  Train: {len(train_df):,} rows   Test: {len(test_df):,} rows")

    print(f"\n    {'Family':<15}{'Train':>12}{'Test':>10}{'Test %':>9}")
    print("    " + "-" * 46)
    train_counts = train_df["attack_family"].value_counts()
    test_counts = test_df["attack_family"].value_counts()
    for family in train_counts.index:
        tr, te = train_counts[family], test_counts[family]
        print(f"    {family:<15}{tr:>12,}{te:>10,}{100 * te / (tr + te):>8.1f}%")

    del df   # free memory: train_df and test_df now hold all the data
        
    print("\n[6] Scaling features (signed log + StandardScaler)...")
    example = "flow_bytes_per_s"
    raw = train_df[example]
    print(f"  Before - {example}: min {raw.min():,.0f}  max {raw.max():,.0f}  "
          f"mean {raw.mean():,.0f}")

    train_df, test_df, scaler, feature_cols = scale_features(train_df, test_df)

    for name, part in [("Train", train_df), ("Test ", test_df)]:
        X = part[feature_cols]
        print(f"  After  - {name}: overall mean {X.values.mean():+.4f}   "
              f"overall std {X.values.std():.4f}")
    print(f"  {len(feature_cols)} features scaled. Targets untouched: {TARGET_COLUMNS}")
        
    print("\n[7] Saving outputs...")
    paths = save_outputs(train_df, test_df, scaler, feature_cols)
    for name, path in paths.items():
        size_mb = path.stat().st_size / (1024 * 1024)
        print(f"  {name:<9}{size_mb:>8.1f} MB   {path.relative_to(PROJECT_ROOT)}")

    print("\n  Verifying by reloading test.parquet...")
    reloaded = pd.read_parquet(paths["test"])
    same_shape = reloaded.shape == test_df.shape
    print(f"  Shape {reloaded.shape} matches: {same_shape}")
    print(f"  Feature dtype: {reloaded[feature_cols[0]].dtype}   "
          f"attack_family dtype: {reloaded['attack_family'].dtype}")

    print(f"\n[SUCCESS] Feature engineering complete in {time.time() - start:.1f} s")