import re
import numpy as np
import pandas as pd

from data_processing.data_loader import RAW_DIR, PROCESSED_DIR, iter_chunks, iter_all_chunks

CONSTANT_COLUMNS = [
    "Bwd PSH Flags", "Bwd URG Flags",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
]
DUPLICATE_COLUMNS = ["Fwd Header Length.1"]

# -1 here means "no window info" - valid, so never repaired
# (names are already cleaned when this is used)
ALLOWED_NEGATIVE = ["init_win_bytes_forward", "init_win_bytes_backward"]

def clean_column_name(name):
    """'Flow Bytes/s' -> 'flow_bytes_per_s'"""
    name = name.strip().lower().replace("/", "_per_")
    name = re.sub(r"[^a-z0-9]+", "_", name)   # any other symbol or space -> _
    return name.strip("_")


def fix_labels(chunk):
    """Plan step 1: repair the broken dash in the web-attack labels."""
    chunk["Label"] = chunk["Label"].str.replace("ï¿½", "-", regex=False).str.strip()
    return chunk



def drop_nan_inf(chunk):
    """Plan step 4: remove rows containing NaN or Infinity."""
    num = chunk.select_dtypes(include="number")
    bad = (num.isna() | np.isinf(num)).any(axis=1)
    return chunk.loc[~bad].copy(), int(bad.sum())


def repair_negatives(chunk):
    """Plan step 5: set impossible negative values to 0 (row is kept)."""
    cols = [c for c in chunk.select_dtypes(include="number").columns
            if c not in ALLOWED_NEGATIVE]
    negative = chunk[cols] < 0
    rows_repaired = int(negative.any(axis=1).sum())
    chunk[cols] = chunk[cols].mask(negative, 0)
    return chunk, rows_repaired



def clean_chunk(chunk):
    """Apply plan steps 1-5 to one chunk."""
    chunk = fix_labels(chunk)
    chunk = fix_columns(chunk)
    chunk, n_dropped = drop_nan_inf(chunk)
    chunk, n_repaired = repair_negatives(chunk)
    return chunk, n_dropped, n_repaired


def build_keep_mask():
    """Pass 1: decide which rows survive duplicate and conflict removal."""
    row_hashes, feature_hashes, labels = [], [], []

    for _, chunk in iter_all_chunks():
        chunk, _, _ = clean_chunk(chunk)
        row_hashes.append(pd.util.hash_pandas_object(chunk, index=False).to_numpy())
        features = chunk.drop(columns="label")
        feature_hashes.append(pd.util.hash_pandas_object(features, index=False).to_numpy())
        labels.append(chunk["label"].astype(str).to_numpy())

    df = pd.DataFrame({
        "row_hash": np.concatenate(row_hashes),
        "feature_hash": np.concatenate(feature_hashes),
        "label": np.concatenate(labels),
    })

    # Plan step 6: keep the first copy of each identical row
    is_dup = df["row_hash"].duplicated()

    # Plan step 7: drop every row whose features appear with 2+ labels
    labels_per_feature = df.groupby("feature_hash")["label"].nunique()
    conflict_hashes = labels_per_feature[labels_per_feature > 1].index
    is_conflict = df["feature_hash"].isin(conflict_hashes)

    keep = ~(is_dup | is_conflict)
    n_dup = int(is_dup.sum())
    n_conflict = int((is_conflict & ~is_dup).sum())   # don't count twice
    return keep.to_numpy(), n_dup, n_conflict


def write_clean_dataset(keep, output_path):
    """Pass 2: re-clean every chunk, keep marked rows, append to one CSV."""
    position = 0
    rows_written = 0
    label_counts = {}
    first = True

    for _, chunk in iter_all_chunks():
        chunk, _, _ = clean_chunk(chunk)
        n = len(chunk)
        chunk = chunk[keep[position:position + n]]   # this chunk's slice of the mask
        position += n

        chunk.to_csv(output_path, mode="w" if first else "a",
                     header=first, index=False)
        first = False

        rows_written += len(chunk)
        for label, c in chunk["label"].value_counts().items():
            label_counts[label] = label_counts.get(label, 0) + c

    return rows_written, label_counts


def fix_columns(chunk):
    """Plan steps 2-3: drop useless columns, then standardise names."""
    chunk = chunk.drop(columns=CONSTANT_COLUMNS + DUPLICATE_COLUMNS)
    chunk.columns = [clean_column_name(c) for c in chunk.columns]
    return chunk

if __name__ == "__main__":
    import time

    print("=" * 70)
    print("NETWORK GUARDIAN AI - Data Cleaning")
    print("=" * 70)

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    output_path = PROCESSED_DIR / "cicids2017_clean.csv"
    start = time.time()

    print("\nPass 1: finding duplicates and conflicts...")
    keep, n_dup, n_conflict = build_keep_mask()
    print(f"  Duplicate rows to remove   : {n_dup:,}")
    print(f"  Conflicting rows to remove : {n_conflict:,}")
    print(f"  Rows to keep               : {keep.sum():,}")

    print("\nPass 2: writing clean dataset...")
    rows_written, label_counts = write_clean_dataset(keep, output_path)

    size_mb = output_path.stat().st_size / (1024 * 1024)
    print(f"  Saved: {output_path}")
    print(f"  Rows written: {rows_written:,}  |  Size: {size_mb:.1f} MB")
    print(f"  Time: {time.time() - start:.1f} s")

    print("\n  Final label counts:")
    for label, c in sorted(label_counts.items(), key=lambda x: -x[1]):
        print(f"    {label:<30}{c:>10,}")

    print("\n[SUCCESS] Clean dataset saved. data/raw/ was not modified.")