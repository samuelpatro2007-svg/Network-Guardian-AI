import numpy as np
import pandas as pd

from data_processing.data_loader import iter_all_chunks

# -1 in these columns means "no window info" - a valid value, not an error
ALLOWED_NEGATIVE = ["Init_Win_bytes_forward", "Init_Win_bytes_backward"]

def count_bad_values():
    """Stream all rows and count NaN, Infinity and negatives per column."""
    nan_counts = inf_counts = neg_counts = None
    total_rows = 0
    bad_rows = 0   # rows containing at least one NaN or Infinity

    for _, chunk in iter_all_chunks():
        num = chunk.select_dtypes(include="number")
        is_nan = num.isna()
        is_inf = np.isinf(num)

        if nan_counts is None:
            nan_counts = is_nan.sum()
            inf_counts = is_inf.sum()
            neg_counts = (num < 0).sum()
        else:
            nan_counts = nan_counts.add(is_nan.sum(), fill_value=0)
            inf_counts = inf_counts.add(is_inf.sum(), fill_value=0)
            neg_counts = neg_counts.add((num < 0).sum(), fill_value=0)

        total_rows += len(chunk)
        bad_rows += (is_nan | is_inf).any(axis=1).sum()

    report = pd.DataFrame({
        "NaN": nan_counts,
        "Infinity": inf_counts,
        "Negative": neg_counts,
    }).astype(int)
    return report, total_rows, bad_rows



def bad_rows_by_label():
    """For each label, count rows that would be dropped during cleaning."""
    totals, nan_inf, negative, either = {}, {}, {}, {}

    def add(store, labels):
        for label, c in labels.value_counts().items():
            store[label] = store.get(label, 0) + c

    for _, chunk in iter_all_chunks():
        num = chunk.select_dtypes(include="number")
        nan_inf_mask = (num.isna() | np.isinf(num)).any(axis=1)
        neg_mask = (num.drop(columns=ALLOWED_NEGATIVE) < 0).any(axis=1)

        add(totals, chunk["Label"])
        add(nan_inf, chunk.loc[nan_inf_mask, "Label"])
        add(negative, chunk.loc[neg_mask, "Label"])
        add(either, chunk.loc[nan_inf_mask | neg_mask, "Label"])

    result = pd.DataFrame({
        "Total": pd.Series(totals),
        "NaN/Inf": pd.Series(nan_inf),
        "Negative": pd.Series(negative),
        "Would_drop": pd.Series(either),
    }).fillna(0).astype(int)
    result["Pct_lost"] = 100 * result["Would_drop"] / result["Total"]
    return result.sort_values("Total", ascending=False)



def duplicate_report():
    """Find exact duplicate rows and label conflicts across ALL files."""
    row_hashes, feature_hashes, labels = [], [], []

    for _, chunk in iter_all_chunks():
        row_hashes.append(pd.util.hash_pandas_object(chunk, index=False).to_numpy())
        features = chunk.drop(columns="Label")
        feature_hashes.append(pd.util.hash_pandas_object(features, index=False).to_numpy())
        labels.append(chunk["Label"].astype(str).to_numpy())

    df = pd.DataFrame({
        "row_hash": np.concatenate(row_hashes),
        "feature_hash": np.concatenate(feature_hashes),
        "label": np.concatenate(labels),
    })

    # Exact duplicates: same features AND same label
    is_dup = df["row_hash"].duplicated()
    dup_by_label = df.loc[is_dup, "label"].value_counts()

    # Conflicts: same features but more than one label
    labels_per_feature = df.groupby("feature_hash")["label"].nunique()
    conflict_hashes = labels_per_feature[labels_per_feature > 1].index
    conflict_rows = df["feature_hash"].isin(conflict_hashes)
    conflict_by_label = df.loc[conflict_rows, "label"].value_counts()

    return len(df), is_dup.sum(), dup_by_label, conflict_rows.sum(), conflict_by_label


if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Data Quality")
    print("=" * 70)

    print("\n[1] Bad values per column (streaming all rows...)\n")
    report, total_rows, bad_rows = count_bad_values()

    problems = report[(report > 0).any(axis=1)]
    print(f"  {'Column':<28}{'NaN':>8}{'Infinity':>10}{'Negative':>10}")
    print("  " + "-" * 56)
    for col, row in problems.iterrows():
        print(f"  {col:<28}{row['NaN']:>8,}{row['Infinity']:>10,}{row['Negative']:>10,}")

    pct = 100 * bad_rows / total_rows
    print(f"\n  Rows with NaN or Infinity: {bad_rows:,} of {total_rows:,} ({pct:.3f}%)")
        
    print("\n[2] Rows that would be dropped, by label (streaming...)\n")
    by_label = bad_rows_by_label()
    print(f"  {'Label':<30}{'Total':>11}{'NaN/Inf':>9}{'Negative':>10}{'Drop':>7}{'% lost':>9}")
    print("  " + "-" * 74)
    for r in by_label.itertuples():
        print(f"  {r.Index:<30}{r.Total:>11,}{r._2:>9,}"
              f"{r.Negative:>10,}{r.Would_drop:>7,}{r.Pct_lost:>8.2f}%")

    total_drop = by_label["Would_drop"].sum()
    print(f"\n  Total rows that would be dropped: {total_drop:,} "
          f"({100 * total_drop / by_label['Total'].sum():.3f}%)")
        
    print("\n[3] Duplicate rows across all files (streaming...)\n")
    total, n_dup, dup_by_label, n_conflict, conflict_by_label = duplicate_report()

    print(f"  Exact duplicate rows: {n_dup:,} of {total:,} ({100 * n_dup / total:.2f}%)\n")
    for label, count in dup_by_label.items():
        print(f"    {label:<30}{count:>10,}")

    print(f"\n  Rows with conflicting labels: {n_conflict:,}\n")
    for label, count in conflict_by_label.items():
        print(f"    {label:<30}{count:>10,}")