import pandas as pd

from data_processing.data_loader import get_raw_files, iter_all_chunks, ENCODING
def get_columns(path):
    """Read only the header row of a CSV and return clean column names."""
    cols = pd.read_csv(path, nrows=0, encoding=ENCODING).columns
    return [c.strip() for c in cols]


def check_column_consistency():
    """Compare every file's columns against the first file's."""
    files = get_raw_files()
    reference = get_columns(files[0])
    print(f"Reference: {files[0].name} ({len(reference)} columns)\n")

    all_same = True
    for f in files[1:]:
        cols = get_columns(f)
        if cols == reference:
            print(f"  [OK]   {f.name}")
        else:
            all_same = False
            missing = sorted(set(reference) - set(cols))
            extra = sorted(set(cols) - set(reference))
            print(f"  [DIFF] {f.name}")
            print(f"         missing: {missing}")
            print(f"         extra  : {extra}")

    return all_same, reference



def column_profile():
    """Stream all rows and record min and max for every numeric column."""
    mins = None
    maxs = None

    for _, chunk in iter_all_chunks():
        num = chunk.select_dtypes(include="number")
        if mins is None:
            mins, maxs = num.min(), num.max()
        else:
            mins = pd.concat([mins, num.min()], axis=1).min(axis=1)
            maxs = pd.concat([maxs, num.max()], axis=1).max(axis=1)

    profile = pd.DataFrame({"min": mins, "max": maxs})
    profile["constant"] = profile["min"] == profile["max"]
    return profile


if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Data Inspector")
    print("=" * 70)

    print("\n[1] Column consistency across files\n")
    all_same, columns = check_column_consistency()
    print("\n  Result:", "All files match" if all_same else "Files DIFFER")

    print(f"\n[2] All {len(columns)} column names\n")
    for i, col in enumerate(columns, start=1):
        print(f"  {i:>2}. {col}")
            
    print("\n[3] Column profile (streaming all rows...)\n")
    profile = column_profile()

    constant = profile[profile["constant"]]
    print(f"  Constant columns ({len(constant)}) - same value in every row:")
    for col, row in constant.iterrows():
        print(f"    {col:<30} always = {row['min']}")

    negative = profile[profile["min"] < 0]
    print(f"\n  Columns with negative values ({len(negative)}):")
    for col, row in negative.iterrows():
        print(f"    {col:<30} min = {row['min']}")

    infinite = profile[profile["max"] == float("inf")]
    print(f"\n  Columns containing Infinity ({len(infinite)}):")
    for col in infinite.index:
        print(f"    {col}")