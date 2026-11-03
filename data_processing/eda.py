import time

import matplotlib
matplotlib.use("Agg")   # save charts to files instead of opening windows
import matplotlib.pyplot as plt
import pandas as pd

from data_processing.data_loader import (
    PROJECT_ROOT, PROCESSED_DIR, iter_chunks, optimize_dtypes,
)

CLEAN_FILE = PROCESSED_DIR / "cicids2017_clean.csv"
FIGURES_DIR = PROJECT_ROOT / "reports" / "figures"


def load_clean_data():
    """Load the cleaned dataset in chunks, shrinking each one as it arrives."""
    from data_processing.data_loader import require
    require(CLEAN_FILE, "run python -m data_processing.data_cleaning first (needs the dataset in data/raw/)")
    chunks = [optimize_dtypes(chunk) for chunk in iter_chunks(CLEAN_FILE)]
    df = pd.concat(chunks, ignore_index=True)
    df["label"] = df["label"].astype("category")
    return df


def plot_class_distribution(df):
    """Horizontal bar chart of rows per class, on a log scale."""
    counts = df["label"].value_counts().sort_values()

    fig, ax = plt.subplots(figsize=(10, 7))
    ax.barh(counts.index.astype(str), counts.values)
    ax.set_xscale("log")
    ax.set_xlim(right=counts.max() * 5)   # room for the largest label
    for i, value in enumerate(counts.values):
        ax.text(value * 1.1, i, f"{value:,}", va="center", fontsize=9)

    ax.set_xlabel("Number of rows (log scale)")
    ax.set_title("CIC-IDS2017 class distribution after cleaning")
    fig.tight_layout()

    path = FIGURES_DIR / "class_distribution.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path



def find_correlated_pairs(df, threshold=0.95, sample_size=500_000):
    """Return the correlation matrix and all feature pairs with |r| >= threshold."""
    numeric = df.select_dtypes(include="number")
    sample = numeric.sample(n=min(sample_size, len(numeric)), random_state=42)
    corr = sample.corr()

    pairs = []
    cols = corr.columns
    for i in range(len(cols)):
        for j in range(i + 1, len(cols)):   # upper triangle only: skip self and repeats
            r = corr.iat[i, j]
            if abs(r) >= threshold:
                pairs.append((cols[i], cols[j], r))

    pairs.sort(key=lambda p: -abs(p[2]))
    return corr, pairs


def plot_correlation_heatmap(corr):
    """Colour grid of every feature's correlation with every other feature."""
    fig, ax = plt.subplots(figsize=(14, 12))
    im = ax.imshow(corr.values, cmap="coolwarm", vmin=-1, vmax=1)

    ax.set_xticks(range(len(corr.columns)))
    ax.set_yticks(range(len(corr.columns)))
    ax.set_xticklabels(corr.columns, rotation=90, fontsize=6)
    ax.set_yticklabels(corr.columns, fontsize=6)
    fig.colorbar(im, ax=ax, shrink=0.8, label="Correlation")
    ax.set_title("Feature correlation (500k-row sample)")
    fig.tight_layout()

    path = FIGURES_DIR / "correlation_heatmap.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path



def check_identical_pairs(df, pairs, min_r=0.999):
    """For very-high-correlation pairs, measure how often the values are exactly equal."""
    results = []
    for a, b, r in pairs:
        if abs(r) >= min_r:
            pct_equal = (df[a] == df[b]).mean() * 100
            results.append((a, b, r, pct_equal))
    results.sort(key=lambda x: -x[3])
    return results

if __name__ == "__main__":
    print("=" * 70)
    print("NETWORK GUARDIAN AI - Exploratory Data Analysis")
    print("=" * 70)

    FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    print("\n[1] Loading clean dataset...")
    start = time.time()
    df = load_clean_data()
    mem_mb = df.memory_usage(deep=True).sum() / (1024 * 1024)
    print(f"  Shape : {df.shape[0]:,} rows x {df.shape[1]} columns")
    print(f"  Memory: {mem_mb:,.1f} MB")
    print(f"  Time  : {time.time() - start:.1f} s")

    print("\n[2] Class balance\n")
    counts = df["label"].value_counts()
    for label, c in counts.items():
        print(f"  {label:<30}{c:>10,}  {100 * c / len(df):7.3f}%")

    path = plot_class_distribution(df)
    print(f"\n  Chart saved: {path}")
        
    print("\n[3] Highly correlated feature pairs (|r| >= 0.95)\n")
    corr, pairs = find_correlated_pairs(df)
    for a, b, r in pairs:
        print(f"  {r:+.3f}  {a:<30} <-> {b}")
    print(f"\n  Total pairs: {len(pairs)}")

    path = plot_correlation_heatmap(corr)
    print(f"  Heatmap saved: {path}")
        
    print("\n[4] Are the r >= 0.999 pairs really identical? (all rows)\n")
    print(f"  {'% equal':>8}   {'r':>6}   pair")
    print("  " + "-" * 70)
    for a, b, r, pct in check_identical_pairs(df, pairs):
        tag = "  <- TRUE COPY" if pct >= 99.99 else ""
        print(f"  {pct:7.2f}%  {r:+.3f}   {a} <-> {b}{tag}")