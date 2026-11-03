from pathlib import Path
import pandas as pd
import numpy as np

# Project folder paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "raw"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"

DATASET_URL = "https://www.unb.ca/cic/datasets/ids-2017.html"
CHUNKSIZE = 100_000      # rows per chunk
ENCODING = "latin-1"     # can read every byte, so it never crashes on odd characters


def require(path, how):
    """Stop with a clear message (not a traceback) if a dataset file or model is missing."""
    path = Path(path)
    if not path.exists():
        rel = path.relative_to(PROJECT_ROOT) if path.is_relative_to(PROJECT_ROOT) else path
        raise SystemExit(f"Missing {rel}\n  -> {how}")
    return path


def get_raw_files():
    """Return a sorted list of all CSV files in data/raw/."""
    files = sorted(RAW_DIR.glob("*.csv"))
    if not files:
        raise SystemExit(
            f"No CIC-IDS2017 CSV files in {RAW_DIR.relative_to(PROJECT_ROOT)}/\n"
            f"  -> download MachineLearningCSV.zip (the 8 *.pcap_ISCX.csv files) from {DATASET_URL}\n"
            f"     and unzip the CSV files into data/raw/ (see README, Quick start)")
    return files



def count_rows(path):
    """Count data rows (excluding the header) by counting newlines."""
    newlines = 0
    last_byte = b""
    with open(path, "rb") as f:
        while True:
            block = f.read(1024 * 1024)   # read 1 MB at a time
            if not block:
                break
            newlines += block.count(b"\n")
            last_byte = block[-1:]

    # If the last line has no newline at the end, it still counts as a row
    if last_byte and last_byte != b"\n":
        newlines += 1

    return newlines - 1   # subtract the header line


def iter_chunks(path, chunksize=CHUNKSIZE):
    """Yield one DataFrame chunk at a time, with clean column names."""
    reader = pd.read_csv(path, chunksize=chunksize, encoding=ENCODING, low_memory=False)
    for chunk in reader:
        chunk.columns = chunk.columns.str.strip()   # " Label" -> "Label"
        yield chunk
        


def optimize_dtypes(df):
    """Downcast numeric columns to smaller types to save memory."""
    float_cols = df.select_dtypes(include=["float64"]).columns
    df[float_cols] = df[float_cols].astype(np.float32)

    for col in df.select_dtypes(include=["int64"]).columns:
        df[col] = pd.to_numeric(df[col], downcast="integer")

    return df



def iter_all_chunks(chunksize=CHUNKSIZE, downcast=False):
    """Yield (file_name, chunk) for every chunk of every raw file."""
    for path in get_raw_files():
        for chunk in iter_chunks(path, chunksize):
            if downcast:
                chunk = optimize_dtypes(chunk)
            yield path.name, chunk

if __name__ == "__main__":
    import time

    print("=" * 95)
    print("NETWORK GUARDIAN AI - Data Loader")
    print("=" * 95)
    print("Raw data folder:", RAW_DIR, "\n")

    files = get_raw_files()
    expected_rows = 0
    for f in files:
        size_mb = f.stat().st_size / (1024 * 1024)
        rows = count_rows(f)
        expected_rows += rows
        print(f"  {f.name:<62} {size_mb:8.1f} MB  {rows:>10,} rows")

    print(f"\nVerifying chunked streaming of {expected_rows:,} rows...")
    start = time.time()
    streamed_rows = sum(len(chunk) for _, chunk in iter_all_chunks())
    print(f"  Streamed {streamed_rows:,} rows in {time.time() - start:.1f} s")

    if streamed_rows == expected_rows:
        print("\n[SUCCESS] Data loader ready. data/raw/ was not modified.")
    else:
        print(f"\n[WARNING] Row mismatch: expected {expected_rows:,}, got {streamed_rows:,}")