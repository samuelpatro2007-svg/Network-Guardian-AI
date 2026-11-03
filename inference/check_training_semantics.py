"""Inspect the cleaned training data to learn exactly how CICFlowMeter
computed the TCP features, so the live extractor can match it."""

import pandas as pd

from data_processing.data_loader import PROCESSED_DIR

FLAG_COLS = ["fwd_psh_flags", "fwd_urg_flags", "fin_flag_count", "rst_flag_count",
             "psh_flag_count", "ack_flag_count", "urg_flag_count", "syn_flag_count"]
OTHER_COLS = ["destination_port", "fwd_header_length", "bwd_header_length",
              "total_fwd_packets", "total_backward_packets",
              "init_win_bytes_forward", "init_win_bytes_backward",
              "min_seg_size_forward"]


def top_values(series, n=8):
    """The n most common values with their share of rows."""
    counts = series.value_counts().head(n)
    return ", ".join(f"{v:g}: {100 * c / len(series):.1f}%" for v, c in counts.items())


if __name__ == "__main__":
    print("Loading the needed columns from the clean dataset...")
    df = pd.read_csv(PROCESSED_DIR / "cicids2017_clean.csv",
                     usecols=FLAG_COLS + OTHER_COLS)
    print(f"  {len(df):,} rows\n")

    print("[1] Flag columns - counts (0,1,2,3...) or just present/absent (0/1)?")
    for col in FLAG_COLS:
        print(f"  {col:<18} distinct: {df[col].nunique():>4}   max: {df[col].max():>6g}   "
              f"{top_values(df[col], 4)}")

    print("\n[2] Header bytes per packet (tells us which headers are counted)")
    for side, hdr, pkts in (("fwd", "fwd_header_length", "total_fwd_packets"),
                            ("bwd", "bwd_header_length", "total_backward_packets")):
        mask = (df[pkts] > 0) & (df[hdr] > 0)
        per_packet = (df.loc[mask, hdr] / df.loc[mask, pkts]).round(1)
        print(f"  {side}: {top_values(per_packet)}")

    print("\n[3] min_seg_size_forward - most common values")
    print(f"  {top_values(df['min_seg_size_forward'])}")

    print("\n[4] Initial window sizes")
    for col in ("init_win_bytes_forward", "init_win_bytes_backward"):
        print(f"  {col:<24} {top_values(df[col], 5)}")

    print("\n[5] destination_port")
    print(f"  range {df['destination_port'].min()} - {df['destination_port'].max()}")
    print(f"  {top_values(df['destination_port'])}")
        
    print("\n[6] UDP (port 53, DNS) vs TCP (ports 80/443, web)")
    groups = {
        "UDP  port 53    ": df["destination_port"] == 53,
        "TCP  ports 80/443": df["destination_port"].isin([80, 443]),
    }
    for name, mask in groups.items():
        sub = df[mask]
        print(f"\n  {name} ({len(sub):,} flows)")

        fwd_mask = sub["total_fwd_packets"] > 0
        per_packet = (sub.loc[fwd_mask, "fwd_header_length"]
                      / sub.loc[fwd_mask, "total_fwd_packets"]).round(1)
        print(f"    fwd header bytes/packet : {top_values(per_packet, 4)}")
        print(f"    min_seg_size_forward    : {top_values(sub['min_seg_size_forward'], 4)}")
        print(f"    init_win_bytes_forward  : {top_values(sub['init_win_bytes_forward'], 3)}")

        rates = ", ".join(f"{c.replace('_flag_count', '').replace('_flags', '')}="
                          f"{100 * sub[c].mean():.1f}%" for c in FLAG_COLS)
        print(f"    flag present in        : {rates}")