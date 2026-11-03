"""
Compute CIC-IDS2017-style flow features from the packets of ONE flow.

This module does no capturing. It only does the math, so every feature
group can be tested with hand-made packets whose answers we know.

CICFlowMeter conventions followed here:
  - "packet length" = transport-layer PAYLOAD bytes (headers excluded)
  - forward = direction of the flow's first packet; backward = replies
  - times are in MICROSECONDS
  - CICFlowMeter quirks reproduced (source commit eaa853d, each confirmed on
    training data by inference/check_flowmeter_conventions.py):
      F first payload counted TWICE in packet_length_* / average_packet_size sum
      H act_data_pkt_fwd never counts the first packet
      G init_win_bytes_backward = LAST backward packet's window
      A a FIN that ends the flow does not update active/idle
        final active period is never added (endActiveIdleTime never called)
"""

from dataclasses import dataclass

import numpy as np

# CICFlowMeter's UDP header values (20/32/40) match no real header, so UDP
# packets get a fixed substitute (see Phase 8 step 3a - training-data check)
UDP_HEADER_SUBSTITUTE = 20

# Dropped after ablation (step 3b): unknown CICFlowMeter semantics, zero value
DROPPED_FLAG_FEATURES = ["fwd_psh_flags", "fwd_urg_flags", "fin_flag_count",
                         "rst_flag_count", "psh_flag_count", "ack_flag_count",
                         "urg_flag_count"]


# CICFlowMeter: a gap longer than 5 seconds ends an "active" period
ACTIVITY_TIMEOUT_US = 5_000_000

@dataclass
class PacketInfo:
    """The only facts about a packet that the feature math needs."""
    timestamp: float     # seconds since epoch (Scapy's packet.time)
    direction: str       # "fwd" or "bwd"
    payload_len: int     # TCP/UDP payload bytes
    header_len: int      # TCP/UDP header bytes
    flags: str           # TCP flags, e.g. "S", "SA", "PA"; "" if not TCP
    window: int          # TCP window size; -1 if not TCP
    protocol: str = "TCP"  # "TCP" or "UDP"


def _stats(values):
    """max, min, mean, sample std of a list; all 0 for an empty list."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=float)
    std = arr.std(ddof=1) if len(arr) > 1 else 0.0
    return arr.max(), arr.min(), arr.mean(), std


def size_features(packets):
    """Group 1: packet counts and payload-size statistics (20 features)."""
    fwd = [p.payload_len for p in packets if p.direction == "fwd"]
    bwd = [p.payload_len for p in packets if p.direction == "bwd"]
    # F: CICFlowMeter's firstPacket adds the first payload to flowLengthStats twice
    both = [packets[0].payload_len] + [p.payload_len for p in packets]
    f = {}

    f["total_fwd_packets"] = len(fwd)
    f["total_backward_packets"] = len(bwd)
    f["total_length_of_fwd_packets"] = sum(fwd)
    f["total_length_of_bwd_packets"] = sum(bwd)

    (f["fwd_packet_length_max"], f["fwd_packet_length_min"],
     f["fwd_packet_length_mean"], f["fwd_packet_length_std"]) = _stats(fwd)
    (f["bwd_packet_length_max"], f["bwd_packet_length_min"],
     f["bwd_packet_length_mean"], f["bwd_packet_length_std"]) = _stats(bwd)

    mx, mn, mean, std = _stats(both)
    f["max_packet_length"] = mx
    f["min_packet_length"] = mn
    f["packet_length_mean"] = mean
    f["packet_length_std"] = std
    f["packet_length_variance"] = std ** 2

    f["average_packet_size"] = sum(both) / len(packets)   # doubled sum / real count
    f["down_per_up_ratio"] = len(bwd) // len(fwd) if fwd else 0
    # H: only addPacket increments it, so the first packet is never counted
    f["act_data_pkt_fwd"] = sum(1 for p in packets[1:]
                                if p.direction == "fwd" and p.payload_len > 0)
    return f


def _gaps(times):
    """Differences between consecutive timestamps."""
    return [b - a for a, b in zip(times, times[1:])]


def timing_features(packets):
    """Group 2: duration, rates, and inter-arrival times (19 features)."""
    # CICFlowMeter works in whole microseconds
    t_all = [round(p.timestamp * 1_000_000) for p in packets]
    t_fwd = [round(p.timestamp * 1_000_000) for p in packets if p.direction == "fwd"]
    t_bwd = [round(p.timestamp * 1_000_000) for p in packets if p.direction == "bwd"]
    f = {}

    duration = t_all[-1] - t_all[0] if len(t_all) > 1 else 0
    seconds = duration / 1_000_000
    total_bytes = sum(p.payload_len for p in packets)

    f["flow_duration"] = duration
    # Zero duration -> rates set to 0 (the model never saw these; see step 5)
    f["flow_bytes_per_s"] = total_bytes / seconds if seconds > 0 else 0.0
    f["flow_packets_per_s"] = len(t_all) / seconds if seconds > 0 else 0.0
    f["fwd_packets_per_s"] = len(t_fwd) / seconds if seconds > 0 else 0.0
    f["bwd_packets_per_s"] = len(t_bwd) / seconds if seconds > 0 else 0.0

    (f["flow_iat_max"], f["flow_iat_min"],
     f["flow_iat_mean"], f["flow_iat_std"]) = _stats(_gaps(t_all))

    for prefix, times in (("fwd", t_fwd), ("bwd", t_bwd)):
        gaps = _gaps(times)
        f[f"{prefix}_iat_total"] = sum(gaps)
        (f[f"{prefix}_iat_max"], f[f"{prefix}_iat_min"],
         f[f"{prefix}_iat_mean"], f[f"{prefix}_iat_std"]) = _stats(gaps)
    return f


def tcp_features(packets, destination_port):
    """Group 3: destination port, header sizes, initial windows (6 features)."""
    def header(p):
        return p.header_len if p.protocol == "TCP" else UDP_HEADER_SUBSTITUTE

    fwd = [p for p in packets if p.direction == "fwd"]
    bwd = [p for p in packets if p.direction == "bwd"]
    f = {}

    f["destination_port"] = destination_port
    f["fwd_header_length"] = sum(header(p) for p in fwd)
    f["bwd_header_length"] = sum(header(p) for p in bwd)
    f["min_seg_size_forward"] = min((header(p) for p in fwd), default=0)

    # Window of the FIRST packet in each direction; -1 = not TCP / no packet
    f["init_win_bytes_forward"] = (fwd[0].window
                                   if fwd and fwd[0].protocol == "TCP" else -1)
    # G: addPacket overwrites it on every backward packet -> LAST backward window
    f["init_win_bytes_backward"] = (bwd[-1].window
                                    if bwd and bwd[-1].protocol == "TCP" else -1)
    return f



def active_idle_features(packets):
    """Group 4: active and idle period statistics (8 features)."""
    # A: a FIN that ends the flow is added without updateActiveIdleTime
    # (only the last packet can be one: a joining FIN always ends the flow)
    if len(packets) > 1 and "F" in packets[-1].flags:
        packets = packets[:-1]
    times = [round(p.timestamp * 1_000_000) for p in packets]
    active, idle = [], []
    start = end = times[0]

    for now in times[1:]:
        if now - end > ACTIVITY_TIMEOUT_US:   # long silence: close this active period
            if end - start > 0:
                active.append(end - start)
            idle.append(now - end)
            start = now
        end = now
    # endActiveIdleTime is never called: the final active period is never added

    f = {}
    for name, values in (("active", active), ("idle", idle)):
        (f[f"{name}_max"], f[f"{name}_min"],
         f[f"{name}_mean"], f[f"{name}_std"]) = _stats(values)
    return f


def compute_features(packets, destination_port):
    """All 53 model features for one flow."""
    if not packets:
        raise ValueError("A flow needs at least one packet")
    features = {}
    features.update(size_features(packets))
    features.update(timing_features(packets))
    features.update(tcp_features(packets, destination_port))
    features.update(active_idle_features(packets))
    return features

if __name__ == "__main__":
    import json
    from pathlib import Path

    # A hand-made HTTP connection: handshake, request, 3-part response, ACK
    #                 time   dir    payload hdr flags window
    test_flow = [
        PacketInfo(0.000, "fwd",    0, 40, "S",  64240),   # SYN
        PacketInfo(0.010, "bwd",    0, 40, "SA", 65160),   # SYN-ACK
        PacketInfo(0.011, "fwd",    0, 32, "A",  502),     # ACK
        PacketInfo(0.012, "fwd",  300, 32, "PA", 502),     # HTTP request
        PacketInfo(0.050, "bwd", 1460, 32, "A",  509),     # response part 1
        PacketInfo(0.051, "bwd", 1460, 32, "A",  509),     # response part 2
        PacketInfo(0.052, "bwd",  800, 32, "PA", 509),     # response part 3
        PacketInfo(0.053, "fwd",    0, 32, "A",  501),     # final ACK
    ]
    features = compute_features(test_flow, destination_port=80)
    print(f"Features computed: {len(features)}  (target: 53)")

    expected = {
        # Group 1 - sizes
        "total_fwd_packets": 4, "total_length_of_bwd_packets": 3720,
        "fwd_packet_length_std": 150.0,
        "packet_length_mean": 4020 / 9,          # F: first payload (0) counted twice
        "packet_length_std": 399_700 ** 0.5,     # sample var of the 9 values
        "average_packet_size": 502.5,            # 4020 / 8 real packets
        "act_data_pkt_fwd": 1,
        # Group 2 - timing
        "flow_duration": 53_000, "flow_iat_max": 38_000,
        "flow_iat_mean": 53_000 / 7, "fwd_iat_total": 53_000,
        "bwd_iat_total": 42_000, "flow_bytes_per_s": 4020 / 0.053,
        # Group 3 - TCP details
        "destination_port": 80, "fwd_header_length": 136,
        "min_seg_size_forward": 32, "init_win_bytes_backward": 509,   # G: last bwd
        # Group 4 - no gap over 5 s: the only active period is the final one,
        # which CICFlowMeter never adds -> all zero
        "active_mean": 0, "idle_mean": 0, "idle_max": 0,
    }

    # A bursty flow: gaps of 10 s and 8 s split it into 3 active periods
    bursty = [PacketInfo(t, "fwd", 100, 32, "PA", 502)
              for t in (0, 1, 2, 12, 13, 21)]
    burst = active_idle_features(bursty)
    expected_burst = {
        "active_max": 2_000_000, "active_min": 1_000_000, "active_mean": 1_500_000,
        "idle_max": 10_000_000, "idle_min": 8_000_000, "idle_mean": 9_000_000,
    }

    # Final active period dropped: 12-14 s is never added -> only the 2 s period
    tail = active_idle_features([PacketInfo(t, "fwd", 100, 32, "PA", 502)
                                for t in (0, 1, 2, 12, 13, 14)])
    expected_tail = {"active_mean": 2_000_000, "active_max": 2_000_000,
                     "idle_mean": 10_000_000}

    # A: a 6 s gap closed by a FIN is NOT idle; the same gap closed by an ACK is
    fin_gap = active_idle_features([PacketInfo(0, "fwd", 0, 32, "FA", 2048),
                                    PacketInfo(6, "fwd", 0, 32, "FA", 2048)])
    ack_gap = active_idle_features([PacketInfo(0, "fwd", 0, 32, "A", 2048),
                                    PacketInfo(6, "fwd", 0, 32, "A", 2048)])
    expected_fin = {"idle_mean": 0, "active_mean": 0}
    expected_ack = {"idle_mean": 6_000_000, "active_mean": 0}

    # F/H with a first packet that carries payload: fwd 100, fwd 50, bwd 0
    first = size_features([PacketInfo(0.0, "fwd", 100, 20, "PA", 502),
                           PacketInfo(0.1, "fwd", 50, 20, "PA", 502),
                           PacketInfo(0.2, "bwd", 0, 20, "A", 509)])
    expected_first = {"packet_length_mean": 250 / 4,     # [100, 100, 50, 0]
                      "average_packet_size": 250 / 3,    # doubled sum / 3 packets
                      "act_data_pkt_fwd": 1,             # 50 counted, first 100 not
                      "total_length_of_fwd_packets": 150}  # fwd stats count once

    print("\nHand-calculated checks:")
    all_ok = True
    for label, got_dict, want_dict in (("http", features, expected),
                                       ("bursty", burst, expected_burst),
                                       ("final period", tail, expected_tail),
                                       ("FIN gap", fin_gap, expected_fin),
                                       ("ACK gap", ack_gap, expected_ack),
                                       ("first payload", first, expected_first)):
        for name, want in want_dict.items():
            got = got_dict[name]
            ok = abs(got - want) <= 1e-6 * max(1, abs(want))
            all_ok = all_ok and ok
            print(f"  {'OK  ' if ok else 'FAIL'} [{label}] {name}: got {got:,.2f}, "
                  f"expected {want:,.2f}")

    # Do our names exactly match what the model was trained on (minus flags)?
    meta_path = Path(__file__).resolve().parent.parent / "models" / "feature_metadata.json"
    with open(meta_path) as fh:
        trained = json.load(fh)["feature_columns"]
    target = [c for c in trained if c not in DROPPED_FLAG_FEATURES]
    missing = sorted(set(target) - set(features))
    extra = sorted(set(features) - set(target))
    names_ok = not missing and not extra
    print(f"\nName check vs model: {len(target)} expected, {len(features)} computed")
    print(f"  missing: {missing or 'none'}")
    print(f"  extra  : {extra or 'none'}")

    all_ok = all_ok and names_ok
    print("\n[SUCCESS] All checks passed." if all_ok else "\n[ERROR] Some checks failed.")