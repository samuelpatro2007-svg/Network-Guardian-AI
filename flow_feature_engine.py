from scapy.all import sniff, IP, TCP, UDP
import pandas as pd
from collections import defaultdict
from datetime import datetime


# Store packets belonging to the same flow
flows = defaultdict(list)


def get_protocol(packet):
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    else:
        return str(packet[IP].proto)


def get_ports(packet):
    if TCP in packet:
        return packet[TCP].sport, packet[TCP].dport
    elif UDP in packet:
        return packet[UDP].sport, packet[UDP].dport
    else:
        return 0, 0


def process_packet(packet):

    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    src_port, dst_port = get_ports(packet)

    protocol = get_protocol(packet)

    packet_size = len(packet)

    timestamp = datetime.now().timestamp()

    # Create a bidirectional flow key
    endpoint1 = (src_ip, src_port)
    endpoint2 = (dst_ip, dst_port)

    flow_key = (
        min(endpoint1, endpoint2),
        max(endpoint1, endpoint2),
        protocol
    )

    flows[flow_key].append({
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "packet_size": packet_size,
        "timestamp": timestamp
    })


print("=" * 60)
print("NETWORK GUARDIAN AI")
print("Phase 3 - Flow Feature Engineering")
print("=" * 60)

print("\nStarting packet capture...")
print("Capturing 100 packets...")
print("Please generate some network activity.\n")


# Capture packets
sniff(
    prn=process_packet,
    count=100,
    timeout=60
)


print("\nPacket capture completed.")
print(f"Total flows detected: {len(flows)}")


# ---------------------------------------------------------
# Convert flows into ML features
# ---------------------------------------------------------

flow_rows = []


for flow_key, packets in flows.items():

    if not packets:
        continue

    first_packet = packets[0]
    last_packet = packets[-1]

    src_ip = first_packet["src_ip"]
    dst_ip = first_packet["dst_ip"]

    src_port = first_packet["src_port"]
    dst_port = first_packet["dst_port"]

    protocol = flow_key[2]

    packet_count = len(packets)

    total_bytes = sum(
        packet["packet_size"]
        for packet in packets
    )

    packet_sizes = [
        packet["packet_size"]
        for packet in packets
    ]

    average_packet_size = (
        total_bytes / packet_count
    )

    maximum_packet_size = max(packet_sizes)

    minimum_packet_size = min(packet_sizes)

    start_time = first_packet["timestamp"]
    end_time = last_packet["timestamp"]

    duration = end_time - start_time

    if duration <= 0:
        duration = 0.001

    packets_per_second = packet_count / duration

    bytes_per_second = total_bytes / duration

    flow_rows.append({

        "Source_IP": src_ip,

        "Destination_IP": dst_ip,

        "Source_Port": src_port,

        "Destination_Port": dst_port,

        "Protocol": protocol,

        "Flow_Duration": round(duration, 6),

        "Packet_Count": packet_count,

        "Total_Bytes": total_bytes,

        "Average_Packet_Size": round(
            average_packet_size, 2
        ),

        "Maximum_Packet_Size": maximum_packet_size,

        "Minimum_Packet_Size": minimum_packet_size,

        "Packets_Per_Second": round(
            packets_per_second, 2
        ),

        "Bytes_Per_Second": round(
            bytes_per_second, 2
        )
    })


# ---------------------------------------------------------
# Create DataFrame
# ---------------------------------------------------------

df = pd.DataFrame(flow_rows)


# ---------------------------------------------------------
# Save dataset
# ---------------------------------------------------------

output_file = "flow_features.csv"

df.to_csv(
    output_file,
    index=False
)


# ---------------------------------------------------------
# Display results
# ---------------------------------------------------------

print("\n" + "=" * 60)
print("FLOW FEATURE EXTRACTION COMPLETED")
print("=" * 60)

print(f"\nTotal flows: {len(df)}")

print(f"\nDataset saved as:")
print(output_file)

print("\nExtracted features:")

for column in df.columns:
    print(f"  - {column}")


print("\nSample flow features:\n")

if not df.empty:
    print(df.head(10).to_string(index=False))
else:
    print("No flows were detected.")


print("\n[SUCCESS] Phase 3 flow feature extraction completed!")