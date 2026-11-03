from scapy.all import sniff, IP, TCP, UDP
import pandas as pd

rows = []

def process_packet(packet):

    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    packet_length = len(packet)

    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    else:
        protocol = str(packet[IP].proto)
        src_port = 0
        dst_port = 0

    row = {
        "Source_IP": src_ip,
        "Destination_IP": dst_ip,
        "Source_Port": src_port,
        "Destination_Port": dst_port,
        "Protocol": protocol,
        "Packet_Length": packet_length
    }

    rows.append(row)

    print(
        f"{src_ip} -> {dst_ip} | "
        f"{protocol} | "
        f"Length: {packet_length}"
    )


print("Starting packet capture...")
print("Capturing 50 packets...\n")

sniff(
    prn=process_packet,
    count=50,
    timeout=30
)

df = pd.DataFrame(rows)

df.to_csv("network_features.csv", index=False)

print("\n[SUCCESS] Feature extraction completed!")
print(f"Total packets recorded: {len(df)}")
print("Saved as: network_features.csv")