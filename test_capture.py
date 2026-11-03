from scapy.all import sniff, IP

def packet_callback(packet):
    if IP in packet:
        print(f"[+] Captured Packet: {packet[IP].src} -> {packet[IP].dst} | Protocol: {packet[IP].proto}")

print("Starting 5-second test capture...")

try:
    sniff(prn=packet_callback, count=10, timeout=5)
    print("\n[SUCCESS] Packet capture working correctly!")

except PermissionError:
    print("\n[ERROR] Permission denied.")
    print("Run: sudo ~/SmartNetworkAI/venv/bin/python test_capture.py")

except Exception as e:
    print(f"\n[ERROR] {e}")
