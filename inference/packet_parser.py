"""
Phase 8 Step 7a - turn ONE Scapy packet into the facts the flow table needs.

No flows here: direction ("fwd"/"bwd") depends on the flow's first packet,
so the flow table (7b) decides it and calls to_packet_info(direction).

Rules (see docs/DECISION_RECORD.md / flow_features.py conventions):
  - payload_len EMULATES Ethernet padding, as CICFlowMeter saw it on the wire:
      (ip.len - ihl*4 - transport_header) + max(0, 46 - ip.len)
    Training data: a min packet length of 6 is 18-61x more common than each
    of 1-5, so padding was counted as payload. Computed from ip.len (not the
    captured frame) because macOS captures outgoing packets before padding
    and Wi-Fi frames have none - the same packet must give the same value.
    UDP gets the same rule (assumption: unverified, check in Step 8).
  - header_len: TCP data offset * 4; UDP the real 8 (flow_features.py
    applies UDP_HEADER_SUBSTITUTE, so the substitution lives in one place)
  - skipped (None): non-IPv4, non-TCP/UDP, IP fragments
"""

from dataclasses import dataclass

from scapy.layers.inet import IP, TCP, UDP

from inference.flow_features import PacketInfo

ETHERNET_MIN_PAYLOAD = 46   # 60-byte minimum frame - 14-byte Ethernet header


@dataclass
class ParsedPacket:
    """One packet's 5-tuple plus everything PacketInfo needs except direction."""
    src: str
    dst: str
    sport: int
    dport: int
    protocol: str        # "TCP" or "UDP"
    timestamp: float     # epoch seconds
    payload_len: int
    header_len: int
    flags: str           # "" for UDP
    window: int          # -1 for UDP

    def to_packet_info(self, direction):
        return PacketInfo(self.timestamp, direction, self.payload_len,
                          self.header_len, self.flags, self.window, self.protocol)


def parse_packet(pkt):
    """Scapy packet -> ParsedPacket, or None if the packet is skipped."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if ip.frag > 0 or ip.flags.MF:          # fragment: transport header unreliable
        return None
    ip_payload = ip.len - ip.ihl * 4
    padding = max(0, ETHERNET_MIN_PAYLOAD - ip.len)

    if TCP in pkt:
        tcp = pkt[TCP]
        header = tcp.dataofs * 4
        return ParsedPacket(ip.src, ip.dst, tcp.sport, tcp.dport, "TCP",
                            float(pkt.time), ip_payload - header + padding, header,
                            str(tcp.flags), tcp.window)
    if UDP in pkt:
        udp = pkt[UDP]
        return ParsedPacket(ip.src, ip.dst, udp.sport, udp.dport, "UDP",
                            float(pkt.time), udp.len - 8 + padding, 8, "", -1)
    return None


if __name__ == "__main__":
    from scapy.layers.inet import ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Raw

    T = 1_700_000_000.123456

    def wire(p, pad=0):
        """Build to bytes and re-parse, as a captured packet would arrive."""
        q = Ether(bytes(p) + b"\x00" * pad)
        q.time = T
        return q

    syn_opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)),
                ("NOP", None), ("WScale", 7)]          # 4+2+10+1+3 = 20 bytes
    syn = wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
               / TCP(sport=50000, dport=80, flags="S", window=64240, options=syn_opts))
    req = wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
               / TCP(sport=50000, dport=80, flags="PA", window=502) / Raw(b"x" * 300))
    bare_ack = (Ether() / IP(src="10.0.0.2", dst="10.0.0.1")
                / TCP(sport=80, dport=50000, flags="A", window=509))   # ip.len 40
    ack_padded = wire(bare_ack, pad=6)     # Ethernet capture: 54 -> 60 bytes
    ack_unpadded = wire(bare_ack)          # macOS outgoing / Wi-Fi: no padding
    ack_ts = wire(Ether() / IP(src="10.0.0.2", dst="10.0.0.1")
                  / TCP(sport=80, dport=50000, flags="A", window=509,
                        options=[("NOP", None), ("NOP", None),
                                 ("Timestamp", (1, 2))]))      # 12 B -> ip.len 52
    five = wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
                / TCP(sport=50000, dport=80, flags="PA", window=502)
                / Raw(b"x" * 5))                               # ip.len 45 -> +1
    dns = wire(Ether() / IP(src="10.0.0.1", dst="8.8.8.8")
               / UDP(sport=53000, dport=53) / Raw(b"q" * 40))  # ip.len 68 -> +0
    udp10 = wire(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
                 / UDP(sport=5000, dport=6000) / Raw(b"u" * 10))  # ip.len 38 -> +8

    #        name   packet  (src, dst, sport, dport, proto, payload, header, flags, window)
    cases = [("SYN with options", syn,
              ("10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 0, 40, "S", 64240)),
             ("PA with 300 B payload", req,
              ("10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 300, 20, "PA", 502)),
             ("bare ACK, padded capture -> 0+6", ack_padded,
              ("10.0.0.2", "10.0.0.1", 80, 50000, "TCP", 6, 20, "A", 509)),
             ("bare ACK, unpadded capture -> 0+6", ack_unpadded,
              ("10.0.0.2", "10.0.0.1", 80, 50000, "TCP", 6, 20, "A", 509)),
             ("ACK with timestamps -> 0", ack_ts,
              ("10.0.0.2", "10.0.0.1", 80, 50000, "TCP", 0, 32, "A", 509)),
             ("5 B payload -> 5+1", five,
              ("10.0.0.1", "10.0.0.2", 50000, 80, "TCP", 6, 20, "PA", 502)),
             ("UDP DNS query 40 B -> 40+0", dns,
              ("10.0.0.1", "8.8.8.8", 53000, 53, "UDP", 40, 8, "", -1)),
             ("UDP 10 B -> 10+8 (assumption)", udp10,
              ("10.0.0.1", "10.0.0.2", 5000, 6000, "UDP", 18, 8, "", -1))]

    checks = {}
    for name, pkt, exp in cases:
        p = parse_packet(pkt)
        got = (p.src, p.dst, p.sport, p.dport, p.protocol,
               p.payload_len, p.header_len, p.flags, p.window)
        checks[f"{name}: {got}"] = got == exp
    checks["timestamp kept exactly"] = parse_packet(syn).timestamp == T

    skipped = {"ICMP": Ether() / IP() / ICMP(), "ARP": Ether() / ARP(),
               "IPv6 TCP": Ether() / IPv6() / TCP(),
               "IP fragment (MF set)": Ether() / IP(flags="MF") / TCP() / Raw(b"x" * 8),
               "IP fragment (offset > 0)": Ether() / IP(frag=10) / Raw(b"x" * 20)}
    for name, pkt in skipped.items():
        checks[f"{name} skipped"] = parse_packet(wire(pkt)) is None

    info = parse_packet(req).to_packet_info("fwd")
    checks["to_packet_info -> PacketInfo(fwd, 300, 20, PA, 502, TCP)"] = (
        isinstance(info, PacketInfo) and
        (info.direction, info.payload_len, info.header_len, info.flags,
         info.window, info.protocol) == ("fwd", 300, 20, "PA", 502, "TCP"))

    print("Checks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")

    print("\nWhy not read padding from the captured frame? Same bare ACK:")
    print(f"  len(pkt[TCP].payload): padded capture {len(ack_padded[TCP].payload)}, "
          f"unpadded capture {len(ack_unpadded[TCP].payload)}  (inconsistent)")
    print(f"  parser:                padded capture {parse_packet(ack_padded).payload_len}, "
          f"unpadded capture {parse_packet(ack_unpadded).payload_len}  (consistent)")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
