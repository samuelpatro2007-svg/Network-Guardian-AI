"""
Phase 8 Step 7b - group parsed packets into bidirectional flows.

Rules (evidence in docs/DECISION_RECORD.md):
  - key: (protocol, both endpoints sorted) -> A->B and B->A share one flow
  - forward = sender of the flow's first packet; destination_port = its dport
  - cut rule: a packet with t - flow_start > 120 s ends the flow WITHOUT it
    and starts a new flow that KEEPS the old flow's src/dst/ports (D); its
    first packet is always forward, later packets compare with the old src
  - age sweep: expire() ends flows with clock - flow_start > 120 s; no future
    packet can join them, so their features are final
  - clock = latest packet timestamp seen (whole us). Phase 11.1: live_detect
    may pass now_us = wall clock - MARGIN to expire(), so flows age on a quiet
    interface too; the sweep clock is max(packet clock, now_us)
  - late-packet counter (L-2): a packet whose key's flow was AGE-ended although
    its timestamp is <= start + 120 s (it should have joined that flow)
  - Phase 11.1b: a key that resumes after an age end (t > start + 120 s) gets D
    like the cut rule: the new flow keeps the old direction and ports. Age ends
    are remembered for AGE_MEMORY_US (convention: bounded stand-in for
    CICFlowMeter's unlimited flow memory); a new connection reusing the key
    within that window also gets D, as in CICFlowMeter
  - TCP: FIN/RST end a flow only on a packet that JOINS an existing flow
    (packet included), never on the packet that STARTS one. Evidence: a
    1-packet flow has duration 0 -> Inf rates, yet the raw data had only
    2,867 NaN/Inf rows in 2.8M despite ~1M web connections. So after the
    first FIN, the other side's FIN-ACK starts a new flow and the last ACK
    joins it: a 2-packet "TCP appendix"
  - RST never ends a flow (C: CICFlowMeter 2018 has no RST branch)
  - the first packet of every flow is "fwd" (CICFlowMeter firstPacket)

No features or scoring here (Step 7c).
"""

from dataclasses import dataclass, field

FLOW_TIMEOUT_US = 120_000_000
AGE_MEMORY_US = 3_600_000_000    # after start + 120 s; convention, not tuned


def _us(t):
    """Epoch seconds -> whole microseconds (same rounding as flow_features)."""
    return round(t * 1_000_000)


def flow_key(p):
    """Same key for both directions of a conversation."""
    a, b = (p.src, p.sport), (p.dst, p.dport)
    return (p.protocol,) + (a + b if a <= b else b + a)


@dataclass
class Flow:
    src: str              # forward side = sender of the first packet
    sport: int
    dst: str
    dport: int            # -> destination_port feature
    protocol: str
    start_us: int
    packets: list = field(default_factory=list)   # PacketInfo, in arrival order
    end_reason: str = ""  # "timeout", "age", "FIN", "shutdown"

    def direction(self, p):
        return "fwd" if (p.src, p.sport) == (self.src, self.sport) else "bwd"


class FlowTable:
    def __init__(self, timeout_us=FLOW_TIMEOUT_US, age_memory_us=AGE_MEMORY_US):
        self.timeout_us = timeout_us
        self.age_memory_us = age_memory_us
        self.flows = {}
        self.clock_us = None
        self.aged = {}                 # key -> (start + timeout, old (src, sport, dst, dport))
        self.late_packets = 0          # L-2: must stay 0
        self.resumed_after_age = 0     # info: key resumed after an age end (D applied)
        self.resumed_other_side = 0    # info: ... first packet from the other side
        self.wall_aged = 0             # info: flows the packet clock alone would not have aged

    def add(self, p):
        """Add one ParsedPacket; return the flows it finished (usually none)."""
        t = _us(p.timestamp)
        self.clock_us = t if self.clock_us is None else max(self.clock_us, t)
        key = flow_key(p)
        done = []

        flow = self.flows.get(key)
        starts_flow = flow is None
        if not starts_flow and t - flow.start_us > self.timeout_us:
            # cut rule; D: the new flow keeps the old direction and ports
            old = self._finish(key, "timeout")
            done.append(old)
            flow = Flow(old.src, old.sport, old.dst, old.dport, p.protocol, t)
            self.flows[key] = flow
            starts_flow = True
        elif starts_flow:
            ends = self._resumed_ends(key, t, p) or (p.src, p.sport, p.dst, p.dport)
            flow = Flow(*ends, p.protocol, t)
            self.flows[key] = flow
        direction = "fwd" if starts_flow else flow.direction(p)
        flow.packets.append(p.to_packet_info(direction))

        # FIN ends only a flow the packet JOINED; RST never ends a flow (C)
        if not starts_flow and p.protocol == "TCP" and "F" in p.flags:
            done.append(self._finish(key, "FIN"))
        return done

    def expire(self, now_us=None):
        """End flows older than the timeout. Clock = packet clock, or
        max(packet clock, now_us) when a wall-clock time is given."""
        clock = self.clock_us
        if now_us is not None:
            clock = now_us if clock is None else max(clock, now_us)
        if clock is None:
            return []
        old = [k for k, f in self.flows.items() if clock - f.start_us > self.timeout_us]
        for k in old:
            f = self.flows[k]
            bound = f.start_us + self.timeout_us
            self.aged[k] = (bound, (f.src, f.sport, f.dst, f.dport))
            self.wall_aged += self.clock_us is None or self.clock_us <= bound
        # remember age ends for AGE_MEMORY_US (late / resumed packets)
        self.aged = {k: v for k, v in self.aged.items() if clock - v[0] <= self.age_memory_us}
        return [self._finish(k, "age") for k in old]

    def _resumed_ends(self, key, t, p):
        """Old flow's (src, sport, dst, dport) if this key was age-ended and
        resumes after start + 120 s (D, as the cut rule); else None."""
        if key not in self.aged:
            return None
        bound, ends = self.aged.pop(key)
        if t <= bound:
            self.late_packets += 1
            return None
        self.resumed_after_age += 1
        self.resumed_other_side += (p.src, p.sport) != ends[:2]
        return ends

    def flush(self):
        """End every open flow (shutdown); these may be incomplete."""
        return [self._finish(k, "shutdown") for k in list(self.flows)]

    def _finish(self, key, reason):
        flow = self.flows.pop(key)
        flow.end_reason = reason
        return flow


if __name__ == "__main__":
    from inference.flow_features import PacketInfo, compute_features
    from inference.packet_parser import ParsedPacket

    T = 1_700_000_000.0
    C, S = ("10.0.0.1", 50000), ("10.0.0.2", 80)

    def pk(t, frm, to, payload=0, hdr=20, flags="", window=-1, proto="TCP"):
        return ParsedPacket(frm[0], to[0], frm[1], to[1], proto, t,
                            payload, hdr, flags, window)

    checks = {}

    # A: the hand-verified HTTP flow from flow_features.py, then age sweep
    http = [(0.000, C, S,    0, 40, "S",  64240), (0.010, S, C,    0, 40, "SA", 65160),
            (0.011, C, S,    0, 32, "A",  502),   (0.012, C, S,  300, 32, "PA", 502),
            (0.050, S, C, 1460, 32, "A",  509),   (0.051, S, C, 1460, 32, "A",  509),
            (0.052, S, C,  800, 32, "PA", 509),   (0.053, C, S,    0, 32, "A",  501)]
    table = FlowTable()
    finished = [f for row in http for f in table.add(pk(T + row[0], *row[1:]))]
    checks["A: no flow ends during the HTTP exchange"] = finished == []

    other = (("10.9.9.9", 1111), ("10.9.9.8", 2222))
    table.add(pk(T + 120.0, *other, proto="UDP", hdr=8))
    checks["A: age exactly 120 s -> not expired (rule is >)"] = table.expire() == []
    table.add(pk(T + 120.000001, *other, proto="UDP", hdr=8))
    expired = table.expire()
    checks["A: age 120 s + 1 us -> HTTP flow expired, reason 'age'"] = (
        len(expired) == 1 and expired[0].end_reason == "age")
    flow = expired[0]
    checks["A: directions fwd,bwd,fwd,fwd,bwd,bwd,bwd,fwd"] = (
        [p.direction for p in flow.packets] ==
        ["fwd", "bwd", "fwd", "fwd", "bwd", "bwd", "bwd", "fwd"])
    reference = [PacketInfo(t, "fwd" if a == C else "bwd", pay, hdr, fl, win)
                 for t, a, _, pay, hdr, fl, win in http]
    checks["A: all 53 features equal the hand-verified flow"] = (
        compute_features(flow.packets, flow.dport) == compute_features(reference, 80))
    checks["A: the other flow (age 1 us) stays open"] = len(table.flows) == 1

    # B: cut rule on a UDP flow
    A_, B_ = ("10.0.0.5", 5000), ("10.0.0.6", 6000)
    U = T + 1000
    table = FlowTable()
    out = [table.add(pk(U + dt, frm, to, 10, 8, proto="UDP"))
           for dt, frm, to in [(0, A_, B_), (60, B_, A_), (120.0, A_, B_)]]
    checks["B: packets at 0, 60, 120.0 s all join one flow"] = (
        out == [[], [], []] and len(table.flows) == 1)
    out = table.add(pk(U + 120.5, B_, A_, 10, 8, proto="UDP"))
    checks["B: packet at 120.5 s cuts it: 3 packets, reason 'timeout'"] = (
        len(out) == 1 and out[0].end_reason == "timeout" and len(out[0].packets) == 3)
    checks["B: cut flow duration 120,000,000 us"] = (
        compute_features(out[0].packets, out[0].dport)["flow_duration"] == 120_000_000)
    new = next(iter(table.flows.values()))
    checks["B: new flow keeps old direction (src A, dport 6000); 1st packet fwd"] = (
        len(new.packets) == 1 and (new.src, new.sport) == A_ and new.dport == 6000
        and new.packets[0].direction == "fwd")
    table.add(pk(U + 121, B_, A_, 10, 8, proto="UDP"))
    table.add(pk(U + 122, A_, B_, 10, 8, proto="UDP"))
    checks["B: later packets compare with OLD src: B -> bwd, A -> fwd"] = (
        [p.direction for p in new.packets] == ["fwd", "bwd", "fwd"])

    # C: FIN teardown -> main flow + TCP appendices
    C2, S2 = ("10.0.0.1", 50001), ("10.0.0.2", 443)
    V = T + 2000
    table = FlowTable()
    ends = []
    for dt, frm, to, fl in [(0.0, C2, S2, "S"), (0.01, S2, C2, "SA"), (0.02, C2, S2, "A"),
                            (0.03, C2, S2, "FA"), (0.04, S2, C2, "FA"), (0.05, C2, S2, "A")]:
        ends.append(table.add(pk(V + dt, frm, to, flags=fl, window=1000)))
    checks["C: client FIN ends the flow with 4 packets, reason 'FIN'"] = (
        ends[3] and len(ends[3][0].packets) == 4 and ends[3][0].end_reason == "FIN")
    checks["C: server FIN-ACK starts a new flow and does NOT end it"] = (
        ends[4] == [] and len(table.flows) == 1)
    appendix = next(iter(table.flows.values()))
    checks["C: last ACK joins it: 2-packet appendix, server fwd, dport 50001"] = (
        ends[5] == [] and len(appendix.packets) == 2
        and (appendix.src, appendix.dport) == (S2[0], 50001)
        and [p.direction for p in appendix.packets] == ["fwd", "bwd"])
    flushed = table.flush()
    checks["C: flush ends it, reason 'shutdown', table empty"] = (
        len(flushed) == 1 and flushed[0].end_reason == "shutdown"
        and len(flushed[0].packets) == 2 and not table.flows)

    # D: RST does NOT end a flow (C); a later packet still joins it
    table = FlowTable()
    table.add(pk(T + 3000, C, S, flags="S", window=1000))
    out = table.add(pk(T + 3000.001, S, C, flags="RA", window=0))
    out += table.add(pk(T + 3001, C, S, flags="S", window=1000))
    flushed = table.flush()
    checks["D: RST does not end the flow: 3 packets, ended by flush"] = (
        out == [] and len(flushed) == 1 and len(flushed[0].packets) == 3
        and flushed[0].end_reason == "shutdown")

    # E: an older timestamp never moves the clock back
    table = FlowTable()
    table.add(pk(T + 10, C, S, flags="S", window=1000))
    table.add(pk(T + 5, C, S, flags="A", window=1000))
    checks["E: clock stays at the latest timestamp"] = table.clock_us == round((T + 10) * 1e6)

    # F (L-1): replay one packet sequence with the packet clock vs the wall clock.
    # Live loop every 1 s: add the packets that have arrived, then expire().
    MARGIN = 2.0

    def replay(packets, wall, lag=0.5, end=400):
        """packets: ParsedPackets; wall: use now = tick - MARGIN; lag: arrival delay."""
        table, done, i = FlowTable(), [], 0
        for tick in range(1, end + 1):
            while i < len(packets) and packets[i].timestamp - T + (
                    lag(packets[i]) if callable(lag) else lag) <= tick:
                done += table.add(packets[i])
                i += 1
            done += table.expire(round((T + tick - MARGIN) * 1e6)) if wall else table.expire()
        return done + table.flush(), table

    def content(flows):
        """Flow identity + full packet list + features, ignoring end_reason."""
        return sorted((f.src, f.sport, f.dst, f.dport, f.protocol, f.start_us, tuple(f.packets),
                       tuple(compute_features(f.packets, f.dport).items())) for f in flows)

    VM, MAC = "192.168.128.2", "192.168.128.1"
    seq = []
    for n in range(20):                       # SYN -> RST scan of ports 1-20
        seq += [pk(T + n * 0.001, (VM, 47815), (MAC, n + 1), flags="S", window=1024),
                pk(T + n * 0.001 + 0.00003, (MAC, n + 1), (VM, 47815), flags="RA", window=0)]
    seq += [pk(T + 1 + row[0], *row[1:]) for row in http]          # no FIN
    seq += [pk(T + dt, A_, B_, 10, 8, proto="UDP") for dt in (5, 65)]
    seq.sort(key=lambda p: p.timestamp)

    pkt_flows, _ = replay(seq, wall=False)
    wall_flows, wall_table = replay(seq, wall=True)
    checks["F (L-1): quiet interface: same 22 flows, packets and 53 features"] = (
        len(pkt_flows) == len(wall_flows) == 22 and content(pkt_flows) == content(wall_flows))
    checks["F: packet clock -> all 'shutdown'; wall clock -> all 'age', all wall-aged"] = (
        {f.end_reason for f in pkt_flows} == {"shutdown"}
        and {f.end_reason for f in wall_flows} == {"age"} and wall_table.wall_aged == 22)
    checks["F: lag 0.5 s < MARGIN -> 0 late packets"] = wall_table.late_packets == 0

    # G (L-2): a packet delayed by more than MARGIN is counted as late
    seq = [pk(T, A_, B_, 10, 8, proto="UDP"), pk(T + 119.9, B_, A_, 10, 8, proto="UDP")]
    _, table = replay(seq, wall=True, lag=lambda p: 4.1 if p.timestamp - T > 100 else 0.0)
    checks["G (L-2): packet at 119.9 s arriving 4.1 s late -> 1 late packet"] = (
        table.late_packets == 1)

    # K-1 (11.1b): key resumed after an age end on a quiet interface (UDP A->B at
    # 0 and 1 s, B->A at 130 s, A->B at 131 s). Packet clock: cut rule (D).
    # Wall clock: aged at ~122 s, then D from the age memory -> same result.
    seq = [pk(T + dt, frm, to, 10, 8, proto="UDP")
           for dt, frm, to in [(0, A_, B_), (1, A_, B_), (130, B_, A_), (131, A_, B_)]]
    pkt_flows, _ = replay(seq, wall=False)
    wall_flows, table = replay(seq, wall=True)
    second = [f for f in pkt_flows + wall_flows if f.start_us > round((T + 100) * 1e6)]
    checks["K-1: resumed key: same packets, directions, 53 features, ports (dport 6000 both)"] = (
        content(pkt_flows) == content(wall_flows) and [f.dport for f in second] == [6000, 6000]
        and [p.direction for p in second[1].packets] == ["fwd", "fwd"])
    checks["K-1: end reasons timeout (packet clock) vs age (wall); resumed 1, other side 1"] = (
        {f.end_reason for f in pkt_flows if f.start_us == round(T * 1e6)} == {"timeout"}
        and {f.end_reason for f in wall_flows if f.start_us == round(T * 1e6)} == {"age"}
        and (table.resumed_after_age, table.resumed_other_side, table.late_packets) == (1, 1, 0))

    # K-2: same + unrelated traffic moving the packet clock past 120 s (busy interface)
    noise = [pk(T + dt, ("10.7.7.7", 7000), ("10.7.7.8", 7001), 10, 8, proto="UDP")
             for dt in range(121, 130)]
    busy, _ = replay(sorted(seq + noise, key=lambda q: q.timestamp), wall=False)
    keyed = [f for f in busy if f.src in (A_[0], B_[0])]
    checks["K-2: busy interface (age end by packet clock): key's flows identical to K-1"] = (
        content(keyed) == content(pkt_flows) and {f.end_reason for f in keyed[:1]} == {"age"})

    # K-3: resume beyond the memory window (start + 120 s + 3600 s) -> no D
    seq = [pk(T + dt, frm, to, 10, 8, proto="UDP")
           for dt, frm, to in [(0, A_, B_), (1, A_, B_), (3800, B_, A_), (3801, A_, B_)]]
    flows, table = replay(seq, wall=True, end=3900)
    late = [f for f in flows if f.start_us > round((T + 100) * 1e6)]
    checks["K-3: resume after 3800 s (beyond memory) -> sender's direction (src B, dport 5000)"] = (
        len(late) == 1 and (late[0].src, late[0].dport) == (B_[0], 5000)
        and table.resumed_after_age == 0)

    print("Checks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")
