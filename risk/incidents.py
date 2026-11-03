"""
Phase 10 - group alerted flows into incidents (display only; rules in docs/DECISION_RECORD.md).

HARD RULE: grouping never hides or drops an alert. Every alerted own flow
(low or urgent, shutdown included) belongs to exactly one incident.

  key   = remote endpoint (the non-Mac side), not the forward src
  time  = flow end time (last packet, packet clock)
  gap   = an alert joins its remote's incident if <= GAP after the previous
          alert of that remote; otherwise it starts a new incident
Alerts are sorted by (remote, time) first, so the result does not depend on
input order and a late alert that bridges two incidents merges them.
n_ports = distinct forward destination ports (CSV dport: the port the
initiator connected to).
Phase 11.2: n_inbound_ports = the same, only for flows the REMOTE started
(TCP: forward src = remote and first packet a pure SYN; UDP: forward src =
remote). IncidentTracker builds the same incidents incrementally, in scoring
order: an incident is final when now - last_seen > GAP + MAX_LATENESS.

Usage:  python -m risk.incidents                     (self-tests, R-I1..R-I4)
        python -m risk.incidents CSV --my-ip IP [--network CIDR]
"""

import argparse
import ipaddress
from collections import Counter
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

GAP = pd.Timedelta(seconds=300)
MAX_LATENESS = pd.Timedelta(seconds=125)   # convention: <= 120 s + 2 s margin + 1 s batch


def is_pure_syn(flags):
    return isinstance(flags, str) and "S" in flags and "A" not in flags


@dataclass
class Incident:
    remote: str
    first_seen: pd.Timestamp
    last_seen: pd.Timestamp
    n_flows: int = 0
    n_urgent: int = 0
    n_low: int = 0
    max_p: float = 0.0
    families: Counter = field(default_factory=Counter)
    ports: set = field(default_factory=set)
    inbound_ports: set = field(default_factory=set)
    id: int = 0
    merged_from: list = field(default_factory=list)

    @property
    def tier(self):
        return "urgent" if self.n_urgent else "low"

    @property
    def n_ports(self):
        return len(self.ports)

    @property
    def n_inbound_ports(self):
        return len(self.inbound_ports)

    def add(self, r):
        self.first_seen = min(self.first_seen, r.time)
        self.last_seen = max(self.last_seen, r.time)
        self.n_flows += 1
        self.n_urgent += r.tier == "urgent"
        self.n_low += r.tier == "low"
        self.max_p = max(self.max_p, float(r.p_attack))
        self.families[r.family] += 1
        self.ports.add(int(r.dport))
        if r.src == self.remote and (r.protocol != "TCP" or is_pure_syn(r.first_flags)):
            self.inbound_ports.add(int(r.dport))

    def merge(self, other):
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)
        self.n_flows += other.n_flows
        self.n_urgent += other.n_urgent
        self.n_low += other.n_low
        self.max_p = max(self.max_p, other.max_p)
        self.families += other.families
        self.ports |= other.ports
        self.inbound_ports |= other.inbound_ports
        self.merged_from += [other.id] + other.merged_from

    def touches(self, t, gap):
        return self.first_seen - gap <= t <= self.last_seen + gap


def own_alerts(d, my_ip, network=None):
    """Alerted own unicast flows of a live CSV, with 'remote' and 'time' columns."""
    special = {"255.255.255.255"}
    if network is not None:
        special.add(str(ipaddress.ip_network(network).broadcast_address))

    def is_special(ip):
        return ip in special or ipaddress.ip_address(ip).is_multicast

    own = (((d.src == my_ip) | (d.dst == my_ip))
           & ~d.src.map(is_special) & ~d.dst.map(is_special))
    a = d[own & (d.tier != "none")].copy()
    a["remote"] = a.dst.where(a.src == my_ip, a.src)
    a["time"] = pd.to_datetime(a.end_time)
    return a


def build_incidents(alerts, gap=GAP):
    """alerts: rows with remote, time, tier, p_attack, family, dport -> [Incident]."""
    out = []
    for remote, g in alerts.sort_values(["remote", "time"], kind="stable").groupby("remote"):
        current = None
        for r in g.itertuples():
            if current is None or r.time - current.last_seen > gap:
                current = Incident(remote, r.time, r.time)
                out.append(current)
            current.add(r)
    return sorted(out, key=lambda i: (i.first_seen, i.remote))


class IncidentTracker:
    """Incremental build_incidents(): feed alerts in scoring order."""

    def __init__(self, gap=GAP, max_lateness=MAX_LATENESS):
        self.gap, self.max_lateness = gap, max_lateness
        self.open = {}            # remote -> [open Incident]
        self.final = []
        self.late_alerts = 0      # alert that belongs to a FINAL incident: must stay 0
        self._next_id = 1

    def add(self, alerts, now):
        """alerts: DataFrame or iterable of rows; now: current time.
        Returns (created/changed/merged incidents, incidents that became final)."""
        rows = alerts.itertuples() if isinstance(alerts, pd.DataFrame) else alerts
        changed = {}
        for r in rows:
            inc = self._add_one(r)
            changed[inc.id] = inc
        closed = self._close(now)
        return [i for i in changed.values() if i not in closed], closed

    def finish(self):
        """End of capture: every open incident becomes final."""
        closed = [i for incs in self.open.values() for i in incs]
        self.open = {}
        self.final += closed
        return closed

    def incidents(self):
        every = self.final + [i for incs in self.open.values() for i in incs]
        return sorted(every, key=lambda i: (i.first_seen, i.remote))

    def _add_one(self, r):
        open_ = self.open.setdefault(r.remote, [])
        hit = sorted((i for i in open_ if i.touches(r.time, self.gap)), key=lambda i: i.first_seen)
        if any(i.remote == r.remote and i.touches(r.time, self.gap) for i in self.final):
            self.late_alerts += 1
        if not hit:
            inc = Incident(r.remote, r.time, r.time, id=self._next_id)
            self._next_id += 1
            open_.append(inc)
        else:
            inc = hit[0]
            for other in hit[1:]:
                inc.merge(other)
                open_.remove(other)
        inc.add(r)
        return inc

    def _close(self, now):
        closed = []
        for remote, incs in self.open.items():
            done = [i for i in incs if now - i.last_seen > self.gap + self.max_lateness]
            for i in done:
                incs.remove(i)
            closed += done
        self.final += closed
        return closed


def describe(i):
    fams = ", ".join(f"{k} {v}" for k, v in i.families.most_common())
    ports = sorted(i.ports) if i.n_ports <= 5 else f"{i.n_ports} ports"
    return (f"{i.tier:<7}{i.remote:<16}{i.first_seen:%H:%M:%S} -> {i.last_seen:%H:%M:%S}  "
            f"flows {i.n_flows} (urgent {i.n_urgent}, low {i.n_low})  max p {i.max_p:.2f}  "
            f"[{fams}]  dports {ports}  inbound {i.n_inbound_ports}")


def _self_test():
    from data_processing.data_loader import PROJECT_ROOT
    from risk.prepare_scores import RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK

    T0 = pd.Timestamp("2026-10-13 12:00:00")

    def alerts(rows, src=None, protocol="TCP", first_flags="S"):
        """rows: (remote, seconds after T0, tier, p, family, dport); src None = remote."""
        return pd.DataFrame([{"remote": r, "time": T0 + pd.Timedelta(seconds=s), "tier": t,
                              "p_attack": p, "family": f, "dport": port,
                              "src": r if src is None else src, "protocol": protocol,
                              "first_flags": first_flags}
                             for r, s, t, p, f, port in rows])

    def sig(incs):
        return [(i.remote, i.first_seen, i.last_seen, i.n_flows, i.n_urgent, i.n_low,
                 i.max_p, dict(i.families), sorted(i.ports), sorted(i.inbound_ports))
                for i in incs]

    def conserved(a, incs):
        return sum(i.n_flows for i in incs) == len(a)

    checks = {}
    A, B = "10.0.0.5", "10.0.0.9"

    # R-I2: hand-computed cases (each also checks R-I1 conservation)
    a = alerts([(A, 0, "low", 0.3, "DoS", 80), (A, 240, "low", 0.35, "DoS", 80)])
    inc = build_incidents(a)
    checks["same remote 4 min apart -> 1 incident"] = len(inc) == 1 and conserved(a, inc)

    a = alerts([(A, 0, "low", 0.3, "DoS", 80), (A, 360, "low", 0.3, "DoS", 80)])
    inc = build_incidents(a)
    checks["same remote 6 min gap -> 2 incidents"] = len(inc) == 2 and conserved(a, inc)

    a = alerts([(A, 0, "low", 0.3, "DoS", 80), (A, 300, "low", 0.3, "DoS", 80)])
    inc = build_incidents(a)
    checks["gap exactly 300 s -> joins (1 incident)"] = len(inc) == 1 and conserved(a, inc)

    a = alerts([(A, 0, "low", 0.3, "DoS", 80), (B, 10, "low", 0.3, "DoS", 80),
                (A, 20, "low", 0.3, "DoS", 81), (B, 30, "low", 0.3, "DoS", 80)])
    inc = build_incidents(a)
    checks["two remotes interleaved -> 2 incidents (2 flows each)"] = (
        len(inc) == 2 and [i.n_flows for i in inc] == [2, 2] and conserved(a, inc))

    a = alerts([(A, 0, "low", 0.31, "DoS", 22), (A, 5, "urgent", 0.97, "PortScan", 23),
                (A, 9, "low", 0.42, "DoS", 22)])
    i = build_incidents(a)[0]
    checks["urgent + low mix -> tier urgent, max p 0.97, counts 1/2, families, ports {22, 23}"] = (
        i.tier == "urgent" and i.max_p == 0.97 and (i.n_urgent, i.n_low) == (1, 2)
        and i.families == Counter({"DoS": 2, "PortScan": 1}) and i.ports == {22, 23})

    d = pd.DataFrame([
        {"src": "10.0.0.1", "sport": 50000, "dst": A, "dport": 443, "end_time": "2026-10-13T12:00:00",
         "p_attack": 0.10, "tier": "none", "family": "BENIGN", "protocol": "TCP", "first_flags": "S"},
        {"src": A, "sport": 40000, "dst": "10.0.0.1", "dport": 22, "end_time": "2026-10-13T12:00:01",
         "p_attack": 0.60, "tier": "urgent", "family": "PortScan", "protocol": "TCP",
         "first_flags": "S"},
        {"src": "10.0.0.1", "sport": 5353, "dst": "224.0.0.251", "dport": 5353,
         "end_time": "2026-10-13T12:00:02", "p_attack": 0.40, "tier": "low", "family": "DoS",
         "protocol": "UDP", "first_flags": None}])
    a = own_alerts(d, "10.0.0.1")
    inc = build_incidents(a)
    checks["non-alerted and multicast flows ignored; remote = non-Mac side"] = (
        len(a) == 1 and len(inc) == 1 and inc[0].remote == A and inc[0].ports == {22})

    a = alerts([(A, 0, "low", 0.3, "DoS", 80), (A, 500, "low", 0.3, "DoS", 80)])
    before = len(build_incidents(a))
    a = pd.concat([a, alerts([(A, 250, "low", 0.3, "DoS", 80)])], ignore_index=True)
    inc = build_incidents(a)
    checks["late alert bridging two incidents -> 1 merged (was 2)"] = (
        before == 2 and len(inc) == 1 and inc[0].n_flows == 3 and conserved(a, inc))

    a = alerts([(A, s, "low", 0.3 + s / 10_000, "DoS", 80 + s % 3) for s in range(0, 2000, 70)]
               + [(B, s, "urgent", 0.9, "PortScan", s) for s in range(0, 1500, 400)])
    ref = sig(build_incidents(a))
    same = all(sig(build_incidents(a.sample(frac=1, random_state=k))) == ref for k in range(5))
    checks["shuffled input (5 orders) -> identical incidents"] = same

    # R-I3: known answers from the real CSVs (fixed in docs/DECISION_RECORD.md before this code)
    live = PROJECT_ROOT / "data" / "live"
    from risk.known import known
    bridge, mac = "192.168.128.1", known("run4_my_ip")

    a = own_alerts(pd.read_csv(live / "live_20261012_215023.csv"), bridge)
    inc = build_incidents(a)
    i = inc[0]
    checks["Part 3 -> 1 incident: VM, 993 flows, 993 urgent, max p 1.00, PortScan 993, 993 ports"] = (
        len(inc) == 1 and i.remote == "192.168.128.2" and i.n_flows == 993 and i.n_urgent == 993
        and i.max_p == 1.0 and i.families == Counter({"PortScan": 993}) and i.n_ports == 993
        and conserved(a, inc))

    a = own_alerts(pd.read_csv(live / "live_20261012_223403.csv"), bridge)
    inc = build_incidents(a)
    i = inc[0]
    checks["Part 4 -> 1 incident: VM, 2 flows, 2 urgent, ports {5000, 7000}, max p 0.79"] = (
        len(inc) == 1 and i.remote == "192.168.128.2" and i.n_flows == 2 and i.n_urgent == 2
        and i.ports == {5000, 7000} and i.max_p == 0.79 and conserved(a, inc))

    a = own_alerts(pd.read_csv(live / "live_20261012_224746.csv"), mac)
    inc = build_incidents(a)
    checks["Run 4 -> 3 incidents, 1 flow each, all low, 1 port each"] = (
        len(inc) == 3 and all(i.n_flows == 1 and i.tier == "low" and i.n_ports == 1 for i in inc)
        and conserved(a, inc))

    a = own_alerts(pd.read_csv(RUN3_CSV), RUN3_MY_IP, RUN3_NETWORK)
    inc = build_incidents(a)
    expected = {tuple(x) for x in known("run3_incidents")}          # the hand list (private known answers)
    checks["Run 3 (own, shutdown incl.) -> 5 incidents = the hand list, all low, 1 flow each"] = (
        len(inc) == 5 and {(i.remote, next(iter(i.ports))) for i in inc} == expected
        and all(i.n_flows == 1 and i.tier == "low" and i.n_ports == 1 for i in inc)
        and conserved(a, inc))

    # ---- Phase 11.2 ----
    MAC = "10.0.0.1"
    Td = pd.Timedelta

    # I-1: n_inbound_ports
    i = build_incidents(alerts([(A, n, "urgent", 0.9, "PortScan", 1000 + n) for n in range(10)]))[0]
    checks["I-1: remote SYNs to 10 Mac ports -> n_inbound_ports 10"] = i.n_inbound_ports == 10
    i = build_incidents(alerts([(A, n, "urgent", 0.9, "PortScan", 1000 + n) for n in range(9)]))[0]
    checks["I-1: 9 ports -> 9 (boundary exact)"] = i.n_inbound_ports == 9
    i = build_incidents(alerts([(A, n, "urgent", 0.9, "DoS", 1000 + n) for n in range(10)],
                               src=MAC))[0]
    checks["I-1: Mac connects to 10 remote ports -> inbound 0, n_ports 10"] = (
        i.n_inbound_ports == 0 and i.n_ports == 10)
    rows = [(A, n, "low", 0.4, "DoS", 50000 + n) for n in range(3)]
    flags_ok = all(build_incidents(alerts(rows, first_flags=f))[0].n_inbound_ports == 0
                   for f in ("A", "PA", "SA", None))
    checks["I-1: remote first packet A / PA / SA / missing (TCP) -> inbound 0"] = flags_ok
    i = build_incidents(alerts([(A, 0, "low", 0.3, "DoS", 68)], protocol="UDP", first_flags=None))[0]
    checks["I-1: UDP, remote sends first -> inbound 1"] = i.inbound_ports == {68}

    # I-2: known answers (fixed in docs/DECISION_RECORD.md before this code)
    runs = {"Part 3": (live / "live_20261012_215023.csv", bridge, None),
            "Part 4": (live / "live_20261012_223403.csv", bridge, None),
            "run 3": (RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK),
            "run 4": (live / "live_20261012_224746.csv", mac, None),
            "K-5 run": (live / "live_20261013_222002.csv", mac, None)}
    csv = {name: pd.read_csv(path) for name, (path, _, _) in runs.items()}
    inbound = {name: {i.remote: sorted(i.inbound_ports)
                      for i in build_incidents(own_alerts(csv[name], ip, net))}
               for name, (_, ip, net) in runs.items()}
    checks["I-2: Part 3 inbound 993; Part 4 inbound [5000, 7000]"] = (
        len(inbound["Part 3"]["192.168.128.2"]) == 993
        and inbound["Part 4"]["192.168.128.2"] == [5000, 7000])
    checks["I-2: run 4 -> inbound 0 for all 3 incidents"] = (
        len(inbound["run 4"]) == 3 and all(v == [] for v in inbound["run 4"].values()))
    r3 = inbound["run 3"]
    checks["I-2: run 3 -> mDNS 0 (4 incidents), DHCP server inbound [68]"] = (
        r3.pop(known("run3_dhcp_server")) == [68] and len(r3) == 4 and all(v == [] for v in r3.values()))
    k5 = inbound["K-5 run"]
    s1, s2 = known("k5_tcp_servers")
    checks["I-2: K-5 run -> the two remote TCP servers (first flags PA and A) inbound 0"] = (
        k5[s1] == [] and k5[s2] == [])

    # I-3: incremental == batch on random streams (lateness 0-125 s)
    rng = np.random.default_rng(42)
    ok, late, merges, early = True, 0, 0, 0
    for _ in range(200):
        rows = []
        for r in [f"10.1.0.{k}" for k in range(rng.integers(2, 6))]:
            t = 0.0
            for _ in range(rng.integers(5, 25)):
                t += rng.exponential(200)
                rows.append({"remote": r, "time": T0 + Td(seconds=round(t, 6)),
                             "tier": rng.choice(["low", "urgent"]),
                             "p_attack": round(float(rng.uniform(0.3, 1)), 2),
                             "family": rng.choice(["DoS", "PortScan"]),
                             "dport": int(rng.integers(1, 30)),
                             "src": rng.choice([r, MAC]), "protocol": rng.choice(["TCP", "UDP"]),
                             "first_flags": rng.choice(["S", "SA", "A", "PA"]),
                             "score": t + rng.uniform(0, 125)})
        a = pd.DataFrame(rows).sort_values("score").reset_index(drop=True)
        tracker, start = IncidentTracker(), 0
        while start < len(a):
            batch = a.iloc[start:start + int(rng.integers(1, 6))]
            start += len(batch)
            early += len(tracker.add(batch.sample(frac=1, random_state=int(rng.integers(1e9))),
                                     T0 + Td(seconds=batch.score.max()))[1])
        tracker.finish()
        incs = tracker.incidents()
        ok &= sig(incs) == sig(build_incidents(a)) and conserved(a, incs)
        late += tracker.late_alerts
        merges += sum(len(i.merged_from) for i in incs)
    checks[f"I-3: 200 random streams: incremental == batch, no alert lost, late_alerts {late}"] = (
        ok and late == 0)
    checks[f"I-3: exercised: merges {merges} > 0, finals before end {early} > 0"] = (
        merges > 0 and early > 0)

    # I-4: merge by hand. (0 s / 500 s as first written is infeasible: the 0 s incident is final
    # at now 500 s > 425 s. Same shape with 0 s / 360 s, late alert at 240 s scored at 360 s.)
    tracker = IncidentTracker()
    c1, f1 = tracker.add(alerts([(A, 0, "low", 0.3, "DoS", 80)]), T0)
    c2, f2 = tracker.add(alerts([(A, 360, "urgent", 0.8, "DoS", 81)]), T0 + Td(seconds=360))
    two_open = len(tracker.open[A]) == 2
    c3, f3 = tracker.add(alerts([(A, 240, "low", 0.4, "DoS", 82)]), T0 + Td(seconds=360))
    i = tracker.open[A][0] if len(tracker.open[A]) == 1 else None
    checks["I-4: 0 s + 360 s -> 2 open; late 240 s -> 1 incident, 3 flows, merge recorded, none final"] = (
        two_open and i is not None and i.n_flows == 3 and i.id == 1 and i.merged_from == [2]
        and i.tier == "urgent" and not (f1 or f2 or f3) and [x.id for x in c3] == [1])

    # I-5: finality
    tracker = IncidentTracker()
    tracker.add(alerts([(A, 0, "low", 0.3, "DoS", 80)]), T0)
    _, at_425 = tracker.add([], T0 + Td(seconds=425))
    _, after = tracker.add([], T0 + Td(seconds=425, microseconds=1))
    final = after[0] if after else None
    tracker.add(alerts([(A, 200, "low", 0.3, "DoS", 80)]), T0 + Td(seconds=430))
    checks["I-5: not final at 425 s, final at 425 s + 1 us; late alert -> late_alerts 1, "
           "new incident, final unchanged"] = (
        at_425 == [] and final is not None and final.n_flows == 1 and tracker.late_alerts == 1
        and len(tracker.open[A]) == 1 and tracker.open[A][0].id == 2)

    # I-6: real CSVs in ROW order (real scoring order), now = max end_time seen so far
    for name, (_, ip, net) in runs.items():
        d = csv[name]
        a = own_alerts(d, ip, net)
        tracker, now, out_of_order, early = IncidentTracker(), None, 0, 0
        for idx, t in zip(d.index, pd.to_datetime(d.end_time)):
            now = t if now is None else max(now, t)
            batch = a.loc[[idx]] if idx in a.index else []
            if len(batch):
                out_of_order += a.at[idx, "time"] < now
            early += len(tracker.add(batch, now)[1])
        tracker.finish()
        incs = tracker.incidents()
        checks[f"I-6/I-7: {name}: row-order replay == batch ({len(incs)} incidents), "
               f"no alert lost, late 0 [info: out-of-order alerts {out_of_order}, "
               f"finals before end {early}]"] = (
            sig(incs) == sig(build_incidents(a)) and conserved(a, incs) and tracker.late_alerts == 0)

    print("Checks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", nargs="?", help="live CSV; omit to run the self-tests")
    parser.add_argument("--my-ip", help="this Mac's IPv4 on the capture interface")
    parser.add_argument("--network", help="interface network (CIDR), for its broadcast address")
    parser.add_argument("--gap", type=float, default=GAP.total_seconds(), help="seconds")
    args = parser.parse_args()

    if args.csv is None:
        _self_test()
    else:
        if args.my_ip is None:
            parser.error("--my-ip is required with a CSV")
        a = own_alerts(pd.read_csv(args.csv), args.my_ip, args.network)
        incs = build_incidents(a, pd.Timedelta(seconds=args.gap))
        print(f"{len(a)} alerted own flows -> {len(incs)} incidents (gap {args.gap:.0f} s)")
        for i in incs:
            print("  " + describe(i))
