"""
Phase 11.3 - decision engine: incident -> decision (rules D-1..D-5 in docs/DECISION_RECORD.md).

Phase 11 DECIDES, Phase 12 ACTS: nothing here blocks or notifies for real.

  decide(incident, protected)  pure function -> Decision(action, level, reason)
    tier low                                        -> SHOW
    tier urgent, n_inbound_ports < N                -> NOTIFY
    tier urgent, n_inbound_ports >= N, protected    -> NOTIFY ("block withheld: protected (<type>)")
    tier urgent, n_inbound_ports >= N, unprotected  -> RECOMMEND_BLOCK
  DecisionEngine.update(incidents, now)  the stateful part (D-1, D-2, D-5):
    every incident update is LOGGED (one event each, nothing hidden);
    decisions only rise within an incident (a merged incident keeps the
    highest level of its parts); a notification only when the level RISES to
    NOTIFY or RECOMMEND_BLOCK; global cap NOTIFY_CAP per NOTIFY_WINDOW, the
    rest are logged as folded and summarised in one SUMMARY event.

Protected remotes (D-4) are read at startup: own IPs and broadcast from
ifconfig, default gateway from `route -n get default`, DNS servers from
`scutil --dns`; multicast, loopback and link-local by address type.
N, NOTIFY_CAP and NOTIFY_WINDOW are policy conventions, not tuned (Phase 17).

Usage:  python -m risk.decide                       (self-tests, E-1 + E-2)
        python -m risk.decide --show-protected en0  (read and print the protected list)
"""

import argparse
import ipaddress
import re
import subprocess
from dataclasses import dataclass, field

import pandas as pd

N_BLOCK = 10                                  # inbound ports for RECOMMEND_BLOCK
NOTIFY_CAP = 5                                # notifications per window
NOTIFY_WINDOW = pd.Timedelta(seconds=60)
LEVEL = {"SHOW": 1, "NOTIFY": 2, "RECOMMEND_BLOCK": 3}


@dataclass
class Protected:
    own: set = field(default_factory=set)
    gateway: set = field(default_factory=set)
    dns: set = field(default_factory=set)
    broadcast: set = field(default_factory=lambda: {"255.255.255.255"})

    def type_of(self, ip):
        """Why this remote must never be blocked, or None."""
        for name, ips in (("own IP", self.own), ("gateway", self.gateway),
                          ("DNS server", self.dns), ("broadcast", self.broadcast)):
            if ip in ips:
                return name
        a = ipaddress.ip_address(ip)
        if a.is_multicast:
            return "multicast"
        if a.is_loopback:
            return "loopback"
        if a.is_link_local:
            return "link-local"
        return None


@dataclass
class Decision:
    action: str
    level: int
    reason: str


@dataclass
class Event:
    time: pd.Timestamp
    incident_id: int
    remote: str
    action: str
    reason: str
    notify: bool          # a notification is sent (Phase 12 acts on it)
    folded: bool = False  # would notify, but over the global cap -> in the SUMMARY



def plural(n, word):
    """'1 flow', '2 flows' (reason strings only)."""
    return f"{n} {word}{'' if n == 1 else 's'}"

def decide(inc, protected, n_block=N_BLOCK, earlier=0):
    """Pure function: Incident -> Decision. earlier = earlier incidents of this remote (info)."""
    facts = (f"max p {inc.max_p:.2f}, {plural(inc.n_flows, 'flow')} (urgent {inc.n_urgent}), "
             f"{plural(inc.n_inbound_ports, 'inbound port')}")
    if inc.tier != "urgent":
        action, why = "SHOW", "low tier"
    elif inc.n_inbound_ports < n_block:
        action, why = "NOTIFY", f"urgent, inbound ports < {n_block}"
    else:
        kind = protected.type_of(inc.remote)
        if kind:
            action, why = "NOTIFY", f"block withheld: protected ({kind}); urgent, inbound ports >= {n_block}"
        else:
            action, why = "RECOMMEND_BLOCK", f"urgent, inbound ports >= {n_block} (scan-like)"
    reason = f"{why}: {facts}"
    if earlier:
        reason += f"; earlier incidents from this remote: {earlier} (info only)"
    return Decision(action, LEVEL[action], reason)


class DecisionEngine:
    def __init__(self, protected, n_block=N_BLOCK, cap=NOTIFY_CAP, window=NOTIFY_WINDOW):
        self.protected, self.n_block, self.cap, self.window = protected, n_block, cap, window
        self.level = {}           # incident id -> highest level decided
        self.ids = {}             # remote -> incident ids seen (merged ones removed)
        self.sent = []            # times of notifications sent (for the cap)
        self.folded_total = 0

    def update(self, incidents, now):
        """Changed/new incidents (e.g. from IncidentTracker.add) -> list of Events."""
        events, folded = [], 0
        self.sent = [t for t in self.sent if now - t < self.window]
        for inc in incidents:
            ids = self.ids.setdefault(inc.remote, set())
            ids.difference_update(inc.merged_from)
            ids.add(inc.id)
            earlier = sum(1 for i in ids if i < inc.id)
            d = decide(inc, self.protected, self.n_block, earlier)
            before = max([self.level.get(i, 0) for i in [inc.id] + inc.merged_from])
            level = max(before, d.level)                 # D-5: never downgraded
            if level > d.level:                          # kept from a merged part
                action = next(a for a, v in LEVEL.items() if v == level)
                d = Decision(action, level, f"{d.reason}; kept {action} from merged incident")
            self.level[inc.id] = level
            rises = level > before and level >= LEVEL["NOTIFY"]
            notify = rises and len(self.sent) < self.cap
            if notify:
                self.sent.append(now)
            folded += rises and not notify
            events.append(Event(now, inc.id, inc.remote, d.action, d.reason, notify,
                                rises and not notify))
        if folded:
            self.folded_total += folded
            events.append(Event(now, None, None, "SUMMARY",
                                f"{plural(folded, 'more notification')} folded (cap {self.cap} per "
                                f"{self.window.total_seconds():.0f} s); all are in the log",
                                notify=True))
        return events


def parse_gateway(route_output):
    m = re.search(r"gateway:\s*(\S+)", route_output)
    return {m.group(1)} if m else set()


def parse_dns(scutil_output):
    """IPv4 nameservers only (IPv6 is not parsed by this project)."""
    found = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", scutil_output)
    return {ip for ip in found if ipaddress.ip_address(ip).version == 4}


def read_protected(iface):
    """Protected remotes for this machine, read at startup."""
    from inference.live_detect import interface_addresses
    ip, network, _ = interface_addresses(iface)
    run = lambda cmd: subprocess.run(cmd, capture_output=True, text=True).stdout
    return Protected(own={ip}, gateway=parse_gateway(run(["route", "-n", "get", "default"])),
                     dns=parse_dns(run(["scutil", "--dns"])),
                     broadcast={"255.255.255.255", str(network.broadcast_address)})


def _self_test():
    from collections import Counter

    from data_processing.data_loader import PROJECT_ROOT
    from risk.incidents import Incident, build_incidents, own_alerts
    from risk.prepare_scores import RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK

    T0 = pd.Timestamp("2026-10-27 12:00:00")
    R = "10.0.0.5"
    prot = Protected(own={"10.0.0.1"}, gateway={"10.0.0.254"}, dns={"10.0.0.53"},
                     broadcast={"255.255.255.255", "10.0.0.255"})

    def inc(remote=R, tier="urgent", inbound=0, ports=None, id=1, merged_from=None, p=0.9):
        i = Incident(remote, T0, T0, n_flows=max(inbound, 1), n_urgent=tier == "urgent",
                     n_low=tier == "low", max_p=p, families=Counter({"PortScan": 1}),
                     ports=set(ports if ports is not None else range(1, inbound + 1)),
                     inbound_ports=set(range(1, inbound + 1)), id=id,
                     merged_from=merged_from or [])
        return i

    checks = {}

    # E-1: every branch and boundary
    checks["low tier -> SHOW"] = decide(inc(tier="low"), prot).action == "SHOW"
    checks["low tier with 50 inbound ports -> SHOW"] = (
        decide(inc(tier="low", inbound=50), prot).action == "SHOW")
    checks["urgent, 9 inbound ports -> NOTIFY"] = decide(inc(inbound=9), prot).action == "NOTIFY"
    d = decide(inc(inbound=10), prot)
    checks["urgent, 10 inbound ports -> RECOMMEND_BLOCK, reason names the branch and numbers"] = (
        d.action == "RECOMMEND_BLOCK" and "inbound ports >= 10" in d.reason
        and "10 inbound ports" in d.reason)
    out = inc(inbound=0, ports=range(1, 11))
    checks["urgent, 10 OUTBOUND ports (n_ports 10, inbound 0) -> NOTIFY, no block"] = (
        out.n_ports == 10 and decide(out, prot).action == "NOTIFY")
    kinds = {"10.0.0.1": "own IP", "10.0.0.254": "gateway", "10.0.0.53": "DNS server",
             "10.0.0.255": "broadcast", "255.255.255.255": "broadcast",
             "224.0.0.251": "multicast", "127.0.0.1": "loopback", "169.254.3.4": "link-local"}
    ok = True
    for ip, kind in kinds.items():
        d = decide(inc(remote=ip, inbound=20), prot)
        ok &= d.action == "NOTIFY" and f"block withheld: protected ({kind})" in d.reason
    checks["each protected type (own, gateway, DNS, broadcast x2, multicast, loopback, "
           "link-local) -> NOTIFY with reason"] = ok
    checks["unprotected public remote -> type None"] = prot.type_of("8.8.8.8") is None

    # D-2 / D-5: escalation, no repeat notification, merges
    eng = DecisionEngine(prot)
    e1 = eng.update([inc(tier="low")], T0)
    e2 = eng.update([inc(inbound=3)], T0 + pd.Timedelta(seconds=1))
    e3 = eng.update([inc(inbound=12)], T0 + pd.Timedelta(seconds=2))
    e4 = eng.update([inc(inbound=15)], T0 + pd.Timedelta(seconds=3))
    seq = [(e[0].action, e[0].notify) for e in (e1, e2, e3, e4)]
    checks["escalation SHOW -> NOTIFY -> RECOMMEND_BLOCK -> (same): notify only on each rise; "
           "every update logged"] = seq == [("SHOW", False), ("NOTIFY", True),
                                           ("RECOMMEND_BLOCK", True), ("RECOMMEND_BLOCK", False)]

    eng = DecisionEngine(prot)
    eng.update([inc(inbound=12, id=1)], T0)                    # id 1: RECOMMEND_BLOCK
    eng.update([inc(inbound=2, id=2)], T0)                     # id 2: NOTIFY
    merged = inc(inbound=2, id=2, merged_from=[1])             # 2 absorbs 1 (synthetic)
    e = eng.update([merged], T0 + pd.Timedelta(seconds=5))[0]
    checks["merge: incident keeps the higher level (RECOMMEND_BLOCK), no new notification"] = (
        e.action == "RECOMMEND_BLOCK" and not e.notify and "kept RECOMMEND_BLOCK" in e.reason)
    eng = DecisionEngine(prot)
    eng.update([inc(inbound=2, id=1)], T0)
    eng.update([inc(inbound=2, id=2)], T0)
    e = eng.update([inc(inbound=3, id=1, merged_from=[2])], T0 + pd.Timedelta(seconds=5))[0]
    checks["merge of two NOTIFY incidents -> NOTIFY, no repeat notification"] = (
        e.action == "NOTIFY" and not e.notify)

    eng = DecisionEngine(prot)
    eng.update([inc(remote=R, inbound=1, id=1)], T0)
    e = eng.update([inc(remote=R, inbound=1, id=3)], T0 + pd.Timedelta(minutes=20))[0]
    checks["repeat offender: earlier incident count in reason, decision unchanged (info only)"] = (
        e.action == "NOTIFY" and "earlier incidents from this remote: 1 (info only)" in e.reason)

    # D-2 global cap: 7 urgent incidents at once -> 5 notify, 2 folded + 1 SUMMARY
    eng = DecisionEngine(prot)
    ev = eng.update([inc(remote=f"10.9.0.{k}", inbound=1, id=k) for k in range(1, 8)], T0)
    sent = sum(e.notify for e in ev if e.action != "SUMMARY")
    summary = [e for e in ev if e.action == "SUMMARY"]
    checks["cap: 7 at once -> 5 notified, 2 folded (logged), 1 SUMMARY line"] = (
        sent == 5 and sum(e.folded for e in ev) == 2 and len(summary) == 1
        and "2 more notifications folded" in summary[0].reason and len(ev) == 8)
    ev = eng.update([inc(remote="10.9.1.1", inbound=1, id=20)], T0 + pd.Timedelta(seconds=59))
    checks["cap: still full at 59 s -> folded"] = ev[0].folded and not ev[0].notify
    ev = eng.update([inc(remote="10.9.1.2", inbound=1, id=21)], T0 + pd.Timedelta(seconds=60))
    checks["cap: window passed at 60 s -> notified again"] = ev[0].notify

    # startup parsing (sample outputs in the macOS format)
    route = "   route to: default\ndestination: default\n       mask: default\n    gateway: 10.20.0.1\n  interface: en0\n"
    scutil = ("DNS configuration\n\nresolver #1\n  nameserver[0] : 10.20.0.1\n"
              "  nameserver[1] : fe80::1%en0\n  nameserver[2] : 8.8.8.8\n")
    checks["parse route gateway / scutil DNS (IPv4 only, deduplicated)"] = (
        parse_gateway(route) == {"10.20.0.1"} and parse_dns(scutil) == {"10.20.0.1", "8.8.8.8"}
        and parse_gateway("") == set())

    from risk.known import known
    # E-2: known answers on seen data (gateway/DNS unknown for these runs -> own IP + broadcast only)
    live = PROJECT_ROOT / "data" / "live"
    runs = {"Part 3": (live / "live_20261012_215023.csv", "192.168.128.1", None),
            "Part 4": (live / "live_20261012_223403.csv", "192.168.128.1", None),
            "run 3": (RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK),
            "run 4": (live / "live_20261012_224746.csv", known("run4_my_ip"), None)}
    actions = {}
    for name, (path, ip, net) in runs.items():
        eng = DecisionEngine(Protected(own={ip}))
        ev = eng.update(build_incidents(own_alerts(pd.read_csv(path), ip, net)), T0)
        actions[name] = [(e.remote, e.action) for e in ev]
    checks["E-2: Part 3 -> RECOMMEND_BLOCK 192.168.128.2"] = (
        actions["Part 3"] == [("192.168.128.2", "RECOMMEND_BLOCK")])
    checks["E-2: Part 4 -> NOTIFY only (2 inbound ports < 10)"] = (
        actions["Part 4"] == [("192.168.128.2", "NOTIFY")])
    checks["E-2: run 3 -> SHOW only (5 incidents, incl. the DHCP server)"] = (
        len(actions["run 3"]) == 5 and {a for _, a in actions["run 3"]} == {"SHOW"})
    checks["E-2: run 4 -> SHOW only (3 incidents)"] = (
        len(actions["run 4"]) == 3 and {a for _, a in actions["run 4"]} == {"SHOW"})

    print("Checks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--show-protected", metavar="IFACE",
                        help="read and print this machine's protected list")
    args = parser.parse_args()
    if args.show_protected:
        p = read_protected(args.show_protected)
        print(f"Protected remotes ({args.show_protected}):")
        for name in ("own", "gateway", "dns", "broadcast"):
            print(f"  {name:<10}{sorted(getattr(p, name)) or 'none found'}")
        print("  plus by address type: multicast, loopback (127/8), link-local (169.254/16)")
    else:
        _self_test()
