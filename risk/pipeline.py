"""
Phase 11.4 - incident + decision pipeline, the exact code live_detect calls.

  step(rows, now): scored flow rows of one batch (the live CSV row dicts)
      -> own unicast alerts -> IncidentTracker.add -> DecisionEngine.update
      -> decision Events
  finish(): end of capture -> all incidents final

Also writes/reads the per-run files next to the flows CSV live_<stamp>.csv:
  runinfo_<stamp>.json    interface, IPs, protected list, settings (at start)
  decisions_<stamp>.csv   one row per decision event
  incidents_<stamp>.csv   final incidents (at shutdown)

Usage:  python -m risk.pipeline                      (W-1 offline replay)
        python -m risk.pipeline --check <stamp>      (W-2 on a live run's files)
"""

import argparse
import json

import pandas as pd

from data_processing.data_loader import PROJECT_ROOT
from risk.decide import LEVEL, DecisionEngine
from risk.incidents import IncidentTracker, own_alerts

LIVE_DIR = PROJECT_ROOT / "data" / "live"
DECISION_COLUMNS = ["decided_at", "incident_id", "remote", "action", "notify", "folded", "reason"]
RUNINFO_KEYS = ["started_at", "iface", "scope", "own_ip", "network", "gateway", "dns", "broadcast",
                "settings"]


class IncidentPipeline:
    def __init__(self, my_ip, network, protected, cfg=None):
        self.my_ip, self.network = my_ip, network
        if cfg is None:
            self.tracker, self.engine = IncidentTracker(), DecisionEngine(protected)
        else:
            i, d = cfg["incidents"], cfg["decisions"]
            self.tracker = IncidentTracker(pd.Timedelta(seconds=i["gap_s"]),
                                           pd.Timedelta(seconds=i["max_lateness_s"]))
            self.engine = DecisionEngine(protected, d["n_block"], d["notify_cap"],
                                         pd.Timedelta(seconds=d["notify_window_s"]))
        self.n_alerts = 0                       # own unicast alerts fed in (R-I1 live)

    def step(self, rows, now):
        """rows: list of flow row dicts (may be empty); now: wall clock."""
        now = pd.Timestamp(now)
        alerts = []
        if rows:
            alerts = own_alerts(pd.DataFrame(rows), self.my_ip, self.network)
            self.n_alerts += len(alerts)
        changed, _ = self.tracker.add(alerts, now)
        return self.engine.update(changed, now)

    def finish(self):
        self.tracker.finish()
        return self.tracker.incidents()

    def final_action(self, inc):
        level = self.engine.level.get(inc.id, 0)
        return next((a for a, v in LEVEL.items() if v == level), "")


def event_row(e):
    return {"decided_at": e.time.isoformat(), "incident_id": e.incident_id, "remote": e.remote,
            "action": e.action, "notify": e.notify, "folded": e.folded, "reason": e.reason}


def incident_row(inc, action):
    return {"id": inc.id, "remote": inc.remote, "first_seen": inc.first_seen.isoformat(),
            "last_seen": inc.last_seen.isoformat(), "n_flows": inc.n_flows,
            "n_urgent": inc.n_urgent, "n_low": inc.n_low, "tier": inc.tier,
            "max_p": inc.max_p, "families": dict(inc.families), "n_ports": inc.n_ports,
            "n_inbound_ports": inc.n_inbound_ports,
            "inbound_ports": sorted(inc.inbound_ports) if inc.n_inbound_ports <= 20 else "",
            "merged_from": inc.merged_from, "final_action": action}


def replay(d, my_ip, network=None):
    """W-1: rows in CSV order; consecutive 'shutdown' rows form ONE batch (they were scored
    in one flush), every other row its own batch; now = max end_time seen so far."""
    from risk.decide import Protected
    pipe = IncidentPipeline(my_ip, network, Protected(own={my_ip}))
    rows = d.to_dict("records")
    batches, i = [], 0
    while i < len(rows):
        j = i + 1
        if rows[i]["end_reason"] == "shutdown":
            while j < len(rows) and rows[j]["end_reason"] == "shutdown":
                j += 1
        batches.append(rows[i:j])
        i = j
    events, now = [], None
    for b in batches:
        t = max(pd.Timestamp(r["end_time"]) for r in b)
        now = t if now is None else max(now, t)
        events += pipe.step(b, now)
    incs = pipe.finish()
    return pipe, events, incs


def _self_test():
    from risk.known import known
    from risk.prepare_scores import RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK

    runs = {"Part 3": (LIVE_DIR / "live_20261012_215023.csv", "192.168.128.1", None),
            "Part 4": (LIVE_DIR / "live_20261012_223403.csv", "192.168.128.1", None),
            "run 3": (RUN3_CSV, RUN3_MY_IP, RUN3_NETWORK),
            "run 4": (LIVE_DIR / "live_20261012_224746.csv", known("run4_my_ip"), None)}
    expected = {"Part 3": {"192.168.128.2": "RECOMMEND_BLOCK"},
                "Part 4": {"192.168.128.2": "NOTIFY"}}
    checks = {}
    for name, (path, ip, net) in runs.items():
        pipe, events, incs = replay(pd.read_csv(path), ip, net)
        final = {i.remote: pipe.final_action(i) for i in incs}
        notes = sum(e.notify for e in events if e.action != "SUMMARY")
        summaries = sum(e.action == "SUMMARY" for e in events)
        if name in expected:
            ok = final == expected[name]
        else:
            ok = len(final) == {"run 3": 5, "run 4": 3}[name] and set(final.values()) == {"SHOW"}
        if name == "Part 3":
            ok &= notes == 1 and summaries == 0
        ok &= (sum(i.n_flows for i in incs) == pipe.n_alerts and pipe.tracker.late_alerts == 0
               and {e.incident_id for e in events if e.incident_id} == {i.id for i in incs})
        checks[f"W-1 {name}: final {sorted(set(final.values()))}, notifications {notes}, "
               f"SUMMARY {summaries}, every incident logged, no alert lost, late 0"] = ok

    print("Checks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    print("\n[SUCCESS] All checks passed." if all(checks.values())
          else "\n[ERROR] Some checks failed.")


def check_run(stamp):
    """W-2 on the files of one live run."""
    info = json.loads((LIVE_DIR / f"runinfo_{stamp}.json").read_text())
    flows = pd.read_csv(LIVE_DIR / f"live_{stamp}.csv")
    incs = pd.read_csv(LIVE_DIR / f"incidents_{stamp}.csv")
    dec = pd.read_csv(LIVE_DIR / f"decisions_{stamp}.csv")
    own = own_alerts(flows, info["own_ip"], info["network"])
    checks = {
        f"run-info record has all fields ({', '.join(RUNINFO_KEYS)})":
            all(k in info for k in RUNINFO_KEYS),
        f"every scored flow has scored_at ({len(flows):,} flows)":
            "scored_at" in flows and flows.scored_at.notna().all(),
        f"incident flows {incs.n_flows.sum() if len(incs) else 0} == own alerts {len(own)} (R-I1)":
            (incs.n_flows.sum() if len(incs) else 0) == len(own),
        f"every incident has a decision row ({len(incs)} incidents)":
            set(incs.id) <= set(dec.incident_id.dropna().astype(int)),
        f"decision rows {len(dec)} == decision events {info.get('end', {}).get('decision_events')}":
            len(dec) == info.get("end", {}).get("decision_events"),
        f"late_alerts 0 (got {info.get('end', {}).get('late_alerts')})":
            info.get("end", {}).get("late_alerts") == 0,
    }
    print(f"W-2 for run {stamp} (iface {info['iface']}, own IP {info['own_ip']}):")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
    note = dec[dec.action != "SUMMARY"]
    print(f"Info: final actions {incs.final_action.value_counts().to_dict() if len(incs) else {}}; "
          f"notification lines {int(dec.notify.sum())} (SUMMARY {int((dec.action == 'SUMMARY').sum())}); "
          f"folded {int(note.folded.sum())}")
    print("\n[SUCCESS] W-2 holds." if all(checks.values()) else "\n[ERROR] W-2 fails.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", metavar="STAMP", help="e.g. 20261027_213000")
    args = parser.parse_args()
    check_run(args.check) if args.check else _self_test()
