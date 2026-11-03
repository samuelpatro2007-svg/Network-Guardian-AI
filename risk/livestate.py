"""
Phase 15 live - a small JSON "live state" written by live_detect after every batch,
polled by the dashboard (every 3 s) during a capture.

  livestate_<stamp>.json   {stamp, running, capture_state (running / ended / failed), failed (reason),
                            failed_at, updated_at, summary (same shape as
                            /api/runs/<stamp>/summary), incidents (incident rows),
                            decisions {total, events (last 300)}, alerts (last 200)}

Written atomically (temp file + os.replace) so the dashboard never reads half a file.
A state is LIVE while running is true and the file is fresher than STALE_S.

Usage:  python -m risk.livestate     self-test: replay runs batch by batch, the final
                                     live state must match the final incidents
"""

import json
import os
from collections import Counter, deque
from datetime import datetime

from risk.pipeline import LIVE_DIR, event_row, incident_row

STALE_S = 10
MAX_ALERTS, MAX_EVENTS = 200, 300


class LiveState:
    def __init__(self, stamp, runinfo, live_dir=LIVE_DIR):
        self.stamp, self.runinfo = stamp, runinfo
        self.path = live_dir / f"livestate_{stamp}.json"
        self.alerts = deque(maxlen=MAX_ALERTS)
        self.events = deque(maxlen=MAX_EVENTS)
        self.n_events = 0
        self.per_minute = Counter()          # (minute, tier) -> alerts
        self.per_second = {}                 # flow end second -> [urgent, low, flows] (dashboard trend charts)
        self.n_rows = 0                      # = CSV row_id of the next scored flow

    def add(self, rows, events):
        """rows: scored flow row dicts of one batch (CSV order); events: decision Events."""
        for r in rows:
            sec = self.per_second.setdefault(str(r["end_time"])[:19], [0, 0, 0])
            sec[2] += 1
            if r["tier"] in ("urgent", "low"):
                sec[0 if r["tier"] == "urgent" else 1] += 1
            if r["tier"] != "none":
                self.alerts.append({k: r.get(k) for k in (
                    "end_time", "scored_at", "src", "sport", "dst", "dport", "protocol", "n_packets",
                    "end_reason", "first_flags", "p_attack", "tier", "family")} | {"row_id": self.n_rows})
                self.per_minute[(str(r["end_time"])[:16], r["tier"])] += 1
            self.n_rows += 1
        for e in events:
            self.events.append(event_row(e))
            self.n_events += 1

    def build(self, pipeline, stats, running, failed=None, failed_at=None):
        incs = pipeline.tracker.incidents()
        inc_rows = []
        for i in incs:
            row = incident_row(i, pipeline.final_action(i))
            row["families"] = str(row["families"])            # same text form as the incidents CSV
            row["final"] = i in pipeline.tracker.final
            inc_rows.append(row)
        finals = Counter(r["final_action"] for r in inc_rows)
        minutes = sorted({m for m, _ in self.per_minute})
        run = {"stamp": self.stamp, "started_at": self.runinfo.get("started_at"), "ended_at": None,
               "iface": self.runinfo.get("iface"), "own_ip": self.runinfo.get("own_ip"),
               "network": self.runinfo.get("network"), "gateway": ",".join(self.runinfo.get("gateway", [])),
               "late_alerts": pipeline.tracker.late_alerts}
        u, l = stats.get("tier_urgent", 0), stats.get("tier_low", 0)
        summary = {"run": run, "flows": stats.get("flows_scored", 0), "urgent": u, "low": l, "alerts": u + l,
                   "incidents": len(incs), "final_decisions": dict(finals),
                   "notifications": stats.get("notify_True", 0), "packets": stats.get("packets", 0),
                   "capture_kernel_received": stats.get("capture_kernel_received"),
                   "capture_kernel_dropped": stats.get("capture_kernel_dropped"),
                   "capture_failed": failed, "capture_failed_at": failed_at,
                   "alerts_per_minute": [{"minute": m, "urgent": self.per_minute[(m, "urgent")],
                                          "low": self.per_minute[(m, "low")]} for m in minutes]}
        state = "failed" if failed else "running" if running else "ended"
        return {"stamp": self.stamp, "running": running, "capture_state": state, "failed": failed,
                "failed_at": failed_at, "updated_at": datetime.now().isoformat(),
                "summary": summary, "incidents": inc_rows,
                "decisions": {"total": self.n_events, "events": list(self.events)},
                "alerts": list(self.alerts),
                "per_second": [[k, *v] for k, v in sorted(self.per_second.items())]}

    def write(self, pipeline, stats, running=True, failed=None, failed_at=None):
        """failed: reason if the capture died before the duration ended (shown as 'capture failed');
        failed_at: when (datetime or ISO text) - results after it are incomplete."""
        if isinstance(failed_at, datetime):
            failed_at = failed_at.isoformat()
        state = self.build(pipeline, stats, running, failed, failed_at)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, default=str))
        os.replace(tmp, self.path)
        return state


def read_live(live_dir=LIVE_DIR):
    """Newest live state -> (is_live, state or None)."""
    files = sorted(live_dir.glob("livestate_*.json"), key=lambda p: p.stat().st_mtime)
    if not files:
        return False, None
    try:
        state = json.loads(files[-1].read_text())
    except (OSError, json.JSONDecodeError):
        return False, None
    age = datetime.now().timestamp() - files[-1].stat().st_mtime
    return bool(state.get("running")) and age < STALE_S, state


def _self_test():
    import tempfile
    from pathlib import Path

    import pandas as pd

    from risk.decide import Protected
    from risk.pipeline import IncidentPipeline

    checks = {}
    runs = ["20261027_161038", "20261027_170042", "20261027_155523"]
    with tempfile.TemporaryDirectory() as tmp:
        for stamp in runs:
            info = json.loads((LIVE_DIR / f"runinfo_{stamp}.json").read_text())
            d = pd.read_csv(LIVE_DIR / f"live_{stamp}.csv")
            pipe = IncidentPipeline(info["own_ip"], info["network"], Protected(own={info["own_ip"]}))
            live = LiveState(stamp, info, Path(tmp))
            stats, totals_ok, last_alerts = Counter(), True, 0
            # replay in the real scoring batches (rows with the same scored_at = one live batch)
            for _, b in d.groupby("scored_at", sort=False):
                rows = b.to_dict("records")
                for r in rows:
                    stats["flows_scored"] += 1
                    stats[f"tier_{r['tier']}"] += 1
                events = pipe.step(rows, pd.Timestamp(rows[0]["scored_at"]))
                stats["notify_True"] += sum(e.notify for e in events)
                live.add(rows, events)
                st = live.write(pipe, stats)
                n_alerts = st["summary"]["alerts"]
                totals_ok &= n_alerts >= last_alerts and st["running"]
                last_alerts = n_alerts
            pipe.finish()
            final = live.write(pipe, stats, running=False)
            back = json.loads(live.path.read_text())
            ref = pd.read_csv(LIVE_DIR / f"incidents_{stamp}.csv")
            got = [(r["id"], r["remote"], r["n_flows"], r["final_action"]) for r in back["incidents"]]
            want = list(zip(ref.id, ref.remote, ref.n_flows, ref.final_action))
            checks[f"{stamp}: final live state incidents == incidents CSV {want[:2]}{'...' if len(want) > 2 else ''}"] = (
                got == want and all(r["final"] for r in back["incidents"]))
            checks[f"{stamp}: alerts {final['summary']['alerts']} == CSV alerts, decision events "
                   f"{final['decisions']['total']} == decisions CSV, totals never fall, not running at end"] = (
                final["summary"]["alerts"] == int((d.tier != "none").sum())
                and final["decisions"]["total"] == len(pd.read_csv(LIVE_DIR / f"decisions_{stamp}.csv"))
                and totals_ok and back["running"] is False)
            ps = back["per_second"]
            checks[f"{stamp}: per-second counters sum to the CSV (flows {sum(x[3] for x in ps)}, "
                   f"urgent {sum(x[1] for x in ps)}, low {sum(x[2] for x in ps)})"] = (
                sum(x[3] for x in ps) == len(d) and sum(x[1] for x in ps) == int((d.tier == "urgent").sum())
                and sum(x[2] for x in ps) == int((d.tier == "low").sum()))
            rid = {a["row_id"] for a in back["alerts"]}
            checks[f"{stamp}: live alert row_ids point at the same CSV rows"] = all(
                d.iloc[a["row_id"]].src == a["src"] and d.iloc[a["row_id"]].dport == a["dport"] for a in back["alerts"]) and len(rid) == len(back["alerts"])
        is_live, _ = read_live(Path(tmp))
        checks["finished states are not reported as live"] = not is_live
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    _self_test()
