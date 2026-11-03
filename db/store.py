"""
Phase 13 - event database (SQLite). Imports a live run's files into one database.

  runs       one row per run (runinfo_<stamp>.json)
  flows      every scored flow (live_<stamp>.csv: meta + 53 features + scored_at)
  incidents  final incidents (incidents_<stamp>.csv)
  decisions  decision events (decisions_<stamp>.csv)

Re-importing a stamp replaces its rows (idempotent). The database lives in
data/live/ (private: holds endpoints).

Usage:  python -m db.store            import every run that has a runinfo file
        python -m db.store --test     self-test on the W-3 run (20261027_161038)
"""

import argparse
import json
import sqlite3
import tempfile
from pathlib import Path

import pandas as pd

from risk.pipeline import LIVE_DIR

DB_PATH = LIVE_DIR / "guardian.db"
TABLES = ("runs", "flows", "incidents", "decisions")


def connect(path=DB_PATH):
    Path(path).parent.mkdir(parents=True, exist_ok=True)     # fresh clone: data/live/ does not exist yet
    con = sqlite3.connect(path, check_same_thread=False)
    con.row_factory = sqlite3.Row
    # an empty database (no run imported yet, e.g. a fresh clone) must still list 0 runs, not fail;
    # same columns as import_run writes (pandas appends to this table)
    con.execute("CREATE TABLE IF NOT EXISTS runs (stamp TEXT, started_at TEXT, ended_at TEXT, iface TEXT, "
                "scope TEXT, own_ip TEXT, network TEXT, gateway TEXT, dns TEXT, broadcast TEXT, settings TEXT, "
                "late_alerts INTEGER, decision_events INTEGER)")
    return con


def stamps(runs_dir=LIVE_DIR):
    return sorted(p.stem.removeprefix("runinfo_") for p in Path(runs_dir).glob("runinfo_*.json"))


def read_csv_or_empty(path):
    """A run still in progress may have an empty (not yet flushed) or missing file."""
    try:
        return pd.read_csv(path) if path.exists() and path.stat().st_size else pd.DataFrame()
    except pd.errors.EmptyDataError:
        return pd.DataFrame()


def import_run(con, stamp, runs_dir=LIVE_DIR):
    runs_dir = Path(runs_dir)
    info = json.loads((runs_dir / f"runinfo_{stamp}.json").read_text())
    end = info.get("end", {})
    run = pd.DataFrame([{
        "stamp": stamp, "started_at": info["started_at"], "ended_at": end.get("ended_at"),
        "iface": info["iface"], "scope": info["scope"], "own_ip": info["own_ip"],
        "network": info["network"], "gateway": ",".join(info["gateway"]),
        "dns": ",".join(info["dns"]), "broadcast": ",".join(info["broadcast"]),
        "settings": json.dumps(info["settings"]), "late_alerts": end.get("late_alerts"),
        "decision_events": end.get("decision_events")}])
    flows = read_csv_or_empty(runs_dir / f"live_{stamp}.csv")
    if len(flows):
        flows.insert(0, "row_id", range(len(flows)))
    parts = {"runs": run, "flows": flows}
    for name in ("incidents", "decisions"):
        parts[name] = read_csv_or_empty(runs_dir / f"{name}_{stamp}.csv")
    for name, df in parts.items():
        try:
            con.execute(f"DELETE FROM {name} WHERE stamp = ?", (stamp,))
        except sqlite3.OperationalError:
            pass                                   # table not created yet
        if len(df):
            df = df.copy()
            if "stamp" not in df:
                df.insert(0, "stamp", stamp)
            df.to_sql(name, con, if_exists="append", index=False)
    con.commit()
    return {k: len(v) for k, v in parts.items()}


def import_all(con, runs_dir=LIVE_DIR):
    return {s: import_run(con, s, runs_dir) for s in stamps(runs_dir)}


def _self_test():
    stamp = "20261027_161038"
    with tempfile.TemporaryDirectory() as tmp:
        con = connect(Path(tmp) / "t.db")
        n1 = import_run(con, stamp)
        n2 = import_run(con, stamp)                # idempotent
        q = lambda sql: con.execute(sql, (stamp,)).fetchone()[0]
        empty = connect(Path(tmp) / "empty.db")
        checks = {
            "empty database (no run imported, e.g. a fresh clone) -> 0 runs, no error":
                empty.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0,
            "import twice -> same counts (idempotent)": n1 == n2,
            "flows 1,000": q("SELECT COUNT(*) FROM flows WHERE stamp=?") == 1000,
            "alerts 1,000 (all urgent)": q("SELECT COUNT(*) FROM flows WHERE stamp=? AND tier='urgent'") == 1000,
            "1 incident, 1,000 flows": q("SELECT COUNT(*) FROM incidents WHERE stamp=?") == 1
                and q("SELECT SUM(n_flows) FROM incidents WHERE stamp=?") == 1000,
            "final decision RECOMMEND_BLOCK":
                q("SELECT final_action FROM incidents WHERE stamp=?") == "RECOMMEND_BLOCK",
            "1 run row, late_alerts 0": q("SELECT late_alerts FROM runs WHERE stamp=?") == 0,
        }
        con.close()
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    if ap.parse_args().test:
        _self_test()
    else:
        con = connect()
        for s, n in import_all(con).items():
            print(f"{s}: {n}")
        print(f"-> {DB_PATH}")
