"""
Phases 14 + 15 - REST API (Flask) + dashboard for Network Guardian AI.

At startup every run with a runinfo file is (re)imported into data/live/guardian.db.

  GET /                                   dashboard (api/static/index.html)
  GET /api/runs                           runs with counts
  GET /api/settings                       config.yaml values vs validated defaults (read-only)
  GET /api/live                           live state of a running capture (polled every 2-5 s) + code
  GET /api/live/<stamp>/alerts/<row_id>/contrib|explain   explanations of a RUNNING capture's alert,
                                          read from its live CSV (409 if the row is not written yet)
  POST /api/reimport                      re-import every run (after a new capture)
  GET /api/runs/<stamp>/summary           tiles + alerts per minute + code commit (from runinfo)
  GET /api/runs/<stamp>/timeline          per-second counts (urgent, low, flows) by flow end time
  GET /api/runs/<stamp>/incidents         final incidents
  GET /api/runs/<stamp>/decisions         decision events (?limit=)
  GET /api/runs/<stamp>/alerts            alerted flows (?limit=)
  GET /api/runs/<stamp>/alerts/<row_id>/explain   top-5 features furthest from benign
  GET /api/runs/<stamp>/alerts/<row_id>/contrib    model contribution (tree paths, additive)
  GET /api/runs/<stamp>/blocks            proposed pf blocks (DRY RUN, never executed)

Local only (127.0.0.1). Usage:  python -m api.app [--port 8050]  -> http://127.0.0.1:8050
(not 5000: macOS AirPlay Receiver listens there; a busy port is reported at start-up)
                                python -m api.app --test   self-test (W-3 run)
"""

import argparse
import tempfile
from pathlib import Path

from flask import Flask, abort, g, jsonify, request, send_from_directory

from db.store import DB_PATH, connect, import_all, import_run
from models.features import model_features

STATIC = Path(__file__).parent / "static"


def create_app(db_path=DB_PATH, stamps=None, live_dir=None, runs_dir=None):
    from risk.pipeline import LIVE_DIR
    runs_dir = runs_dir or LIVE_DIR             # run files to import (tests use a temporary folder)
    con = connect(db_path)                     # startup import only, then closed
    if stamps is None:
        import_all(con, runs_dir)
    else:
        for s in stamps:
            import_run(con, s, runs_dir)
    con.close()
    app = Flask(__name__)
    live_dir = live_dir or LIVE_DIR

    def db():
        """One sqlite connection PER REQUEST (Flask serves requests in parallel threads;
        a shared connection raced: fetchone() returned None under concurrent requests)."""
        if "db" not in g:
            g.db = connect(db_path)
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        c = g.pop("db", None)
        if c is not None:
            c.close()

    def rows(sql, args=()):
        return [dict(r) for r in db().execute(sql, args).fetchall()]

    def one(sql, args=()):
        return db().execute(sql, args).fetchone()[0]

    def code_of(stamp, folder):
        """runinfo["code"] = {commit, dirty} recorded at capture start (None for older runs)."""
        import json as _json
        try:
            return _json.loads((Path(folder) / f"runinfo_{stamp}.json").read_text()).get("code")
        except (OSError, ValueError):
            return None

    def end_of(stamp, folder):
        """runinfo 'end' block: capture_failed (reason, None = completed normally), capture_failed_at,
        stats (kernel capture counters). {} while running or for older runs."""
        import json as _json
        try:
            return _json.loads((Path(folder) / f"runinfo_{stamp}.json").read_text()).get("end") or {}
        except (OSError, ValueError):
            return {}

    def live_features(stamp, row_id):
        """Feature dict of row row_id of a capture's live CSV, or abort 404 / 409."""
        import re

        import pandas as pd
        if not re.fullmatch(r"\d{8}_\d{6}", stamp):
            abort(404)
        path = Path(live_dir) / f"live_{stamp}.csv"
        if not path.exists():
            abort(404)
        try:
            d = pd.read_csv(path, nrows=row_id + 1)
        except (pd.errors.EmptyDataError, pd.errors.ParserError):
            abort(409)
        feats = model_features()
        if len(d) <= row_id or d.iloc[row_id][feats].isna().any():
            abort(409)                                 # not written yet (or a half-written last line)
        return {c: d.iloc[row_id][c] for c in feats}

    def known(stamp):
        if not one("SELECT COUNT(*) FROM runs WHERE stamp=?", (stamp,)):
            abort(404)

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/api/settings")
    def settings():
        """config.yaml (what the next capture will use) next to the validated defaults. Read-only."""
        import json as _json

        from guardian_config import CONFIG_PATH, DEFAULTS, changed_from_validated, load_config
        try:
            cfg, error = load_config(), None
        except Exception as e:                       # invalid config.yaml: show why, never crash
            cfg, error = None, str(e)
        model = _json.loads((Path(__file__).resolve().parent.parent / "models" / "detection_rf.json").read_text())
        rows = [{"section": sec, "key": k, "validated": v, "config": (cfg or {}).get(sec, {}).get(k)}
                for sec, vals in DEFAULTS.items() for k, v in vals.items()]
        return jsonify({"path": str(CONFIG_PATH.name), "error": error, "settings": rows,
                        "changed": changed_from_validated(cfg) if cfg else [],
                        "model_threshold": model.get("threshold")})

    @app.get("/api/live")
    def live():
        """Newest live state; live = capture running and state fresher than STALE_S."""
        from response.blocker import proposals_for_run
        from risk.livestate import read_live
        is_live, state = read_live(live_dir)
        if not is_live:
            return jsonify({"live": False, "last": state["stamp"] if state else None,
                            "capture_state": state.get("capture_state") if state else None,
                            "failed": state.get("failed") if state else None,
                            "failed_at": state.get("failed_at") if state else None})
        try:
            blocks = proposals_for_run(state["stamp"], live_dir)
        except (OSError, ValueError, KeyError):
            blocks = []
        return jsonify({"live": True, "state": state, "blocks": blocks,
                        "code": code_of(state["stamp"], live_dir)})

    @app.get("/api/live/<stamp>/alerts/<int:row_id>/contrib")
    def live_contrib(stamp, row_id):
        from explain.tree_contrib import explain_flow
        out = explain_flow(live_features(stamp, row_id))
        out["note"] = "model contribution computed from the live CSV row (capture still running)"
        return jsonify(out)

    @app.get("/api/live/<stamp>/alerts/<int:row_id>/explain")
    def live_explain(stamp, row_id):
        from explain.benign_distance import explain
        return jsonify({"row_id": row_id, "top": explain(live_features(stamp, row_id)),
                        "note": "distance from typical benign traffic, computed from the live CSV row"})

    @app.post("/api/reimport")
    def reimport():
        return jsonify(import_all(db(), runs_dir))

    @app.get("/api/runs")
    def runs():
        out = rows("SELECT stamp, started_at, ended_at, iface, own_ip, network, gateway FROM runs "
                   "ORDER BY stamp DESC")
        for r in out:
            r["flows"] = one("SELECT COUNT(*) FROM flows WHERE stamp=?", (r["stamp"],))
            r["alerts"] = one("SELECT COUNT(*) FROM flows WHERE stamp=? AND tier!='none'", (r["stamp"],))
        return jsonify(out)

    @app.get("/api/runs/<stamp>/summary")
    def summary(stamp):
        known(stamp)
        tier = {r["tier"]: r["n"] for r in rows(
            "SELECT tier, COUNT(*) n FROM flows WHERE stamp=? GROUP BY tier", (stamp,))}
        try:
            finals = {r["final_action"]: r["n"] for r in rows(
                "SELECT final_action, COUNT(*) n FROM incidents WHERE stamp=? GROUP BY final_action", (stamp,))}
            notes = one("SELECT COUNT(*) FROM decisions WHERE stamp=? AND notify=1", (stamp,))
        except Exception:
            finals, notes = {}, 0
        per_min = rows("SELECT substr(end_time, 1, 16) minute, "
                       "SUM(tier='urgent') urgent, SUM(tier='low') low FROM flows "
                       "WHERE stamp=? AND tier!='none' GROUP BY minute ORDER BY minute", (stamp,))
        run = rows("SELECT * FROM runs WHERE stamp=?", (stamp,))[0]
        end = end_of(stamp, runs_dir)
        stats = {} if end.get("capture_counters_invalid") else end.get("stats") or {}   # flagged: never shown
        return jsonify({"run": run, "flows": sum(tier.values()), "urgent": tier.get("urgent", 0),
                        "low": tier.get("low", 0), "alerts": tier.get("urgent", 0) + tier.get("low", 0),
                        "incidents": sum(finals.values()), "final_decisions": finals,
                        "notifications": notes, "alerts_per_minute": per_min,
                        "code": code_of(stamp, runs_dir), "capture_failed": end.get("capture_failed"),
                        "capture_failed_at": end.get("capture_failed_at"),
                        "capture_kernel_received": stats.get("capture_kernel_received"),
                        "capture_kernel_dropped": stats.get("capture_kernel_dropped"),
                        "capture_counters_invalid": end.get("capture_counters_invalid")})

    @app.get("/api/runs/<stamp>/timeline")
    def timeline(stamp):
        known(stamp)
        run = rows("SELECT started_at, ended_at FROM runs WHERE stamp=?", (stamp,))[0]
        sec = rows("SELECT substr(end_time, 1, 19) s, SUM(tier='urgent') urgent, SUM(tier='low') low, "
                   "COUNT(*) flows FROM flows WHERE stamp=? GROUP BY s ORDER BY s", (stamp,))
        return jsonify({"started_at": run["started_at"], "ended_at": run["ended_at"],
                        "per_second": [[r["s"], r["urgent"], r["low"], r["flows"]] for r in sec]})

    @app.get("/api/runs/<stamp>/incidents")
    def incidents(stamp):
        known(stamp)
        try:
            return jsonify(rows("SELECT * FROM incidents WHERE stamp=? ORDER BY id", (stamp,)))
        except Exception:
            return jsonify([])

    @app.get("/api/runs/<stamp>/decisions")
    def decisions(stamp):
        known(stamp)
        limit = int(request.args.get("limit", 200))
        try:
            total = one("SELECT COUNT(*) FROM decisions WHERE stamp=?", (stamp,))
            ev = rows("SELECT * FROM decisions WHERE stamp=? ORDER BY notify DESC, decided_at LIMIT ?",
                      (stamp, limit))
        except Exception:
            total, ev = 0, []
        return jsonify({"total": total, "events": ev})

    @app.get("/api/runs/<stamp>/alerts")
    def alerts(stamp):
        known(stamp)
        limit = int(request.args.get("limit", 300))
        return jsonify(rows(
            "SELECT row_id, end_time, scored_at, src, sport, dst, dport, protocol, n_packets, "
            "end_reason, first_flags, p_attack, tier, family FROM flows "
            "WHERE stamp=? AND tier!='none' ORDER BY end_time LIMIT ?", (stamp, limit)))

    @app.get("/api/runs/<stamp>/alerts/<int:row_id>/explain")
    def explain_alert(stamp, row_id):
        from explain.benign_distance import explain
        r = rows("SELECT * FROM flows WHERE stamp=? AND row_id=?", (stamp, row_id))
        if not r:
            abort(404)
        return jsonify({"row_id": row_id, "top": explain({c: r[0][c] for c in model_features()}),
                        "note": "distance from typical benign traffic (z in model input space), "
                                "not the model's own attribution"})

    @app.get("/api/runs/<stamp>/alerts/<int:row_id>/contrib")
    def contrib_alert(stamp, row_id):
        from explain.tree_contrib import explain_flow
        r = rows("SELECT * FROM flows WHERE stamp=? AND row_id=?", (stamp, row_id))
        if not r:
            abort(404)
        out = explain_flow({c: r[0][c] for c in model_features()})
        out["note"] = ("model contribution: how the Random Forest's own splits moved p_attack for this flow "
                       "(tree-path / Saabas method; p = bias + sum of contributions)")
        return jsonify(out)

    @app.get("/api/runs/<stamp>/blocks")
    def blocks(stamp):
        known(stamp)
        from response.blocker import proposals_for_run
        try:
            return jsonify(proposals_for_run(stamp))
        except FileNotFoundError:
            return jsonify([])

    return app


def _self_test():
    import json

    from risk.pipeline import LIVE_DIR
    stamp = "20261027_161038"
    with tempfile.TemporaryDirectory() as tmp:
        c = create_app(Path(tmp) / "t.db", stamps=[stamp]).test_client()
        s = c.get(f"/api/runs/{stamp}/summary").get_json()
        inc = c.get(f"/api/runs/{stamp}/incidents").get_json()
        al = c.get(f"/api/runs/{stamp}/alerts?limit=5000").get_json()
        dec = c.get(f"/api/runs/{stamp}/decisions").get_json()
        bl = c.get(f"/api/runs/{stamp}/blocks").get_json()
        ex = c.get(f"/api/runs/{stamp}/alerts/{al[0]['row_id']}/explain").get_json()
        co = c.get(f"/api/runs/{stamp}/alerts/{al[0]['row_id']}/contrib").get_json()
        st = c.get("/api/settings").get_json()
        tl = c.get(f"/api/runs/{stamp}/timeline").get_json()
        ps = tl["per_second"]
        checks = {
            "timeline: per-second counts sum to 1,000 flows / 1,000 urgent / 0 low, run start + end given":
                sum(x[3] for x in ps) == 1000 and sum(x[1] for x in ps) == 1000 and sum(x[2] for x in ps) == 0
                and tl["started_at"] and tl["ended_at"],
            "summary carries the run's code commit from runinfo (None: run older than commit recording)":
                "code" in s and s["code"] == json.loads((LIVE_DIR / f"runinfo_{stamp}.json").read_text()).get("code"),
            "/ serves the dashboard": b"Network Guardian" in c.get("/").data,
            "/api/runs lists the W-3 run": [r["stamp"] for r in c.get("/api/runs").get_json()] == [stamp],
            "summary: 1,000 flows, 1,000 alerts (urgent 1,000), 1 incident":
                (s["flows"], s["alerts"], s["urgent"], s["incidents"]) == (1000, 1000, 1000, 1),
            "summary: final RECOMMEND_BLOCK, 1 notification":
                s["final_decisions"] == {"RECOMMEND_BLOCK": 1} and s["notifications"] == 1,
            "incidents: 1 for 192.168.128.2": [i["remote"] for i in inc] == ["192.168.128.2"],
            "alerts endpoint returns 1,000": len(al) == 1000,
            "decisions: 1 event": dec["total"] == 1,
            "blocks: 1 proposal (dry run) for the VM":
                [(b["remote"], b["status"], b["dry_run"]) for b in bl] == [("192.168.128.2", "proposed", True)],
            "explain: 5 features": len(ex["top"]) == 5,
            "contrib: 5 features, bias + sum == p (1e-6), p == alert's p_attack":
                len(co["top"]) == 5 and abs(co["bias"] + co["sum_contributions"] - co["p_attack"]) < 1e-6
                and abs(co["p_attack"] - al[0]["p_attack"]) < 1e-4,
            "settings: 9 rows, config == validated, no changes, model threshold 0.3":
                len(st["settings"]) == 9 and all(r["config"] == r["validated"] for r in st["settings"])
                and st["changed"] == [] and st["error"] is None and st["model_threshold"] == 0.3,
            "unknown run -> 404": c.get("/api/runs/nope/summary").status_code == 404,
        }
        checks.update(_live_test(Path(tmp)))
        checks.update(_concurrency_test(Path(tmp) / "t.db", [stamp]))
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


def _live_test(tmp):
    """A running capture's live state is served by /api/live; a finished one is not live."""
    import json
    import shutil

    from risk.livestate import read_live
    from risk.pipeline import LIVE_DIR
    live_dir = tmp / "live"
    live_dir.mkdir()
    src = "20261027_161038"
    for name in (f"runinfo_{src}.json", f"decisions_{src}.csv"):
        shutil.copy(LIVE_DIR / name, live_dir / name.replace(src, "20990101_000000"))
    info = json.loads((live_dir / "runinfo_20990101_000000.json").read_text())
    info["code"] = {"commit": "abc1234", "dirty": False}
    (live_dir / "runinfo_20990101_000000.json").write_text(json.dumps(info))
    flows = (LIVE_DIR / f"live_{src}.csv").read_text().splitlines(keepends=True)
    (live_dir / "live_20990101_000000.csv").write_text("".join(flows[:4]) + flows[4][:40])   # 3 rows + half a line
    state = {"stamp": "20990101_000000", "running": True, "updated_at": "now",
             "summary": {"alerts": 3}, "incidents": [{"id": 1}], "decisions": {"total": 0, "events": []}, "alerts": []}
    (live_dir / "livestate_20990101_000000.json").write_text(json.dumps(state))
    c = create_app(tmp / "live.db", stamps=[], live_dir=live_dir).test_client()
    on = c.get("/api/live").get_json()
    co = c.get("/api/live/20990101_000000/alerts/1/contrib")
    ex = c.get("/api/live/20990101_000000/alerts/2/explain")
    half = c.get("/api/live/20990101_000000/alerts/3/contrib").status_code
    beyond = c.get("/api/live/20990101_000000/alerts/50/contrib").status_code
    bad = c.get("/api/live/..%2Fx/alerts/1/contrib").status_code
    state["running"], state["capture_state"] = False, "ended"
    (live_dir / "livestate_20990101_000000.json").write_text(json.dumps(state))
    off = c.get("/api/live").get_json()
    return {"/api/live: running state -> live with incidents + 1 block proposal; finished -> not live":
                on["live"] and on["state"]["incidents"] == [{"id": 1}] and len(on["blocks"]) == 1
                and off == {"live": False, "last": "20990101_000000", "capture_state": "ended", "failed": None, "failed_at": None} and read_live(live_dir)[0] is False,
            "/api/live carries the code commit from the capture's runinfo":
                on.get("code") == {"commit": "abc1234", "dirty": False},
            "live explanations from the live CSV: contrib (bias + sum == p) and explain for written rows; "
            "half-written / unwritten row -> 409; bad stamp -> 404":
                co.status_code == 200 and abs(co.get_json()["bias"] + co.get_json()["sum_contributions"]
                                              - co.get_json()["p_attack"]) < 1e-6
                and ex.status_code == 200 and len(ex.get_json()["top"]) == 5
                and half == 409 and beyond == 409 and bad == 404}


def _concurrency_test(db_path, stamps, rounds=20):
    """Real threaded server; the dashboard's 5 requests fired at once, `rounds` times per run."""
    import json
    import threading
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    from werkzeug.serving import make_server

    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)     # no per-request log lines
    srv = make_server("127.0.0.1", 0, create_app(db_path, stamps=stamps), threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    def fetch(url):
        try:
            with urllib.request.urlopen(base + url, timeout=30) as r:
                json.loads(r.read())
                return r.status
        except Exception as e:                    # HTTPError, bad JSON, ...
            return repr(e)

    urls = [f"/api/runs/{s}/{ep}" for s in stamps
            for ep in ("incidents", "alerts", "summary", "decisions", "blocks")]
    bad, total = [], 0
    with ThreadPoolExecutor(max_workers=len(urls)) as pool:
        for _ in range(rounds):
            res = list(pool.map(fetch, urls))
            total += len(res)
            bad += [(u, r) for u, r in zip(urls, res) if r != 200]
    srv.shutdown()
    return {f"concurrent: {len(urls)} endpoints x {rounds} rounds ({total} requests, threaded server) "
            f"-> all 200 + valid JSON (failures {len(bad)}{': ' + str(bad[:2]) if bad else ''})": not bad}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    from guardian_config import DASHBOARD_PORT, port_problem
    ap.add_argument("--port", type=int, default=DASHBOARD_PORT)
    ap.add_argument("--stress", action="store_true", help="concurrency test on every imported run")
    a = ap.parse_args()
    if a.test:
        _self_test()
    elif a.stress:
        from db.store import stamps as all_stamps
        with tempfile.TemporaryDirectory() as tmp:
            res = _concurrency_test(Path(tmp) / "s.db", all_stamps())
        for k, ok in res.items():
            print(f"  {'OK  ' if ok else 'FAIL'} {k}")
        print("\n[SUCCESS] All checks passed." if all(res.values()) else "\n[ERROR] Some checks failed.")
    else:
        import sys
        problem = port_problem(a.port)
        if problem:
            sys.exit(f"Dashboard not started: {problem}")
        print(f"Dashboard: http://127.0.0.1:{a.port}/")
        create_app().run(host="127.0.0.1", port=a.port, debug=False)
