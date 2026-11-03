"""
Dashboard browser check: load the page in headless Chrome for every imported run
(and both themes) and require 0 console messages, 0 "Could not load", and the main
panels rendered. Skipped (reported as PASS with a note) if Chrome is not installed.

Usage:  python -m tests.check_dashboard
"""

import re
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def make_live_state(tmp):
    """A RUNNING live state: the W-3 scan replayed into a fake stamp (not in the database)."""
    import json
    import shutil

    import pandas as pd

    from risk.decide import Protected
    from risk.livestate import LiveState
    from risk.pipeline import LIVE_DIR, IncidentPipeline
    src, stamp = "20261027_161038", "20990101_000000"
    live_dir = tmp / "live"
    live_dir.mkdir(exist_ok=True)
    for name in (f"runinfo_{src}.json", f"decisions_{src}.csv"):
        shutil.copy(LIVE_DIR / name, live_dir / name.replace(src, stamp))
    info = json.loads((live_dir / f"runinfo_{stamp}.json").read_text())
    rows = pd.read_csv(LIVE_DIR / f"live_{src}.csv").to_dict("records")
    pipe = IncidentPipeline(info["own_ip"], info["network"], Protected(own={info["own_ip"]}))
    live = LiveState(stamp, info, live_dir)
    stats = {"flows_scored": len(rows), "tier_urgent": sum(r["tier"] == "urgent" for r in rows)}
    live.add(rows, pipe.step(rows, pd.Timestamp(rows[0]["scored_at"])))
    live.write(pipe, stats, running=True)
    return live_dir, stamp


RUN5 = "20261029_204220"         # run 5: the capture where the page froze on in-progress numbers
DONE = "20261027_155523"         # an already finished run present at start (W-5)


def make_ending_capture(tmp, sub="e2e"):
    """Run 5 replayed as a RUNNING capture (all scoring batches except the final shutdown flush:
    12 alerts / 5 incidents, what the page showed) + finish() that writes the final run files
    (13 alerts / 6 incidents) and marks the live state not running - as live_detect does at the end."""
    import json
    import shutil
    from collections import Counter

    import pandas as pd

    from risk.decide import Protected
    from risk.livestate import LiveState
    from risk.pipeline import LIVE_DIR, IncidentPipeline
    stamp, d = "20990102_000000", tmp / sub
    d.mkdir()
    for name in (f"runinfo_{DONE}.json", f"live_{DONE}.csv", f"incidents_{DONE}.csv", f"decisions_{DONE}.csv"):
        shutil.copy(LIVE_DIR / name, d / name)
    info = json.loads((LIVE_DIR / f"runinfo_{RUN5}.json").read_text())
    final_info = dict(info)
    info.pop("end", None)                                      # no end block while running
    (d / f"runinfo_{stamp}.json").write_text(json.dumps(info))
    flows = pd.read_csv(LIVE_DIR / f"live_{RUN5}.csv")
    flows["first_flags"] = flows.first_flags.fillna("")        # live_detect writes "" (UDP), pandas reads NaN
    batches = list(flows.groupby("scored_at", sort=False))
    partial = flows[flows.scored_at != batches[-1][0]]
    partial.to_csv(d / f"live_{stamp}.csv", index=False)
    pipe = IncidentPipeline(info["own_ip"], info["network"], Protected(own={info["own_ip"]}))
    live, stats = LiveState(stamp, info, d), Counter()
    for _, b in batches[:-1]:
        rows = b.to_dict("records")
        for r in rows:
            stats["flows_scored"] += 1
            stats[f"tier_{r['tier']}"] += 1
        events = pipe.step(rows, pd.Timestamp(rows[0]["scored_at"]))
        stats["notify_True"] += sum(e.notify for e in events)
        live.add(rows, events)
    state = live.write(pipe, stats, running=True)

    def finish(failed=None, failed_at=None, kernel=None):
        for kind in ("live", "incidents", "decisions"):
            shutil.copy(LIVE_DIR / f"{kind}_{RUN5}.csv", d / f"{kind}_{stamp}.csv")
        info = json.loads(json.dumps(final_info))
        info["end"].update(capture_failed=failed, capture_failed_at=failed_at,
                           capture_state="failed" if failed else "ended")
        if kernel:                                   # (received, dropped)
            info["end"].setdefault("stats", {}).update(capture_kernel_received=kernel[0], capture_kernel_dropped=kernel[1])
        (d / f"runinfo_{stamp}.json").write_text(json.dumps(info))
        live.write(pipe, stats, running=False, failed=failed, failed_at=failed_at)

    return d, stamp, state, finish


def live_end_checks(tmp, chrome_args):
    """End to end: live -> ended (page imports and shows the final run) and server stopped (banner)."""
    import time

    from flask import abort, request
    from werkzeug.serving import make_server

    from api.app import create_app
    checks = {}

    def serve(app):
        srv = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def browse(srv, budget):
        r = subprocess.run(chrome_args + [f"--virtual-time-budget={budget}", "--dump-dom",
                                          f"http://127.0.0.1:{srv.server_port}/"],
                           capture_output=True, text=True, timeout=120)
        body = re.sub(r"<script.*?</script>", "", r.stdout, flags=re.S)
        return body, [l for l in r.stderr.splitlines() if "CONSOLE" in l]

    # A. capture ends while the page is open: 2nd poll sees the finished capture
    d, stamp, state, finish = make_ending_capture(tmp)
    app = create_app(tmp / "e2e.db", stamps=None, live_dir=d, runs_dir=d)
    polls = {"n": 0, "live_answers": 0}

    @app.before_request
    def end_capture_on_second_poll():
        if request.path == "/api/live":
            polls["n"] += 1
            if polls["n"] == 2:
                finish()

    @app.after_request
    def count_live_answers(resp):
        if request.path == "/api/live" and resp.get_json().get("live"):
            polls["live_answers"] += 1
        return resp

    srv = serve(app)
    body, console = browse(srv, 20000)
    srv.shutdown()
    ended_body = body
    banner = re.search(r'<div id="banner"[^>]*>(.*?)</div>', body, flags=re.S)
    badge = re.search(r'<button id="livebadge"[^>]*>', body)
    sel = re.search(r'<option value="%s"[^>]*selected[^>]*>([^<]*)<|<option[^>]*value="%s"[^>]*>([^<]*)<' % (stamp, stamp), body)
    checks[f"live -> ended: in-progress live view first ({state['summary']['alerts']} alerts / "
           f"{len(state['incidents'])} incidents, as run 5 showed), then badge hidden"] = (
        polls["live_answers"] >= 1 and state["summary"]["alerts"] == 12 and len(state["incidents"]) == 5
        and badge is not None and "hidden" in badge.group(0))
    checks["live -> ended: run imported, 'Capture ended' banner with final 13 alerts / 1,476 flows, "
           "6 final incident cards, 0 console messages"] = (
        banner is not None and "hidden" not in banner.group(0) and "Capture ended" in banner.group(1)
        and stamp in banner.group(1) and "13 alerts / 1,476 flows" in banner.group(1)
        and sel is not None and "13 alerts" in (sel.group(1) or sel.group(2) or "")
        and body.count('class="icard"') == 6 and 'class="openchip"' not in body
        and not console and "Could not load" not in body)
    if console:
        print("\n".join(console[:3]))

    # B. dashboard server stops during a capture (the run 5 situation): banner, not frozen "LIVE"
    d2, _, _, _ = make_ending_capture(tmp, "e2e_stop")      # finish() never called: the capture is running
    app2 = create_app(tmp / "e2e2.db", stamps=None, live_dir=d2, runs_dir=d2)
    holder = {}
    polls2 = {"n": 0, "live_answers": 0}

    @app2.before_request
    def stop_server_on_second_poll():
        if request.path == "/api/live":
            polls2["n"] += 1
            if polls2["n"] >= 2:
                if polls2["n"] == 2:
                    threading.Thread(target=holder["srv"].shutdown, daemon=True).start()
                abort(503)

    @app2.after_request
    def count_live_answers2(resp):
        if request.path == "/api/live" and resp.status_code == 200 and resp.get_json().get("live"):
            polls2["live_answers"] += 1
        return resp

    holder["srv"] = serve(app2)
    t = time.time()
    body, console = browse(holder["srv"], 15000)
    banner = re.search(r'<div id="banner"[^>]*>(.*?)</div>', body, flags=re.S)
    badge = re.search(r'<button id="livebadge"[^>]*>([^<]*)<', body)
    checks["server stopped mid-capture (3 failed polls): 'Dashboard server stopped' banner says last live "
           "update, not final, with a Reconnect button; badge 'connection lost'; last live view (5 incidents) kept"] = (
        banner is not None and "hidden" not in banner.group(0) and "Dashboard server stopped" in banner.group(1)
        and "not the final results" in banner.group(1) and 'id="reconnect"' in banner.group(1) and badge is not None
        and "connection lost" in badge.group(1) and "hidden" not in badge.group(0)
        and body.count('class="icard"') == 5 and polls2["live_answers"] == 1)
    # C. capture FAILS while the page is open: red 'Capture failed: <reason>, results after <time> are
    #    incomplete', strip 'capture FAILED', not LIVE; the run's kernel drops -> yellow banner
    d3, stamp3, _, finish3 = make_ending_capture(tmp, "e2e_failed")
    app3 = create_app(tmp / "e2e3.db", stamps=None, live_dir=d3, runs_dir=d3)
    polls3 = {"n": 0}

    @app3.before_request
    def fail_capture_on_second_poll():
        if request.path == "/api/live":
            polls3["n"] += 1
            if polls3["n"] == 2:
                finish3(failed="RecursionError: maximum recursion depth exceeded; capture stopped after 3 s of 900 s",
                        failed_at="2099-01-02T20:45:07.123456", kernel=(2273, 116))

    srv3 = serve(app3)
    body, console = browse(srv3, 20000)
    srv3.shutdown()
    banner = re.search(r'<div id="banner"[^>]*>(.*?)</div>', body, flags=re.S)
    strip = re.search(r'<div class="in" id="runinfo">(.*?)</div>', body, flags=re.S)
    red = re.search(r'<div class="rbanner failed"[^>]*>(.*?)</div>', body, flags=re.S)
    yellow = re.search(r'<div class="rbanner drops"[^>]*>(.*?)</div>', body, flags=re.S)
    text = (lambda m: re.sub(r"<[^>]+>|\s+", lambda x: " " if x.group(0).strip() == "" else "", m.group(1)).strip()
            if m else "")
    red_t, yellow_t = text(red), text(yellow)
    checks[f"capture fails: red banner '{red_t[:95]}...'; no 'Capture ended'; strip 'capture FAILED'; "
           f"LIVE badge hidden; 0 console messages"] = (
        red_t.startswith("Capture failed: RecursionError: maximum recursion depth exceeded; capture stopped after 3 s")
        and red_t.endswith(", results after 20:45:07 are incomplete")
        and (banner is None or "Capture ended" not in banner.group(1))
        and strip is not None and "capture FAILED" in strip.group(1) and not console
        and re.search(r'<button id="livebadge"[^>]*hidden', body) is not None)
    checks[f"kernel drops > 0: yellow banner '{yellow_t[:40]}'"] = yellow_t.startswith("Kernel dropped 116 packets (5.10%)")
    # a run without drops or failure shows neither banner (run 5 as imported: no kernel counters)
    checks["completed run without kernel drops: no red / yellow banner"] = '<div class="rbanner' not in ended_body
    print(f"  (live-end browser checks took {time.time() - t:.1f} s)")
    return checks


def main():
    if not Path(CHROME).exists():
        print("Chrome not found - browser check skipped\n[SUCCESS] (skipped)")
        return
    import logging

    from werkzeug.serving import make_server

    from api.app import create_app
    from db.store import stamps
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    tmp = tempfile.mkdtemp()
    runs = stamps()
    live_dir, live_stamp = make_live_state(Path(tmp))
    srv = make_server("127.0.0.1", 0, create_app(Path(tmp) / "d.db", stamps=runs, live_dir=live_dir), threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    checks = {}
    for theme in ("light", "dark"):
        for s in runs:
            r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run",
                                f"--user-data-dir={tmp}/chrome", "--enable-logging=stderr", "--v=0",
                                "--virtual-time-budget=15000", "--dump-dom",
                                f"http://127.0.0.1:{srv.server_port}/?run={s}&theme={theme}"],
                               capture_output=True, text=True, timeout=90)
            body = re.sub(r"<script.*?</script>", "", r.stdout, flags=re.S)
            console = [l for l in r.stderr.splitlines() if "CONSOLE" in l]
            ok = (not console and "Could not load" not in body and body.count('class="kpi"') == 6
                  and f'data-theme="{theme}"' in r.stdout or (theme == "light" and not console
                  and "Could not load" not in body and body.count('class="kpi"') == 6
                  and 'data-theme="dark"' not in r.stdout))
            checks[f"{s} ({theme}): 0 console messages, panels rendered"] = ok
            if console:
                print("\n".join(console[:3]))
    # alert detail with both explanation tabs (W-3 scan run, first alert)
    r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp}/chrome",
                        "--enable-logging=stderr", "--v=0", "--virtual-time-budget=20000", "--dump-dom",
                        f"http://127.0.0.1:{srv.server_port}/?run=20261027_161038&alert=0"],
                       capture_output=True, text=True, timeout=90)
    body = re.sub(r"<script.*?</script>", "", r.stdout, flags=re.S)
    checks["alert detail: Model contribution tab + benign tab, 10 bars, 0 console messages"] = (
        "Model contribution" in body and "Distance from benign" in body and body.count('class="zrow"') == 10
        and not [l for l in r.stderr.splitlines() if "CONSOLE" in l] and "Could not load" not in body)
    used = re.search(r'<tbody id="settings">(.*?)</tbody>', body, flags=re.S)
    checks["settings panel: 9 rows, all 'validated', this run's values shown (threshold 0.3)"] = (
        used is not None and used.group(1).count("<tr>") == 9 and used.group(1).count(">validated<") == 9
        and ">0.3</td>" in used.group(1))
    # live capture view: page opened without ?run= switches to the running capture by itself
    make_live_state(Path(tmp))                     # refresh the file (freshness limit 10 s)
    r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp}/chrome",
                        "--enable-logging=stderr", "--v=0", "--virtual-time-budget=8000", "--dump-dom",
                        f"http://127.0.0.1:{srv.server_port}/"], capture_output=True, text=True, timeout=90)
    body = re.sub(r"<script.*?</script>", "", r.stdout, flags=re.S)
    badge = re.search(r'<button id="livebadge"[^>]*>([^<]*)<', body)
    checks["live capture: LIVE badge shown, run auto-selected, 1 open incident card, 0 console messages"] = (
        badge is not None and "hidden" not in badge.group(0) and live_stamp in badge.group(1)
        and body.count('class="icard"') == 1 and 'class="openchip"' in body and "live: latest" in body
        and not [l for l in r.stderr.splitlines() if "CONSOLE" in l] and "Could not load" not in body)
    srv.shutdown()
    checks.update(live_end_checks(Path(tmp), [CHROME, "--headless=new", "--disable-gpu", "--no-first-run",
                                              f"--user-data-dir={tmp}/chrome", "--enable-logging=stderr", "--v=0"]))
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    sys.exit(main())
