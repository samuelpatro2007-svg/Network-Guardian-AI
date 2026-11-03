"""
Phase 20 - one command: live detector + dashboard together.

  python -m guardian --iface en0 [--duration 900] [--scope own] [--port 8050] [--no-browser] [--stop-dashboard]

Default port 8050 (not 5000: macOS AirPlay Receiver listens on *:5000). A busy port is reported
before anything starts.

Starts the dashboard (python -m api.app) in the background, waits until it answers,
opens it in the browser, then runs the detector (python -m inference.live_detect) in
the foreground with the given options. The dashboard shows the capture LIVE and
imports it automatically when it ends. Ctrl+C stops the capture cleanly (live_detect
does its own shutdown: flush, incidents file, summary).

The dashboard KEEPS RUNNING after the capture (by default), so the page can import the
finished run and show its final numbers; press Ctrl+C again to stop it. Run 5 showed why:
stopping it together with the capture left the page frozen on in-progress live numbers.
--stop-dashboard restores the old behaviour, EXCEPT after a failed capture (detector exit code
non-zero): then guardian prints "Detector stopped: capture failed (<reason>)" (reason from the
capture's live state file) and always keeps the dashboard running so the failure stays visible.
A closed terminal (SIGHUP) or SIGTERM
stops the dashboard too (it is never left running orphaned).

Both parts run as separate processes with their existing commands - this file only
orchestrates them. No blocking is ever enforced from here (see response/enforcer.py).

  python -m guardian --selftest      start + stop the dashboard, check the commands (no capture)
"""

import argparse
import json
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def commands(args):
    py = sys.executable
    detector = [py, "-m", "inference.live_detect", "--iface", args.iface, "--scope", args.scope,
                "--duration", str(args.duration)]
    dashboard = [py, "-m", "api.app", "--port", str(args.port)]
    return detector, dashboard


def wait_until_up(url, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except OSError:
            time.sleep(0.5)
    return False


def start_dashboard(cmd, port):
    from guardian_config import port_problem
    problem = port_problem(port)
    if problem:
        sys.exit(f"Dashboard not started: {problem}")
    proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)      # own process group: terminal Ctrl+C goes to the capture
    if not wait_until_up(f"http://127.0.0.1:{port}/api/runs"):
        proc.terminate()
        sys.exit(f"dashboard did not start on port {port} (in use?) - run `python -m api.app --port {port}` to see why")
    return proc


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


def live_dir():
    import os
    return Path(os.environ.get("GUARDIAN_LIVE_DIR") or ROOT / "data" / "live")     # same override as live_detect


def failure_reason(since):
    """Reason the capture failed, from the newest live state written after `since` (epoch seconds),
    or None (e.g. the detector died before writing one)."""
    files = [f for f in live_dir().glob("livestate_*.json") if f.stat().st_mtime >= since]
    for f in sorted(files, key=lambda f: f.stat().st_mtime, reverse=True)[:1]:
        try:
            st = json.loads(f.read_text())
        except (OSError, ValueError):
            return None
        if st.get("failed"):
            at = st.get("failed_at") or ""
            return st["failed"] + (f"; results after {at[11:19]} are incomplete" if len(at) >= 19 else "")
    return None


def hold(dash, url):
    """After the capture: keep serving until Ctrl+C (or the dashboard exits by itself)."""
    print(f"\nCapture finished. Dashboard still running at {url} - the page imports the run and shows "
          f"its final results.\nPress Ctrl+C to stop the dashboard.")
    try:
        dash.wait()
    except KeyboardInterrupt:
        pass


def _exit_on_signal(signum, _frame):
    raise SystemExit(128 + signum)             # runs the finally blocks: the dashboard is stopped


def run(args, detector=None, after=hold):
    cmd, dashboard = commands(args)
    detector = detector or cmd
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, _exit_on_signal)
    url = f"http://127.0.0.1:{args.port}/"
    from guardian_config import port_problem
    problem = port_problem(args.port)                 # before printing anything about starting
    if problem:
        sys.exit(f"Dashboard not started: {problem}")
    print(f"Starting dashboard: {' '.join(dashboard[1:])}")
    dash = start_dashboard(dashboard, args.port)
    print(f"Dashboard: {url}  (shows the capture LIVE)")
    if not args.no_browser:
        webbrowser.open(url)
    print(f"Starting detector: {' '.join(detector[1:])}\n")
    started = time.time() - 1
    cap = subprocess.Popen(detector, cwd=ROOT)
    try:
        while cap.poll() is None:
            try:
                cap.wait()
            except KeyboardInterrupt:          # the capture got the same Ctrl+C; let it finish cleanly
                print("\n(Ctrl+C - waiting for the detector to finish its shutdown...)")
    finally:
        if cap.poll() is None:
            cap.send_signal(signal.SIGINT)
            cap.wait()
        if cap.returncode:
            reason = failure_reason(started) or f"live_detect exit code {cap.returncode}; no reason recorded"
            print(f"\nDetector stopped: capture failed ({reason})")
            print("Results are INCOMPLETE. The dashboard keeps running so the failure stays visible.")
        try:
            if not args.stop_dashboard or cap.returncode:
                after(dash, url)
        finally:
            stop(dash)
    return cap.returncode


def _self_test():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    a = argparse.Namespace(iface="bridge100", scope="own", duration=600, port=port)
    detector, dashboard = commands(a)
    checks = {"detector command = live_detect with the given options":
                  detector[1:] == ["-m", "inference.live_detect", "--iface", "bridge100", "--scope", "own",
                                   "--duration", "600"],
              "dashboard command = api.app on the given port": dashboard[1:] == ["-m", "api.app", "--port", str(port)]}
    t = time.time()
    dash = start_dashboard(dashboard, port)
    up = time.time() - t
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/settings", timeout=5) as r:
            st = json.loads(r.read())
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            page = r.read()
        checks[f"dashboard starts and answers ({up:.1f} s): /api/settings 9 rows, / serves the page"] = (
            len(st["settings"]) == 9 and b"Network Guardian" in page)
    finally:
        stop(dash)
    checks["dashboard stopped afterwards"] = dash.poll() is not None

    # run(): after the capture ends the dashboard still answers (default); --stop-dashboard skips that
    seen = {}

    def probe(d, url):
        seen["alive"] = d.poll() is None
        try:
            with urllib.request.urlopen(url + "api/runs", timeout=5) as r:
                seen["answers"] = r.status == 200
        except OSError:
            seen["answers"] = False

    quick = [sys.executable, "-c", "pass"]           # stands in for a capture that has ended
    for stop_flag in (False, True):
        seen.clear()
        b = argparse.Namespace(iface="en0", scope="own", duration=1, port=port, no_browser=True,
                               stop_dashboard=stop_flag)
        rc = run(b, detector=quick, after=probe)
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/runs", timeout=2)
            seen["answers_after_run"] = True
        except OSError:
            seen["answers_after_run"] = False
        if stop_flag:
            checks["--stop-dashboard: no hold after the capture, dashboard stopped"] = (
                rc == 0 and seen == {"answers_after_run": False})
        else:
            checks["default: capture ended -> dashboard still running and answering, stopped after"] = (
                rc == 0 and seen.get("alive") is True and seen.get("answers") is True
                and seen["answers_after_run"] is False)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.SIG_DFL)

    # a failed capture (live_detect exits non-zero) is reported, and its exit code returned
    import contextlib
    import io
    import os
    import tempfile
    buf = io.StringIO()
    seen.clear()
    fake = ("import json, os, sys; from pathlib import Path; "
            "Path(os.environ['GUARDIAN_LIVE_DIR'], 'livestate_20990101_000000.json').write_text(json.dumps("
            "{'running': False, 'capture_state': 'failed', 'failed': 'RecursionError: test', "
            "'failed_at': '2099-01-01T12:34:56'})); sys.exit(2)")
    old = os.environ.get("GUARDIAN_LIVE_DIR")
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(buf):
        os.environ["GUARDIAN_LIVE_DIR"] = tmp
        try:
            rc = run(argparse.Namespace(iface="en0", scope="own", duration=1, port=port, no_browser=True,
                                        stop_dashboard=True), detector=[sys.executable, "-c", fake], after=probe)
        finally:
            if old is None:
                os.environ.pop("GUARDIAN_LIVE_DIR")
            else:
                os.environ["GUARDIAN_LIVE_DIR"] = old
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.SIG_DFL)
    checks["capture fails (exit 2) -> 'Detector stopped: capture failed (RecursionError: test; results after "
           "12:34:56 ...)', returns 2, dashboard kept running even with --stop-dashboard"] = (
        rc == 2 and "Detector stopped: capture failed (RecursionError: test; results after 12:34:56 are incomplete)"
        in buf.getvalue() and seen.get("alive") is True and seen.get("answers") is True)

    # busy port: clear message before anything is started (no capture, no silent 60 s wait)
    import socket
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen()
    busy = held.getsockname()[1]
    t = time.time()
    try:
        run(argparse.Namespace(iface="en0", scope="own", duration=1, port=busy, no_browser=True,
                               stop_dashboard=False), detector=quick, after=probe)
        msg = ""
    except SystemExit as e:
        msg = str(e.code)
    held.close()
    checks[f"busy port -> clear message within {time.time() - t:.1f} s, nothing started: '{msg[:60]}...'"] = (
        "already in use" in msg and "--port" in msg and time.time() - t < 5)
    from guardian_config import DASHBOARD_PORT
    checks[f"default dashboard port {DASHBOARD_PORT} (5000 is macOS AirPlay)"] = (
        DASHBOARD_PORT == 8050 and commands(argparse.Namespace(iface="en0", scope="own", duration=1,
                                                               port=DASHBOARD_PORT))[1][-1] == "8050")
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.SIG_DFL)
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Network Guardian AI: live detector + dashboard")
    ap.add_argument("--iface", default="en0")
    ap.add_argument("--duration", type=float, default=900, help="capture length in seconds")
    ap.add_argument("--scope", choices=["own", "all"], default="own")
    from guardian_config import DASHBOARD_PORT
    ap.add_argument("--port", type=int, default=DASHBOARD_PORT)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--stop-dashboard", action="store_true",
                    help="stop the dashboard when the capture ends (default: keep it running until Ctrl+C)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        _self_test()
    else:
        sys.exit(run(a))
