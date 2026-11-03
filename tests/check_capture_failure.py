"""
A capture that dies must fail LOUDLY (step (b) run 20261029_232238: Scapy's frame extraction raised RecursionError,
Scapy closed the socket and the run went on). Real live_detect on loopback (own traffic only), output in a
temporary folder; an exception is INJECTED into the capture loop (hidden test option):

  control : --duration 4                                  -> exit 0, capture_state 'ended', no CAPTURE FAILED
  extract : --duration 30, RecursionError in frame extraction after 2 s (as run 232238)
  handler : --duration 30, ValueError in the packet handler after 2 s
            -> stops within seconds, prints 'CAPTURE FAILED: <reason>' (when it happens + at the end), exits 2;
               live state capture_state 'failed' + the error text + failed_at; runinfo end the same;
               /api/live and /summary report it.

Usage:  python -m tests.check_capture_failure
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_capture(out_dir, extra, timeout=90):
    env = dict(os.environ, GUARDIAN_LIVE_DIR=str(out_dir))
    t0 = time.time()
    proc = subprocess.Popen([sys.executable, "-m", "inference.live_detect", "--iface", "lo0", "--scope", "all", *extra],
                            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    stop = threading.Event()

    def traffic():                      # datagrams to ourselves so the socket is read (and can fail)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            while not stop.is_set():
                u.sendto(b"guardian-selftest", ("127.0.0.1", 9))
                time.sleep(0.2)
    threading.Thread(target=traffic, daemon=True).start()
    out, _ = proc.communicate(timeout=timeout)
    stop.set()
    infos = sorted(out_dir.glob("runinfo_*.json"))
    stamp = infos[-1].stem.removeprefix("runinfo_") if infos else None
    return proc.returncode, out, time.time() - t0, stamp


def main():
    checks = {}
    with tempfile.TemporaryDirectory() as tmp:
        ok_dir = Path(tmp) / "ok"
        ok_dir.mkdir()
        rc, out, secs, stamp = run_capture(ok_dir, ["--duration", "4"])
        info = json.loads((ok_dir / f"runinfo_{stamp}.json").read_text())
        state = json.loads((ok_dir / f"livestate_{stamp}.json").read_text())
        checks[f"control: normal 4 s capture -> exit {rc}, capture_state {state.get('capture_state')!r}, "
               f"capture_failed {info['end'].get('capture_failed')!r}, no CAPTURE FAILED line"] = (
            rc == 0 and state.get("capture_state") == "ended" and info["end"].get("capture_state") == "ended"
            and info["end"].get("capture_failed") is None and "CAPTURE FAILED" not in out)
        st = info["end"]["stats"]
        rcv, drp, py = st.get("capture_kernel_received", -1), st.get("capture_kernel_dropped", 0), st["packets"]
        checks[f"control: runinfo kernel counters are a snapshot (polled every batch): received {rcv} within "
               f"[Python {py}, Python + dropped {drp} + 10], buffer {st.get('capture_buffer_bytes')} == 524,288"] = (
            py <= rcv <= py + drp + 10 and st.get("capture_buffer_bytes") == 524_288)

        import logging
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        from api.app import create_app
        for where, error in (("extract", "RecursionError: maximum recursion depth exceeded"),
                             ("handler", "ValueError: simulated packet handler failure")):
            bad_dir = Path(tmp) / where
            bad_dir.mkdir()
            rc, out, secs, stamp = run_capture(bad_dir, ["--duration", "30", "--simulate-capture-failure", "2",
                                                         "--simulate-capture-failure-in", where])
            info = json.loads((bad_dir / f"runinfo_{stamp}.json").read_text())
            state = json.loads((bad_dir / f"livestate_{stamp}.json").read_text())
            reason, at = info["end"].get("capture_failed"), info["end"].get("capture_failed_at")
            lines = [ln for ln in out.splitlines() if ln.startswith("CAPTURE FAILED: ")]
            checks[f"{where}: injected {error.split(':')[0]} after 2 s of a 30 s capture -> stopped after {secs:.0f} s "
                   f"(wall, incl. model load), exit {rc}"] = rc == 2 and secs < 25
            checks[f"{where}: 'CAPTURE FAILED: <reason>' printed {len(lines)}x (when it happens + at the end): "
                   f"{lines[-1][:110] if lines else None!r}"] = (
                len(lines) == 2 and all(error in ln and f"results after {at[11:19]} are INCOMPLETE" in ln for ln in lines))
            checks[f"{where}: live state capture_state {state.get('capture_state')!r}, failed = the error text, "
                   f"failed_at {str(state.get('failed_at'))[11:19]}; runinfo end the same; run files written"] = (
                state["running"] is False and state.get("capture_state") == "failed" and state["failed"] == reason
                and reason.startswith(error) and state.get("failed_at") == at and at is not None
                and info["end"].get("capture_state") == "failed"
                and all((bad_dir / f"{k}_{stamp}.{e}").exists() for k, e in
                        (("live", "csv"), ("decisions", "csv"), ("incidents", "csv"))))
            c = create_app(Path(tmp) / f"{where}.db", live_dir=bad_dir, runs_dir=bad_dir).test_client()
            live = c.get("/api/live").get_json()
            summ = c.get(f"/api/runs/{stamp}/summary").get_json()
            checks[f"{where}: /api/live not live, capture_state 'failed' + reason + time; /summary capture_failed + "
                   f"kernel counters (received {summ.get('capture_kernel_received')})"] = (
                live["live"] is False and live["capture_state"] == "failed" and live["failed"] == reason
                and live["failed_at"] == at and summ["capture_failed"] == reason and summ["capture_failed_at"] == at
                and isinstance(summ.get("capture_kernel_dropped"), int))
    if any(not v for v in checks.values()):
        print(out[-1500:])
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
