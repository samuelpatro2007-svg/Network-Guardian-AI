"""
Interactive dashboard test (real time, headless Chrome driven over the DevTools protocol through
--remote-debugging-pipe; standard library only).

A. Live capture: run 5 replayed as a RUNNING capture, one chunk of its real scoring batches per poll.
   - KPI numbers and chart points increase across polls; zero-filled buckets present; the trend chart
     is updated in place (rebuilt only when the bucket size changes); packets counter live;
     "+N new" chip and fresh-row highlight seen.
   - filter + selected alert survive refreshes; live Model contribution from the live CSV.
   - pause stops polling (no /api/live requests, view unchanged); resume polls at once.
   - live -> ended: the run is imported, final 13 alerts shown, filter + selection kept.
B. Spike markers: W-3 scan run -> 1 spike; run 4 (benign browsing) -> 0; log / linear toggle.
C. Contrast: every text token pair >= 4.5:1 in both themes (computed from the page's CSS).

Skipped (reported as PASS with a note) if Chrome is not installed.

Usage:  python -m tests.check_live_ui
"""

import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
RUN5, DONE, W3, RUN4 = "20261029_204220", "20261027_155523", "20261027_161038", "20261012_224746"
LIVE = "20990103_000000"
CHUNKS = 8


class Browser:
    """Minimal DevTools-protocol client: Chrome reads commands on fd 3, writes replies on fd 4 (NUL-separated JSON)."""

    def __init__(self, profile):
        cmd_r, self.cmd_w = os.pipe()
        self.res_r, res_w = os.pipe()

        def child():                                   # runs in the child before exec
            a, b = os.dup(cmd_r) + 100, os.dup(res_w) + 100   # park both above 3/4 first: either may BE fd 3 or 4
            os.dup2(cmd_r, a)
            os.dup2(res_w, b)
            os.dup2(a, 3)
            os.dup2(b, 4)

        self.proc = subprocess.Popen(
            [CHROME, "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--disable-gpu",
             f"--user-data-dir={profile}", "--window-size=1440,1000", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=False, preexec_fn=child)
        os.close(cmd_r)
        os.close(res_w)
        self.n, self.replies, self.problems = 0, {}, []
        self.cv = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        page = next(t for t in self.send("Target.getTargets")["targetInfos"] if t["type"] == "page")
        self.session = self.send("Target.attachToTarget", targetId=page["targetId"], flatten=True)["sessionId"]
        self.send("Runtime.enable", session=True)
        self.send("Page.enable", session=True)

    def _read(self):
        buf = b""
        while True:
            chunk = os.read(self.res_r, 1 << 16)
            if not chunk:
                return
            buf += chunk
            while b"\0" in buf:
                raw, buf = buf.split(b"\0", 1)
                msg = json.loads(raw)
                if "id" in msg:
                    with self.cv:
                        self.replies[msg["id"]] = msg
                        self.cv.notify_all()
                elif msg.get("method") == "Runtime.exceptionThrown":
                    self.problems.append(msg["params"]["exceptionDetails"].get("text", "exception"))
                elif msg.get("method") == "Runtime.consoleAPICalled" and msg["params"]["type"] in ("error", "warning"):
                    self.problems.append(" ".join(str(a.get("value", a.get("description", "")))
                                                  for a in msg["params"]["args"]))

    def send(self, method, session=False, **params):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params}
        if session:
            msg["sessionId"] = self.session
        os.write(self.cmd_w, json.dumps(msg).encode() + b"\0")
        with self.cv:
            if not self.cv.wait_for(lambda: msg["id"] in self.replies, timeout=30):
                raise TimeoutError(method)
            reply = self.replies.pop(msg["id"])
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def js(self, expr):
        r = self.send("Runtime.evaluate", session=True, expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError(f"{expr[:60]}: {r['exceptionDetails'].get('text')}")
        return r["result"].get("value")

    def go(self, url):
        self.send("Page.navigate", session=True, url=url)

    def wait(self, expr, timeout=25):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.js(expr):
                    return True
            except RuntimeError:
                pass
            time.sleep(0.2)
        return False

    def close(self):
        try:
            self.send("Browser.close")
        except Exception:
            pass
        self.proc.wait(10)


class Replay:
    """Run 5 as a running capture: advance() applies the next chunk of real scoring batches."""

    def __init__(self, d):
        import pandas as pd

        from risk.decide import Protected
        from risk.livestate import LiveState
        from risk.pipeline import LIVE_DIR, IncidentPipeline
        self.pd, self.d, self.src = pd, d, LIVE_DIR
        d.mkdir()
        for name in (f"runinfo_{DONE}.json", f"live_{DONE}.csv", f"incidents_{DONE}.csv", f"decisions_{DONE}.csv"):
            shutil.copy(LIVE_DIR / name, d / name)
        self.final_info = json.loads((LIVE_DIR / f"runinfo_{RUN5}.json").read_text())
        info = {k: v for k, v in self.final_info.items() if k != "end"}
        (d / f"runinfo_{LIVE}.json").write_text(json.dumps(info))
        self.flows = pd.read_csv(LIVE_DIR / f"live_{RUN5}.csv")
        self.flows["first_flags"] = self.flows.first_flags.fillna("")
        batches = [b for _, b in self.flows.groupby("scored_at", sort=False)][:-1]   # final flush = finish()
        size = -(-len(batches) // CHUNKS)
        self.chunks = [batches[i:i + size] for i in range(0, len(batches), size)]
        self.pipe = IncidentPipeline(info["own_ip"], info["network"], Protected(own={info["own_ip"]}))
        self.live, self.stats, self.rows = LiveState(LIVE, info, d), Counter(), 0
        self.lock, self.running = threading.Lock(), True
        self.advance()
        threading.Thread(target=self._keep_fresh, daemon=True).start()

    def advance(self):
        with self.lock:
            if not self.chunks or not self.running:
                return
            for b in self.chunks.pop(0):
                rows = b.to_dict("records")
                for r in rows:
                    self.stats["flows_scored"] += 1
                    self.stats[f"tier_{r['tier']}"] += 1
                    self.stats["packets"] += int(r["n_packets"])      # stand-in for the captured-packet counter
                events = self.pipe.step(rows, self.pd.Timestamp(rows[0]["scored_at"]))
                self.stats["notify_True"] += sum(e.notify for e in events)
                self.live.add(rows, events)
                self.rows += len(rows)
                last = rows[0]["scored_at"]
            self.flows.iloc[:self.rows].to_csv(self.d / f"live_{LIVE}.csv", index=False)
            state = self.live.write(self.pipe, self.stats, running=True)
            state["updated_at"] = last                                   # replayed "now"
            self.live.path.write_text(json.dumps(state, default=str))

    def _keep_fresh(self):                     # live = state file younger than 10 s
        while self.running:
            with self.lock:
                if self.running and self.live.path.exists():
                    os.utime(self.live.path)
            time.sleep(1)

    def finish(self):
        with self.lock:
            self.running = False
            for kind in ("live", "incidents", "decisions"):
                shutil.copy(self.src / f"{kind}_{RUN5}.csv", self.d / f"{kind}_{LIVE}.csv")
            (self.d / f"runinfo_{LIVE}.json").write_text(json.dumps(self.final_info))
            self.live.write(self.pipe, self.stats, running=False)


def serve(app):
    from werkzeug.serving import make_server
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def live_checks(b, tmp):
    from flask import request

    from api.app import create_app
    rp = Replay(tmp / "live")
    app = create_app(tmp / "live.db", live_dir=rp.d, runs_dir=rp.d)
    ctl = {"requests": 0, "finish": False}

    @app.before_request
    def drive():
        if request.path == "/api/live":
            ctl["requests"] += 1
            if ctl["finish"]:
                rp.finish()
            else:
                rp.advance()

    srv = serve(app)
    url = f"http://127.0.0.1:{srv.server_port}/"
    checks = {}
    try:
        b.go(url)
        b.wait("window.ngDebug && ngDebug.trace.length >= 1")
        b.js("(() => { const s = document.getElementById('interval'); s.value = '2000';"
             " s.dispatchEvent(new Event('change')); })()")
        b.wait("ngDebug.trace.length >= 4", 30)
        b.wait("document.querySelectorAll('#alerts tr[data-id]').length > 0 && "
               "[...document.querySelectorAll('#alerts tr[data-id]')].some(r => r.textContent.includes(':8002'))", 30)
        tr = b.js("ngDebug.trace")
        inc = lambda k: all(x[k] <= y[k] for x, y in zip(tr, tr[1:])) and tr[-1][k] > tr[0][k]
        for x in tr:
            x["span"] = x["points"] * x["size"]            # covered seconds; points drop when 5 s -> 15 s buckets
        same_size_ok = all(x["points"] <= y["points"] for x, y in zip(tr, tr[1:]) if x["size"] == y["size"])
        grew = any(x["points"] < y["points"] for x, y in zip(tr, tr[1:]) if x["size"] == y["size"])
        sizes, ids = {x["size"] for x in tr}, {x["chartId"] for x in tr}
        checks[f"live: flows, alerts, packets, covered time never fall and rise across {len(tr)} polls "
               f"(flows {tr[0]['flows']} -> {tr[-1]['flows']}, alerts {tr[0]['alerts']} -> {tr[-1]['alerts']}, "
               f"buckets {[(x['points'], x['size']) for x in tr]}); points grow within a bucket size"] = (
            inc("flows") and inc("span") and inc("packets") and inc("alerts") and same_size_ok and grew)
        checks[f"live: zero-filled buckets present ({tr[-1]['zero']} of {tr[-1]['points']} empty)"] = tr[-1]["zero"] > 0
        checks[f"live: trend chart updated in place (chart instances {len(ids)} <= bucket sizes {len(sizes)})"] = (
            None not in ids and len(ids) <= len(sizes))
        flows_txt = b.js("(() => { const k = document.querySelectorAll('.kpi'); return k.length === 6 ? "
                         "[k[0].querySelector('.v').textContent, k[0].querySelector('.s').textContent] : null; })()")
        time.sleep(0.8)
        flows_txt = b.js("[document.querySelector('.kpi .v').textContent, document.querySelector('.kpi .s').textContent]")
        last = b.js("ngDebug.trace.at(-1)")
        checks["live: Flows KPI shows the live count + packets counter"] = (
            flows_txt[0] == f"{last['flows']:,}" and "packets" in flows_txt[1])

        # filter + selection survive refresh; live explanation
        b.js("(() => { const f = document.getElementById('filter'); f.value = '8002';"
             " f.dispatchEvent(new Event('input')); document.querySelector('#alerts tr[data-id]').click(); })()")
        sel = b.js("document.querySelector('#alerts tr.sel').dataset.id")
        b.wait("document.querySelectorAll('#detail .zrow').length >= 5", 15)
        n0 = b.js("ngDebug.trace.length")
        b.wait(f"ngDebug.trace.length >= {n0 + 2}", 15)
        st = b.js("({f: document.getElementById('filter').value, sel: document.querySelector('#alerts tr.sel')?.dataset.id,"
                  " rows: [...document.querySelectorAll('#alerts tr[data-id]')].map(r => r.textContent),"
                  " detail: document.getElementById('detail').textContent,"
                  " z: document.querySelectorAll('#detail .zrow').length})")
        checks["live: filter + selected alert survive 2 refreshes"] = (
            st["f"] == "8002" and st["sel"] == sel and st["rows"] and all(":8002" in r for r in st["rows"]))
        checks["live: Model contribution of a live alert computed from the live CSV"] = (
            "Model contribution" in st["detail"] and "live CSV" in st["detail"] and st["z"] >= 5)

        # pause / resume
        b.js("(() => { const a = document.getElementById('auto'); a.checked = false; a.dispatchEvent(new Event('change')); })()")
        time.sleep(0.5)
        r0, t0 = ctl["requests"], b.js("ngDebug.trace.length")
        time.sleep(5)
        paused = (ctl["requests"], b.js("ngDebug.trace.length"), b.js("document.getElementById('updated').textContent"))
        b.js("(() => { const a = document.getElementById('auto'); a.checked = true; a.dispatchEvent(new Event('change')); })()")
        time.sleep(1.2)
        resumed = (ctl["requests"], b.js("ngDebug.trace.length"))
        checks[f"pause: no polls for 5 s, view unchanged, '{paused[2]}'; resume polls at once"] = (
            paused[0] == r0 and paused[1] == t0 and paused[2].startswith("Paused")
            and resumed[0] > r0 and resumed[1] > t0)

        b.wait(f"ngDebug.trace.length >= {resumed[1] + 3}", 20)
        tr = b.js("ngDebug.trace")
        chip_seen = any(x["newAlerts"] > 0 for x in tr)
        checks[f"what's new: '+N new' alerts in {sum(x['newAlerts'] > 0 for x in tr)} refreshes, "
               f"fresh rows highlighted in {sum(x['freshRows'] > 0 for x in tr)}"] = (
            chip_seen and any(x["freshRows"] > 0 for x in tr))

        # live -> ended
        ctl["finish"] = True
        ended = b.wait("document.getElementById('banner').textContent.includes('Capture ended')", 20)
        time.sleep(1.5)
        fin = b.js("({alerts: document.querySelectorAll('.kpi .v')[1].textContent,"
                   " badge: document.getElementById('livebadge').hidden,"
                   " banner: document.getElementById('banner').textContent,"
                   " f: document.getElementById('filter').value, sel: document.querySelector('#alerts tr.sel')?.dataset.id,"
                   " strip: document.getElementById('runinfo').textContent})")
        checks["live -> ended: imported, final 13 alerts, badge hidden, filter + selection kept, code in strip"] = (
            ended and fin["alerts"] == "13" and fin["badge"] and "13 alerts / 1,476 flows" in fin["banner"]
            and fin["f"] == "8002" and fin["sel"] == sel and "code d698379" in fin["strip"])
    finally:
        rp.running = False
        srv.shutdown()
    return checks


def spike_checks(b, tmp):
    """W-3 scan -> 1 spike; run 4 (benign, imported with a test-only runinfo) -> 0; log toggle."""
    from api.app import create_app
    from risk.pipeline import LIVE_DIR
    d = tmp / "runs"
    d.mkdir()
    import pandas as pd
    for name in (f"runinfo_{W3}.json", f"live_{W3}.csv", f"incidents_{W3}.csv", f"decisions_{W3}.csv"):
        shutil.copy(LIVE_DIR / name, d / name)
    r4 = pd.read_csv(LIVE_DIR / f"live_{RUN4}.csv")
    r4["scored_at"] = None                 # run 4 predates the scored_at column (11.4); same table layout
    r4.to_csv(d / f"live_{RUN4}.csv", index=False)
    from risk.known import known
    (d / f"runinfo_{RUN4}.json").write_text(json.dumps({           # TEST-ONLY: run 4 predates run-info files
        "started_at": "2026-10-12T22:47:46", "iface": "en0", "scope": "own", "own_ip": known("run4_my_ip"),
        "network": known("hostel_network"), "gateway": [], "dns": [], "broadcast": [], "settings": {},
        "end": {"ended_at": "2026-10-12T23:02:46"}}))
    srv = serve(create_app(tmp / "spikes.db", live_dir=d, runs_dir=d))
    out = {}
    try:
        for run in (W3, RUN4):
            b.go(f"http://127.0.0.1:{srv.server_port}/?run={run}")
            b.wait("document.getElementById('chartbox').dataset.spikes !== undefined && "
                   f"document.getElementById('runinfo').textContent.includes('{run[:4]}-{run[4:6]}')", 20)
            b.wait("!!(window.Chart && Chart.getChart(document.querySelector('#chartbox canvas')))", 20)
            out[run] = b.js("({...document.getElementById('chartbox').dataset})")
            out[run]["chart"] = b.js("""(() => {
              const ch = Chart.getChart(document.querySelector('#chartbox canvas')), d = ch.data.datasets;
              const pts = i => ch.getDatasetMeta(i).data.map((p, k) => [d[i].data[k], p.options.radius]);
              const sel = document.getElementById('run');
              return { zeroDots: [0, 1].flatMap(pts).filter(([v, r]) => v === 0 && r > 0).length,
                       nonzeroNoDot: [0, 1].flatMap(pts).filter(([v, r]) => v > 0 && r === 0).length,
                       maxR: Math.max(...[0, 1].flatMap(pts).map(([, r]) => r)),
                       order: d.map(x => x.order), width: d.map(x => x.borderWidth),
                       tension: d.map(x => x.tension), mode: d.map(x => x.cubicInterpolationMode),
                       ymax: ch.scales.y.max, ticks: ch.scales.y.ticks.map(t => t.label).filter(Boolean),
                       updated: document.getElementById('updated').textContent,
                       autoDisabled: document.getElementById('auto').disabled,
                       optText: sel.selectedOptions[0].textContent, optTitle: sel.title };
            })()""")
        b.go(f"http://127.0.0.1:{srv.server_port}/?run={W3}")
        b.wait("!!(window.Chart && Chart.getChart(document.querySelector('#chartbox canvas')))", 20)
        b.js("document.getElementById('scale-log').click()")
        log = b.js("Chart.getChart(document.querySelector('#chartbox canvas')).options.scales.y.type")
        b.js("document.getElementById('scale-linear').click()")
        lin = b.js("Chart.getChart(document.querySelector('#chartbox canvas')).options.scales.y.type")
    finally:
        srv.shutdown()
    w3, r4 = out[W3], out[RUN4]
    c3, c4 = w3["chart"], r4["chart"]
    return {
        f"markers: none on zero buckets ({c3['zeroDots']} + {c4['zeroDots']}), all non-zero buckets marked, "
        f"spike marker larger (radius {c3['maxR']})": c3["zeroDots"] == c4["zeroDots"] == 0
                                                     and c3["nonzeroNoDot"] == c4["nonzeroNoDot"] == 0 and c3["maxR"] == 6,
        f"draw order: Urgent over Low (order {c4['order']}), Low thicker underneath (width {c4['width']})":
            c4["order"] == [0, 1] and c4["width"][1] > c4["width"][0],
        f"sparse runs: straight segments (tension {c4['tension']}, mode {c4['mode']})":
            c4["tension"] == [0, 0] and c4["mode"] == ["default", "default"],
        f"y-axis: at least 0-3, integer ticks only (run 4 max {c4['ymax']}, ticks {c4['ticks']})":
            c4["ymax"] >= 3 and all(re.fullmatch(r"[\d,]+", t) for t in c4["ticks"] + c3["ticks"]),
        f"finished run: '{c3['updated']}', auto-refresh switch disabled": c3["updated"] == "Finished run · no live updates"
                                                                         and c3["autoDisabled"] is True,
        f"run selector: short label '{c3['optText']}', full text in tooltip '{c3['optTitle']}'":
            len(c3["optText"]) <= 32 and W3 in c3["optTitle"] and "1,000 flows" in c3["optTitle"],
        f"spike: W-3 scan run -> {w3['spikes']} spike (1,000 alerts in one {w3['size']} s bucket), "
        f"{w3['zero']} of {w3['points']} buckets zero-filled": w3["spikes"] == "1" and w3["total"] == "1000"
                                                                and int(w3["zero"]) > 0,
        f"spike: run 4 (benign browsing) -> {r4['spikes']} spikes, {r4['total']} alerts in {r4['points']} "
        f"buckets of {r4['size']} s": r4["spikes"] == "0" and r4["total"] == "3" and r4["size"] == "15",
        f"scale toggle: log -> '{log}', linear -> '{lin}'": log == "logarithmic" and lin == "linear",
    }


def contrast_checks():
    """WCAG contrast of every text token pair, from the CSS custom properties in index.html."""
    css = (Path(__file__).resolve().parent.parent / "api" / "static" / "index.html").read_text()
    dark = dict(re.findall(r"--([\w-]+):(#[0-9A-Fa-f]{6})", css[css.index(":root {"):css.index(':root[data-theme="light"]')]))
    light = dict(dark, **dict(re.findall(r"--([\w-]+):(#[0-9A-Fa-f]{6})",
                                         css[css.index(':root[data-theme="light"]'):css.index("/* decisions map")])))
    alpha = {"dark": {"sel": .14, "fresh": .16}, "light": {"sel": .12, "fresh": .12}}

    def rgb(h):
        return [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]

    def lum(c):
        f = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
        return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]

    def ratio(a, b):
        hi, lo = sorted([lum(a), lum(b)], reverse=True)
        return (hi + .05) / (lo + .05)

    def mix(fg, bg, a):
        return [a * x + (1 - a) * y for x, y in zip(fg, bg)]

    out = {}
    for name, t in (("dark", dark), ("light", light)):
        worst = (99, "")
        for surf in ("bg", "panel", "inset"):
            S = rgb(t[surf])
            for fg in ("text", "text2", "muted", "err"):
                worst = min(worst, (ratio(rgb(t[fg]), S), f"{fg} on {surf}"))
            for base, fg in (("urgent", "urgent-fg"), ("low", "low-fg"), ("safe", "safe-fg"), ("log", "log-fg")):
                worst = min(worst, (ratio(rgb(t[fg]), S), f"{fg} on {surf}"),
                            (ratio(rgb(t[fg]), mix(rgb(t[base]), S, .15)), f"{fg} on 15% {base} pill"))
            for tint in ("sel", "fresh"):
                bg = mix(rgb("#3B82F6" if name == "dark" else "#2563EB"), S, alpha[name][tint])   # rgba() tints in the CSS
                worst = min(worst, (ratio(rgb(t["muted"]), bg), f"muted on {tint} row"))
                for base, fg in (("urgent", "urgent-fg"), ("low", "low-fg"), ("safe", "safe-fg"), ("log", "log-fg")):
                    worst = min(worst, (ratio(rgb(t[fg]), mix(rgb(t[base]), bg, .15)), f"{fg} pill on {tint} row / {surf}"))
        out[f"contrast {name}: every text pair >= 4.5:1 (lowest {worst[0]:.2f}, {worst[1]})"] = worst[0] >= 4.5
    return out


def main():
    if not Path(CHROME).exists():
        print("Chrome not found - interactive check skipped\n[SUCCESS] (skipped)")
        return
    import logging
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    tmp = Path(tempfile.mkdtemp())
    t = time.time()
    b = Browser(tmp / "chrome")
    checks = {}
    try:
        checks.update(spike_checks(b, tmp))
        checks.update(live_checks(b, tmp))
    finally:
        b.close()
    checks[f"0 console errors / warnings / exceptions{': ' + '; '.join(b.problems[:3]) if b.problems else ''}"] = (
        not b.problems)
    checks.update(contrast_checks())
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print(f"  ({time.time() - t:.0f} s)")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    sys.exit(main())
