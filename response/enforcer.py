"""
Phase 12 - ENFORCED blocking with pf, behind hard safety limits. Dry run stays the
default everywhere; this module only acts when started with --enforce.

Hard limits (checked in code, covered by the self-test):
  1. only addresses inside ALLOWED_NET 192.168.128.0/24 (the VM host-only bridge),
     never its network / broadcast address, never IPv6;
  2. protected remotes (own IP, gateway, DNS, broadcast, multicast, loopback,
     link-local) are always refused;
  3. every block needs the operator to type "yes";
  4. every block expires (default 600 s) - a reaper removes it;
  5. on exit, Ctrl+C, SIGTERM or SIGHUP (terminal closed): all guardian entries and
     rules are removed and pf is put back in the state it had before;
  6. every action is appended to data/live/blocks_audit.csv;
  7. every start first clears LEFTOVERS of an earlier run that died without cleanup
     (guardian anchor/table not empty, a state file still present, or an audit "add"
     with no later cleanup) -> audit "stale_cleanup". Each block's expiry is kept in
     data/live/blocks_state.json, so the start-up check also reports whether a
     leftover block had already expired.

LIMITATION: SIGKILL (kill -9) or a power loss / crash cannot be caught. A block then
stays in pf until the next start of the enforcer (or `--cleanup`) clears it. pf rules
loaded with pfctl are NOT persistent across a reboot (they live in the kernel only),
but an enable token taken by a killed run would keep pf enabled until reboot or
`sudo pfctl -X <token>` (the state file records it; --cleanup releases it).

pf usage - ONLY the anchor ANCHOR = "com.apple/guardian" (the default /etc/pf.conf
evaluates anchor "com.apple/*", so a plain "guardian" anchor would never apply):
  load rules  : pfctl -a com.apple/guardian -f -     (rules text on stdin)
  add / delete: pfctl -a com.apple/guardian -t guardian_block -T add|delete <ip>
  cleanup     : pfctl -a com.apple/guardian -t guardian_block -T flush
                pfctl -a com.apple/guardian -F rules
  pf state    : pfctl -s info (read); pfctl -E (enable, returns a reference token)
                and pfctl -X <token> (release it) ONLY if pf was disabled before.
The main ruleset and /etc/pf.conf are never flushed, reloaded or edited, and
"-F all" is never used (it would also flush the GLOBAL state table).

The enforcer must itself run as root (sudo venv/bin/python -m response.enforcer ...):
a `sudo pfctl` ticket is tied to the terminal, so cleanup after the terminal is
closed (SIGHUP) would fail without root. Files it writes are handed back to the
sudo user (SUDO_UID). Output is best-effort: a closed terminal never stops cleanup.

Emergency cleanup (only the guardian anchor):
  sudo pfctl -a com.apple/guardian -F rules; sudo pfctl -a com.apple/guardian -F Tables

Usage:  python -m response.enforcer                       self-test (no sudo, fake pfctl)
        sudo venv/bin/python -m response.enforcer --enforce --ip 192.168.128.2 [--ttl 600]
        sudo venv/bin/python -m response.enforcer --cleanup    clear leftovers of a killed run
        python -m response.enforcer --status                show pf status + guardian anchor (sudo)
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime

from risk.decide import Protected
from risk.pipeline import LIVE_DIR

ANCHOR = "com.apple/guardian"
TABLE = "guardian_block"
ALLOWED_NET = ipaddress.ip_network("192.168.128.0/24")


def _config_ttl():
    """ONE block expiry for the dry-run proposal and the enforcer: config.yaml response.block_ttl_s."""
    from guardian_config import load_config
    return int(load_config()["response"]["block_ttl_s"])


DEFAULT_TTL_S = _config_ttl()
AUDIT_PATH = LIVE_DIR / "blocks_audit.csv"
STATE_PATH = LIVE_DIR / "blocks_state.json"
RULES = (f"table <{TABLE}> persist\n"
         f"block drop in quick from <{TABLE}> to any\n"
         f"block drop out quick from any to <{TABLE}>\n")
EMERGENCY = f"sudo pfctl -a {ANCHOR} -F rules; sudo pfctl -a {ANCHOR} -F Tables"
ENFORCE_CMD = "sudo venv/bin/python -m response.enforcer --enforce --ip {ip} --ttl {ttl}"


def plan(ip, ttl_s=None):
    """EXACTLY the pfctl calls this enforcer makes to block `ip` once on a clean start, in order, as
    (step, [(args, stdin), ...]). Used for the dashboard's dry-run proposal (response/blocker.py); the
    self-test runs the real Enforcer against a fake pfctl and requires the same calls."""
    ttl_s = DEFAULT_TTL_S if ttl_s is None else ttl_s
    at, tt = ["-a", ANCHOR], ["-a", ANCHOR, "-t", TABLE]
    return [
        ("leftover check + status (read only)", [(at + ["-s", "rules"], None), (tt + ["-T", "show"], None),
                                                 (["-s", "info"], None), (["-s", "rules"], None)]),
        ("ONLY if pf was disabled: enable pf, keep the reference token", [(["-E"], None)]),
        (f"load the guardian rules into anchor {ANCHOR} (rules on stdin), then verify",
         [(at + ["-f", "-"], RULES), (at + ["-s", "rules"], None)]),
        ("after the typed 'yes': block", [(tt + ["-T", "add", ip], None)]),
        (f"after {ttl_s} s (expiry; the enforcer removes it itself)", [(tt + ["-T", "delete", ip], None)]),
        ("on exit, Ctrl+C, SIGTERM or a closed terminal: clean up",
         [(tt + ["-T", "flush"], None), (at + ["-F", "rules"], None)]),
        ("ONLY if pf was disabled before: release the token taken above", [(["-X", "<token>"], None)]),
    ]


def plan_text(ip, ttl_s=None):
    """plan() as shell lines (what the dry-run proposal shows)."""
    ttl_s = DEFAULT_TTL_S if ttl_s is None else ttl_s
    lines = [f"# {ENFORCE_CMD.format(ip=ip, ttl=ttl_s)} runs exactly these pfctl calls (shown here as a DRY RUN):"]
    for step, calls in plan(ip, ttl_s):
        lines.append(f"# {step}")
        for args, stdin in calls:
            cmd = "sudo pfctl " + " ".join(args)
            lines.append(f"printf {stdin!r} | {cmd}" if stdin else cmd)
    lines.append(f"# emergency cleanup: {EMERGENCY}")
    return "\n".join(lines)


def commands_in(text):
    """(args, stdin) list parsed back from plan_text() - for the equality test."""
    import ast
    out = []
    for line in text.splitlines():
        if line.startswith("sudo pfctl "):
            out.append((line.split()[2:], None))
        elif line.startswith("printf "):
            lit, cmd = line[len("printf "):].split(" | ", 1)
            out.append((cmd.split()[2:], ast.literal_eval(lit)))
    return out


class RootPfctl:
    """Runs /sbin/pfctl directly (the enforcer runs as root). Returns (returncode, stdout+stderr)."""

    def __call__(self, args, stdin=None):
        p = subprocess.run(["/sbin/pfctl", *args], input=stdin, capture_output=True, text=True)
        return p.returncode, (p.stdout + p.stderr).strip()


def give_back(path):
    """Files written as root belong to the sudo user again (no root-owned files in data/live)."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and os.geteuid() == 0 and path.exists():
        try:
            os.chown(path, int(uid), int(gid))
        except OSError:
            pass


def safe_print(*a, **k):
    """Best-effort output: after the terminal is closed (SIGHUP), printing must not stop cleanup."""
    try:
        print(*a, **k)
    except (OSError, ValueError):
        pass


def install_signal_handlers(handler):
    """Ctrl+C, kill (SIGTERM) and terminal closed (SIGHUP) all lead to the same cleanup."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, handler)


class Enforcer:
    def __init__(self, protected, pfctl, ttl_s=DEFAULT_TTL_S, confirm=input, clock=time.time,
                 audit_path=AUDIT_PATH, out=safe_print, state_path=STATE_PATH):
        self.protected, self.pfctl, self.ttl_s = protected, pfctl, ttl_s
        self.confirm, self.clock, self.audit_path, self.state_path = confirm, clock, audit_path, state_path
        self._out = out
        self.blocked = {}                 # ip -> expiry (epoch s)
        self.was_enabled = None
        self.token = None
        self.started = False
        self.cleaned = False
        self.lock = threading.Lock()

    def out(self, msg):
        try:
            self._out(msg)
        except (OSError, ValueError):            # terminal gone: keep going
            pass

    # ---- persistent state (survives the process; read by the next start) ----
    def save_state(self):
        state = {"pid": os.getpid(), "saved_at": datetime.now().isoformat(timespec="seconds"),
                 "was_enabled": self.was_enabled, "token": self.token,
                 "blocks": {ip: exp for ip, exp in self.blocked.items()}}
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        os.replace(tmp, self.state_path)
        give_back(self.state_path)

    def clear_state(self):
        try:
            self.state_path.unlink()
        except FileNotFoundError:
            pass

    def unmatched_audit_add(self):
        """Audit evidence of an earlier run that blocked and never cleaned up."""
        if not self.audit_path.exists():
            return None
        rows = list(csv.DictReader(open(self.audit_path)))
        adds = [i for i, r in enumerate(rows) if r["action"] == "add"]
        if not adds:
            return None
        last = adds[-1]
        ip = rows[last]["ip"]
        resolved = any(r["action"] in ("cleanup_table", "stale_cleanup")
                       or (r["action"] in ("unblock", "expire") and r["ip"] == ip) for r in rows[last + 1:])
        return None if resolved else ip

    def stale_cleanup(self):
        """Clear leftovers of a run that died without cleanup. Returns a description or None."""
        _, rules = self.pf("stale_check_rules", ["-a", ANCHOR, "-s", "rules"])
        _, table = self.pf("stale_check_table", ["-a", ANCHOR, "-t", TABLE, "-T", "show"])
        entries = [l.strip() for l in table.splitlines() if re.fullmatch(r"\s*\d+\.\d+\.\d+\.\d+\s*", l)]
        has_rules = "block" in rules
        state = None
        if self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text())
            except (OSError, json.JSONDecodeError):
                state = {}
        audit_ip = self.unmatched_audit_add()
        if not (entries or has_rules or state is not None or audit_ip):
            return None
        now = self.clock()
        expiry = (state or {}).get("blocks", {})
        notes = []
        for ip in sorted(set(entries) | set(expiry)):
            exp = expiry.get(ip)
            when = ("no expiry recorded" if exp is None else
                    f"expired {int(now - exp)} s ago" if exp <= now else f"{int(exp - now)} s left, owner gone")
            notes.append(f"{ip} ({when}{'' if ip in entries else ', not in pf any more'})")
        self.pf("stale_cleanup", ["-a", ANCHOR, "-t", TABLE, "-T", "flush"])
        self.pf("stale_cleanup", ["-a", ANCHOR, "-F", "rules"])
        token = (state or {}).get("token")
        if token:                                  # the dead run had enabled pf: release its reference
            self.pf("stale_cleanup", ["-X", str(token)])
        desc = (f"leftovers cleared: entries {notes or 'none'}; rules {'yes' if has_rules else 'no'}; "
                f"state file {'yes' if state is not None else 'no'}; unmatched audit add {audit_ip or 'no'}"
                f"{'; released token ' + str(token) if token else ''}")
        self.audit("stale_cleanup", "", desc)
        self.clear_state()
        self.out("STALE CLEANUP: " + desc)
        return desc

    # ---- audit + pf wrapper ----
    def audit(self, action, ip="", detail="", rc=""):
        new = not self.audit_path.exists()
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.audit_path, "a", newline="") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["time", "action", "ip", "detail", "returncode"])
            w.writerow([datetime.now().isoformat(timespec="seconds"), action, ip, detail, rc])
        if new:
            give_back(self.audit_path)

    def pf(self, action, args, ip="", stdin=None):
        assert_safe(args)
        rc, out = self.pfctl(args, stdin)
        self.audit(action, ip, "pfctl " + " ".join(args) + (f" | {out[:120]}" if out else ""), rc)
        return rc, out

    # ---- limits ----
    def refuse_reason(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "not an IP address"
        if a.version != 4:
            return "IPv6 not supported"
        if a not in ALLOWED_NET:
            return f"outside {ALLOWED_NET} (only the VM host-only network may be blocked)"
        if a in (ALLOWED_NET.network_address, ALLOWED_NET.broadcast_address):
            return "network / broadcast address"
        kind = self.protected.type_of(ip)
        if kind:
            return f"protected ({kind})"
        return None

    # ---- lifecycle ----
    def start(self):
        self.stale_cleanup()                       # leftovers of a killed run go first
        rc, info = self.pf("status", ["-s", "info"])
        if rc != 0:
            raise RuntimeError(f"cannot read pf status: {info}")
        self.was_enabled = bool(re.search(r"Status:\s*Enabled", info))
        # our anchor only applies if the MAIN ruleset (normally /etc/pf.conf) references com.apple/*;
        # we never load or edit the main ruleset ourselves, so stop here if it does not
        rc, main = self.pf("check_main", ["-s", "rules"])
        if rc != 0 or 'anchor "com.apple/*"' not in main:
            raise RuntimeError('main pf ruleset has no anchor "com.apple/*" - guardian rules would never be '
                               "evaluated; nothing changed (the main ruleset is not ours to load)")
        self.save_state()
        if not self.was_enabled:
            rc, out = self.pf("enable", ["-E"])
            m = re.search(r"Token\s*:\s*(\d+)", out)
            if rc != 0 or not m:
                raise RuntimeError(f"could not enable pf: {out}")
            self.token = m.group(1)
        self.save_state()                          # from here on, a killed run leaves a trace
        rc, out = self.pf("load_rules", ["-a", ANCHOR, "-f", "-"], stdin=RULES)
        rc2, shown = self.pf("check_rules", ["-a", ANCHOR, "-s", "rules"])
        if rc != 0 or rc2 != 0 or shown.count("block drop") != 2:
            self.cleanup()
            raise RuntimeError(f"could not load guardian rules: {out} / {shown}")
        self.started = True
        self.out(f"pf was {'enabled' if self.was_enabled else 'disabled (enabled now, token ' + self.token + ')'}; "
                 f"rules loaded into anchor {ANCHOR}")

    def block(self, ip, reason=""):
        why = self.refuse_reason(ip)
        if why:
            self.audit("refused", ip, why)
            self.out(f"REFUSED {ip}: {why}")
            return False
        answer = self.confirm(f"Block {ip} for {self.ttl_s} s in pf anchor {ANCHOR}? {reason} Type 'yes' to confirm: ")
        if str(answer).strip() != "yes":
            self.audit("not_confirmed", ip, f"answer {answer!r}")
            self.out(f"not blocked: {ip} (no 'yes')")
            return False
        rc, out = self.pf("add", ["-a", ANCHOR, "-t", TABLE, "-T", "add", ip], ip)
        if rc != 0:
            self.out(f"pfctl failed: {out}")
            return False
        with self.lock:
            self.blocked[ip] = self.clock() + self.ttl_s
        self.save_state()
        self.out(f"BLOCKED {ip} until {datetime.fromtimestamp(self.blocked[ip]):%H:%M:%S}")
        return True

    def unblock(self, ip, why="unblock"):
        with self.lock:
            self.blocked.pop(ip, None)
        self.pf(why, ["-a", ANCHOR, "-t", TABLE, "-T", "delete", ip], ip)
        self.save_state()
        self.out(f"{why.upper()}: {ip} removed")

    def reap(self):
        """Remove expired blocks; returns the IPs removed."""
        now = self.clock()
        with self.lock:
            due = [ip for ip, exp in self.blocked.items() if exp <= now]
        for ip in due:
            self.unblock(ip, "expire")
        return due

    def cleanup(self):
        """Remove ALL guardian entries and rules, restore pf's original state. Idempotent."""
        if self.cleaned:
            return
        self.cleaned = True
        self.blocked.clear()
        self.pf("cleanup_table", ["-a", ANCHOR, "-t", TABLE, "-T", "flush"])
        self.pf("cleanup_rules", ["-a", ANCHOR, "-F", "rules"])
        if self.token:
            self.pf("restore_pf", ["-X", self.token])
        self.clear_state()
        self.out(f"cleanup done: anchor {ANCHOR} emptied; pf back to "
                 f"{'enabled' if self.was_enabled else 'its earlier disabled state (token released)'}")


def assert_safe(args):
    """Every pfctl call must stay inside the guardian anchor (or be a read / enable token op)."""
    if args in (["-s", "info"], ["-s", "rules"], ["-E"]) or (len(args) == 2 and args[0] == "-X" and args[1].isdigit()):
        return
    if args[:2] != ["-a", ANCHOR]:
        raise PermissionError(f"refusing pfctl call outside anchor {ANCHOR}: {args}")
    if "all" in args or "/etc/pf.conf" in args or ("-f" in args and args[args.index("-f") + 1] != "-"):
        raise PermissionError(f"refusing unsafe pfctl call: {args}")


def run_enforce(ips, ttl_s, iface, bridge="bridge100"):
    from inference.live_detect import interface_addresses
    from risk.decide import read_protected
    protected = read_protected(iface)
    try:                                    # the Mac's own bridge address is protected too
        bridge_ip, bridge_net, _ = interface_addresses(bridge)
    except Exception:
        sys.exit(f"{bridge} has no IPv4 address - start the VM (host-only network) first; nothing changed")
    if bridge_net != ALLOWED_NET:
        sys.exit(f"{bridge} is {bridge_net}, expected {ALLOWED_NET}; nothing changed")
    protected.own.add(bridge_ip)
    protected.broadcast.add(str(bridge_net.broadcast_address))
    require_root()
    enf = Enforcer(protected, RootPfctl(), ttl_s)
    safe_print(f"ENFORCE MODE - only {ALLOWED_NET}; protected: own {sorted(protected.own)}, gateway "
               f"{sorted(protected.gateway)}, DNS {sorted(protected.dns)}. Emergency cleanup: {EMERGENCY}")

    def stop(signum, _frame):
        raise KeyboardInterrupt(signal.Signals(signum).name)

    install_signal_handlers(stop)
    try:
        enf.start()
        if not any([enf.block(ip, "(manual)") for ip in ips]):
            safe_print("nothing blocked")
            return
        safe_print("Ctrl+C unblocks everything now; otherwise blocks expire automatically.")
        while enf.blocked:
            time.sleep(1)
            enf.reap()
            left = {ip: int(exp - time.time()) for ip, exp in enf.blocked.items()}
            if left:
                safe_print(f"\r  blocked: " + ", ".join(f"{ip} ({s} s left)" for ip, s in left.items()) + "   ",
                           end="", flush=True)
        safe_print()
    except (KeyboardInterrupt, EOFError) as e:
        enf.audit("signal", "", f"stopped by {e.args[0] if e.args else 'Ctrl+C'}")
        safe_print(f"\n{e.args[0] if e.args else 'Ctrl+C'} - unblocking")
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):   # no second interrupt during cleanup
            signal.signal(sig, signal.SIG_IGN)
        try:
            enf.cleanup()
        except Exception as e:
            safe_print(f"CLEANUP FAILED ({e}). Run: {EMERGENCY}")


def require_root():
    if os.geteuid() != 0:
        sys.exit("enforce / cleanup must run as root so cleanup still works if the terminal closes:\n"
                 "  sudo venv/bin/python -m response.enforcer " + " ".join(sys.argv[1:]))


def run_cleanup():
    """Clear leftovers of a killed run (anchor entries, rules, state file, its pf token)."""
    require_root()
    enf = Enforcer(Protected(), RootPfctl())
    desc = enf.stale_cleanup()
    safe_print(desc or "nothing to clean: guardian anchor empty, no state file, audit consistent")


def show_status():
    for args in (["-s", "info"], ["-a", ANCHOR, "-s", "rules"], ["-a", ANCHOR, "-t", TABLE, "-T", "show"]):
        p = subprocess.run(["sudo", "pfctl", *args], capture_output=True, text=True)
        out = (p.stdout + p.stderr).strip()
        if args == ["-s", "info"]:
            out = "\n".join(out.splitlines()[:2])
        print(f"$ sudo pfctl {' '.join(args)}\n{out or '(empty)'}\n")


def _self_test():
    import tempfile
    from pathlib import Path

    class FakePf:
        def __init__(self, enabled, table=(), rules=""):
            self.enabled, self.calls, self.table, self.rules = enabled, [], set(table), rules
            self.main = 'scrub-anchor "com.apple/*" all fragment reassemble\nanchor "com.apple/*" all\n'
            self.released = []
            self.io = []                    # (args, stdin) of every call, for the plan() equality test

        def __call__(self, args, stdin=None):
            self.calls.append(args)
            self.io.append((list(args), stdin))
            if args == ["-s", "info"]:
                return 0, f"Status: {'Enabled' if self.enabled else 'Disabled'} for 0 days"
            if args == ["-s", "rules"]:
                return 0, self.main
            if args == ["-a", ANCHOR, "-s", "rules"]:
                return 0, "\n".join(l for l in self.rules.splitlines() if l.startswith("block"))
            if args == ["-E"]:
                self.enabled = True
                return 0, "pf enabled\nToken : 4242"
            if args[:1] == ["-X"]:
                self.released.append(args[1])
                self.enabled = False
                return 0, "pf disabled"
            if "-f" in args:
                self.rules = stdin
            elif "-T" in args:
                op = args[args.index("-T") + 1]
                if op == "show":
                    return 0, "\n".join(f"   {ip}" for ip in sorted(self.table))
                if op == "add":
                    self.table.add(args[-1])
                elif op == "delete":
                    self.table.discard(args[-1])
                elif op == "flush":
                    self.table.clear()
            elif "-F" in args:
                self.rules = ""
            return 0, ""

    prot = Protected(own={"192.168.128.1"}, gateway={"10.20.0.1"}, dns={"10.20.0.1"},
                     broadcast={"192.168.128.255", "255.255.255.255"})
    checks = {}
    tmp = Path(tempfile.mkdtemp())
    now = [1000.0]
    n = [0]

    def make(fake, answers=(), out=lambda *_: None, audit=None, state=None):
        n[0] += 1
        it = iter(answers)
        e = Enforcer(prot, fake, 600, confirm=lambda _q: next(it), clock=lambda: now[0],
                     audit_path=audit or tmp / f"audit{n[0]}.csv", out=out,
                     state_path=state or tmp / f"state{n[0]}.json")
        return e

    def rows(e):
        return list(csv.DictReader(open(e.audit_path))) if e.audit_path.exists() else []

    # ---- limits + normal lifecycle (pf disabled before) ----
    fake = FakePf(False)
    e = make(fake, ["yes"])
    refused = {ip: e.refuse_reason(ip) for ip in
               ["8.8.8.8", "10.20.0.1", "192.168.128.1", "192.168.128.255", "192.168.128.0",
                "224.0.0.251", "fe80::1", "not-an-ip", "192.168.129.2"]}
    checks["refused: outside 192.168.128.0/24, gateway, own IP, broadcast, network address, multicast, IPv6, junk"] = (
        all(refused.values()) and "outside" in refused["8.8.8.8"] and "outside" in refused["10.20.0.1"]
        and "protected (own IP)" in refused["192.168.128.1"] and e.refuse_reason("192.168.128.2") is None)
    e.start()
    reads = [["-a", ANCHOR, "-s", "rules"], ["-a", ANCHOR, "-t", TABLE, "-T", "show"]]
    checks["start: leftover check (2 anchor reads), status, main ruleset read, enable with token, rules loaded + "
           "verified only in com.apple/guardian; nothing stale on a clean start"] = (
        fake.calls[:7] == reads + [["-s", "info"], ["-s", "rules"], ["-E"], ["-a", ANCHOR, "-f", "-"],
                                   ["-a", ANCHOR, "-s", "rules"]] and e.token == "4242"
        and "block drop in quick from <guardian_block>" in fake.rules
        and "stale_cleanup" not in [r["action"] for r in rows(e)])
    checks["blocking a refused address -> no pfctl call"] = not e.block("10.20.0.1") and len(fake.calls) == 7
    ok_block = e.block("192.168.128.2")
    st = json.loads(e.state_path.read_text())
    checks["VM 192.168.128.2 + typed 'yes' -> in the guardian table; expiry 1600 written to the state file"] = (
        ok_block and fake.table == {"192.168.128.2"} and st["blocks"] == {"192.168.128.2": 1600}
        and st["token"] == "4242")
    now[0] = 1599
    early = e.reap()
    now[0] = 1600
    checks["expiry: kept at 599 s, removed at 600 s (reaper), state file updated"] = (
        early == [] and e.reap() == ["192.168.128.2"] and fake.table == set()
        and json.loads(e.state_path.read_text())["blocks"] == {})
    e.cleanup()
    e.cleanup()
    checks["cleanup: table + anchor rules flushed, token released, state file removed; idempotent"] = (
        fake.table == set() and fake.rules == "" and fake.released == ["4242"] and not fake.enabled
        and not e.state_path.exists())
    checks["every pfctl call is a read (-s info / -s rules), enable/release token, or scoped to -a com.apple/guardian"] = all(
        c in (["-s", "info"], ["-s", "rules"], ["-E"]) or c[0] == "-X" or c[:2] == ["-a", ANCHOR] for c in fake.calls)

    fake2 = FakePf(True)
    e2 = make(fake2, ["no", "YES please"])
    e2.start()
    checks["answer other than exactly 'yes' -> not blocked"] = (
        not e2.block("192.168.128.2") and not e2.block("192.168.128.2") and fake2.table == set())
    e2.cleanup()
    checks["pf enabled before -> no -E / -X (state untouched)"] = (
        ["-E"] not in fake2.calls and not fake2.released and fake2.enabled)

    fake3 = FakePf(False)
    fake3.main = ""
    e3 = make(fake3)
    try:
        e3.start()
        checks["main ruleset without com.apple/* anchor -> abort, nothing changed"] = False
    except RuntimeError:
        checks["main ruleset without com.apple/* anchor -> abort, nothing changed"] = (
            not fake3.enabled and fake3.table == set() and fake3.rules == "")

    # ---- stale cleanup (a run killed without cleanup, e.g. terminal closed before SIGHUP handling) ----
    fake4 = FakePf(True, table={"192.168.128.2"}, rules=RULES)
    state4 = tmp / "dead_state.json"
    state4.write_text(json.dumps({"pid": 1, "token": None, "blocks": {"192.168.128.2": now[0] - 100}}))
    e4 = make(fake4, ["no"], state=state4)
    e4.start()
    r4 = [r for r in rows(e4) if r["action"] == "stale_cleanup"]
    checks["leftover entry + rules + state file -> stale_cleanup first (logged, 'expired 100 s ago'), then a "
           "normal start"] = (
        fake4.calls[2:4] == [["-a", ANCHOR, "-t", TABLE, "-T", "flush"], ["-a", ANCHOR, "-F", "rules"]]
        and fake4.table == set() and any("192.168.128.2 (expired 100 s ago" in r["detail"] for r in r4)
        and "block drop in" in fake4.rules and e4.started)
    e4.cleanup()

    fake5 = FakePf(True, table={"192.168.128.2"}, rules=RULES)
    state5 = tmp / "dead_state5.json"
    state5.write_text(json.dumps({"pid": 1, "token": "777", "blocks": {"192.168.128.2": now[0] + 300}}))
    e5 = make(fake5, state=state5)
    desc = e5.stale_cleanup()
    checks["leftover from a run that had enabled pf -> its token 777 released; 'owner gone' noted"] = (
        fake5.released == ["777"] and "300 s left, owner gone" in desc and not state5.exists())

    audit6 = tmp / "audit_dead.csv"
    with open(audit6, "w", newline="") as f:
        csv.writer(f).writerows([["time", "action", "ip", "detail", "returncode"],
                                 ["t", "load_rules", "", "", "0"], ["t", "add", "192.168.128.2", "", "0"]])
    e6 = make(FakePf(True), audit=audit6)
    desc6 = e6.stale_cleanup()
    checks["audit 'add' with no later cleanup (anchor already empty) -> stale_cleanup logged"] = (
        desc6 is not None and "unmatched audit add 192.168.128.2" in desc6
        and rows(e6)[-1]["action"] == "stale_cleanup")
    checks["after stale_cleanup the audit is consistent -> the next start finds nothing"] = (
        make(FakePf(True), audit=audit6).stale_cleanup() is None)

    # ---- signals + closed terminal ----
    seen = []
    old = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    handler = lambda signum, _f: seen.append(signum)
    install_signal_handlers(handler)
    checks["SIGINT, SIGTERM and SIGHUP all go to the cleanup handler"] = all(
        signal.getsignal(sig) is handler for sig in old)
    for sig, h in old.items():
        signal.signal(sig, h)

    def broken(_msg):
        raise BrokenPipeError("terminal closed")
    fake7 = FakePf(True)
    e7 = make(fake7, ["yes"], out=broken)
    e7.start()
    e7.block("192.168.128.2")
    e7.cleanup()
    checks["terminal gone (output raises BrokenPipeError) -> block + cleanup still complete"] = (
        fake7.table == set() and fake7.rules == "" and not e7.state_path.exists())

    unsafe = [["-F", "all"], ["-f", "/etc/pf.conf"], ["-a", ANCHOR, "-F", "all"], ["-t", TABLE, "-T", "add", "1.2.3.4"],
              ["-a", "com.apple", "-F", "rules"], ["-a", ANCHOR, "-f", "/tmp/x.conf"]]
    blocked_all = True
    for args in unsafe:
        try:
            assert_safe(args)
            blocked_all = False
        except PermissionError:
            pass
    checks["unsafe calls refused (main -F, pf.conf reload, -F all, unscoped table, other anchor, file load)"] = blocked_all
    acts = [r["action"] for r in rows(e)]
    checks[f"audit log of the normal run: {len(acts)} rows incl. add, expire, cleanup, restore_pf"] = all(
        a in acts for a in ("status", "enable", "load_rules", "refused", "add", "expire", "cleanup_table",
                            "cleanup_rules", "restore_pf"))
    src = open(Path(__file__).with_name("blocker.py")).read()
    checks["dry-run blocker module has no command execution"] = (
        "import subprocess" not in src and "subprocess.run" not in src and "os.system" not in src)
    # ---- dry-run text == the commands this enforcer really runs (pf disabled before / already enabled) ----
    from response.blocker import propose
    for enabled in (False, True):
        fk = FakePf(enabled)
        en = make(fk, ["yes"])
        en.start()
        en.block("192.168.128.2")
        now[0] += en.ttl_s + 1
        en.reap()
        en.cleanup()
        want = [c for step, calls in plan("192.168.128.2", en.ttl_s) for c in calls
                if enabled is False or step.split(":")[0] not in ("ONLY if pf was disabled",
                                                                  "ONLY if pf was disabled before")]
        want = [(["-X", "4242"], None) if a == ["-X", "<token>"] else (a, st) for a, st in want]
        shown = commands_in(propose("192.168.128.2", prot, "2026-10-29T22:24:18", 1, en.ttl_s)["rule"])
        shown = [(["-X", "4242"], None) if a == ["-X", "<token>"] else (a, st) for a, st in shown]
        label = "already enabled" if enabled else "disabled before"
        checks[f"pf {label}: enforcer's real pfctl calls (start, block, expiry, cleanup) == plan() "
               f"({len(want)} calls, rules on stdin included)"] = fk.io == want
        if not enabled:
            checks["dashboard dry-run text == enforcer command list (anchor com.apple/guardian, table, "
                   f"TTL {en.ttl_s} s from config.yaml, emergency cleanup)"] = (
                shown == want and f"--ttl {en.ttl_s}" in propose("192.168.128.2", prot, "2026-10-29T22:24:18")["rule"]
                and EMERGENCY in propose("192.168.128.2", prot, "2026-10-29T22:24:18")["rule"]
                and DEFAULT_TTL_S == _config_ttl())
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--enforce", action="store_true", help="really block (sudo, typed 'yes')")
    ap.add_argument("--ip", action="append", default=[], help="address to block (repeatable)")
    ap.add_argument("--ttl", type=int, default=DEFAULT_TTL_S, help="seconds until the block expires")
    ap.add_argument("--iface", default="en0", help="interface whose protected list (gateway, DNS) is read")
    ap.add_argument("--bridge", default="bridge100", help="VM host-only bridge (its own IP is protected)")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--cleanup", action="store_true", help="clear leftovers of a killed run (root)")
    a = ap.parse_args()
    if a.status:
        show_status()
    elif a.cleanup:
        run_cleanup()
    elif a.enforce:
        if not a.ip:
            sys.exit("--enforce needs --ip")
        if not 1 <= a.ttl <= 3600:
            sys.exit("--ttl must be 1..3600 s")
        run_enforce(a.ip, a.ttl, a.iface, a.bridge)
    else:
        _self_test()
