"""
Phase 12 - SAFE prototype: RECOMMEND_BLOCK -> proposed macOS pf rule. DRY-RUN ONLY.

Nothing here is ever executed: propose() returns the commands as text and
log_proposals() appends them to data/live/blocks_<stamp>.csv. Applying them
needs a human, sudo, and a pf anchor - deliberately out of scope (SYN-scan
sources are spoofable, so blocks must be confirmed and must expire).

Proposal = add the remote to a pf table that one anchor rule blocks, with an
expiry: pfctl -t guardian_block -T expire <ttl> removes entries older than ttl.
Protected remotes (own IP, gateway, DNS, broadcast, multicast, loopback,
link-local) are REFUSED.

Usage:  python -m response.blocker            self-test
        python -m response.blocker <stamp>    proposals for a run (printed + logged)
        python -m response.blocker --enforce --ip 192.168.128.2   ENFORCED (see response/enforcer.py)
"""

import csv
import ipaddress
import json
import sys

import pandas as pd

from risk.decide import Protected
from risk.pipeline import LIVE_DIR

from response.enforcer import DEFAULT_TTL_S, TABLE, plan_text   # pure functions: nothing is executed here

TTL_S = DEFAULT_TTL_S                         # ONE value: config.yaml response.block_ttl_s (enforcer uses it too)
DRY_RUN = True                                # never changed in this prototype


def protected_from_runinfo(info):
    return Protected(own={info["own_ip"]}, gateway=set(info["gateway"]), dns=set(info["dns"]),
                     broadcast=set(info["broadcast"]))


def propose(remote, protected, decided_at, incident_id=None, ttl_s=TTL_S):
    """-> dict with status 'proposed' (+ rule text, expiry) or 'refused' (+ reason)."""
    base = {"remote": remote, "incident_id": incident_id, "decided_at": str(decided_at),
            "dry_run": DRY_RUN}
    try:
        ip = ipaddress.ip_address(remote)
    except ValueError:
        return base | {"status": "refused", "reason": "not an IP address"}
    if ip.version != 4:
        return base | {"status": "refused", "reason": "IPv6 not supported"}
    kind = protected.type_of(remote)
    if kind:
        return base | {"status": "refused", "reason": f"protected ({kind})"}
    expires = pd.Timestamp(decided_at) + pd.Timedelta(seconds=ttl_s)
    rule = plan_text(remote, ttl_s)        # exactly what response/enforcer.py would run
    return base | {"status": "proposed", "rule": rule, "expires_at": expires.isoformat(),
                   "reason": f"RECOMMEND_BLOCK; expires after {ttl_s} s; NOT executed (dry run)"}


def proposals_for_run(stamp, live_dir=LIVE_DIR):
    info = json.loads((live_dir / f"runinfo_{stamp}.json").read_text())
    prot = protected_from_runinfo(info)
    path = live_dir / f"decisions_{stamp}.csv"
    if not path.exists() or path.stat().st_size == 0:
        return []
    dec = pd.read_csv(path)
    rb = dec[dec.action == "RECOMMEND_BLOCK"].drop_duplicates("incident_id")
    return [propose(r.remote, prot, r.decided_at, int(r.incident_id)) for r in rb.itertuples()]


def log_proposals(stamp, props):
    path = LIVE_DIR / f"blocks_{stamp}.csv"
    cols = ["remote", "incident_id", "decided_at", "status", "reason", "expires_at", "dry_run", "rule"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(props)
    return path


def _self_test():
    prot = Protected(own={"192.168.128.1"}, gateway={"172.20.10.1"}, dns={"172.20.10.1"},
                     broadcast={"192.168.128.255", "255.255.255.255"})
    t = "2026-10-27T16:16:18"
    vm = propose("192.168.128.2", prot, t, 1)
    checks = {
        f"VM 192.168.128.2 -> proposed, enforcer commands in anchor com.apple/guardian, expires +{TTL_S} s":
            vm["status"] == "proposed" and "-a com.apple/guardian -t guardian_block -T add 192.168.128.2" in vm["rule"]
            and vm["expires_at"] == (pd.Timestamp(t) + pd.Timedelta(seconds=TTL_S)).isoformat(),
        "dry run flag set; nothing executed (no subprocess in this module)":
            vm["dry_run"] and "subprocess" not in open(__file__).read().split("def _self_test")[0],
    }
    for ip, kind in [("172.20.10.1", "gateway"), ("192.168.128.1", "own IP"),
                     ("192.168.128.255", "broadcast"), ("224.0.0.251", "multicast"),
                     ("127.0.0.1", "loopback"), ("169.254.1.1", "link-local")]:
        r = propose(ip, prot, t)
        checks[f"{ip} -> refused ({kind})"] = r["status"] == "refused" and kind in r["reason"]
    checks["IPv6 -> refused"] = propose("fe80::1", prot, t)["status"] == "refused"
    props = proposals_for_run("20261027_161038")
    checks["W-3 run -> exactly 1 proposal, for 192.168.128.2"] = (
        [(p["remote"], p["status"]) for p in props] == [("192.168.128.2", "proposed")])
    for k, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")


if __name__ == "__main__":
    if "--enforce" in sys.argv or "--status" in sys.argv:      # enforced mode lives in response/enforcer.py
        import runpy
        runpy.run_module("response.enforcer", run_name="__main__")
    elif len(sys.argv) > 1:
        props = proposals_for_run(sys.argv[1])
        for p in props:
            print(f"[DRY RUN] {p['status'].upper()} {p['remote']}: {p['reason']}")
            if p["status"] == "proposed":
                print("  " + p["rule"].replace("\n", "\n  "))
        print(f"logged -> {log_proposals(sys.argv[1], props).name}")
    else:
        _self_test()
