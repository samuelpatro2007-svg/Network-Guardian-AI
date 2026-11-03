"""
Phase 19 - performance test: synthetic flows through the full scoring path
(compute_features -> Preprocessor -> detector -> classifier) + the incident /
decision pipeline, exactly as live_detect runs them per batch.

Targets (set BEFORE running, by Samuel): >= 5,000 flows/s at batch size 1,000,
and every batch of 1,000 takes < 1 s (scorer + pipeline). Batch sizes 1, 100,
1,000 and 10,000 are measured; peak memory = process max RSS. Results are
written to docs/performance.md.

Synthetic mix (fixed seed): 40% scan probes from one remote (SYN -> RST, 2
packets), 40% HTTP-like TCP flows (8 packets), 20% UDP request/reply (2 packets).

Usage:  python -m tests.performance
"""

import platform
import resource
import time
from datetime import datetime

import numpy as np

from data_processing.data_loader import PROJECT_ROOT
from inference.flow_table import FlowTable
from inference.packet_parser import ParsedPacket
from inference.scorer import FlowScorer
from risk.decide import Protected
from risk.pipeline import IncidentPipeline

MY_IP, SCANNER = "192.168.128.1", "192.168.128.2"
TARGET_RATE, TARGET_BATCH_S = 5_000, 1.0
OUT = PROJECT_ROOT / "docs" / "performance.md"
PLAN = [(1, 2_000), (100, 10_000), (1_000, 10_000), (10_000, 20_000)]   # (batch size, flows)


def make_flows(n, seed=42):
    rng = np.random.default_rng(seed)
    table, t0 = FlowTable(), 1_800_000_000.0
    pk = lambda t, s, d, sp, dp, proto, pay, hdr, fl, w: ParsedPacket(s, d, sp, dp, proto, t, pay, hdr, fl, w)
    for i in range(n):
        t = t0 + i * 0.001
        kind = rng.random()
        if kind < 0.4:                                   # scan probe
            port = int(rng.integers(1, 65535))
            table.add(pk(t, SCANNER, MY_IP, 40000, port, "TCP", 2, 24, "S", 1024))
            table.add(pk(t + 3e-5, MY_IP, SCANNER, port, 40000, "TCP", 6, 20, "RA", 0))
        elif kind < 0.8:                                 # HTTP-like
            c, sp = f"10.1.{i % 250}.{i % 200 + 2}", 50000 + i % 15000
            for dt, frm, to, pay, fl in [(0, 0, 1, 0, "S"), (.01, 1, 0, 0, "SA"), (.011, 0, 1, 0, "A"),
                                         (.012, 0, 1, 300, "PA"), (.05, 1, 0, 1460, "A"), (.051, 1, 0, 1460, "A"),
                                         (.052, 1, 0, 800, "PA"), (.053, 0, 1, 0, "A")]:
                ends = [(MY_IP, sp), (c, 80)]
                table.add(pk(t + dt, ends[frm][0], ends[to][0], ends[frm][1], ends[to][1], "TCP", pay, 32, fl, 502))
        else:                                            # UDP request / reply
            srv, sp = f"10.2.{i % 250}.{i % 100 + 2}", 40000 + i % 20000
            table.add(pk(t, MY_IP, srv, sp, 53, "UDP", 40, 8, "", -1))
            table.add(pk(t + 0.002, srv, MY_IP, 53, sp, "UDP", 120, 8, "", -1))
    return table.flush()


def rows_for(results):
    """The row dicts live_detect passes to the pipeline (meta part)."""
    return [{"end_time": datetime.fromtimestamp(r.flow.packets[-1].timestamp).isoformat(),
             "src": r.flow.src, "sport": r.flow.sport, "dst": r.flow.dst, "dport": r.flow.dport,
             "protocol": r.flow.protocol, "first_flags": r.flow.packets[0].flags,
             "p_attack": r.p_attack, "tier": r.tier, "family": r.family} for r in results]


def peak_mb():
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss / 2**20 if platform.system() == "Darwin" else rss / 2**10      # bytes on macOS, KB on Linux


if __name__ == "__main__":
    scorer = FlowScorer()
    print(f"models loaded; peak memory so far {peak_mb():.0f} MB")
    results = []
    for size, n in PLAN:
        flows = make_flows(n)
        pipe = IncidentPipeline(MY_IP, "192.168.128.0/24", Protected(own={MY_IP}))
        scorer.score_flows(flows[:min(size, 50)])                      # warm-up (not timed)
        times, t_score, t_pipe, alerts = [], 0.0, 0.0, 0
        for i in range(0, len(flows), size):
            batch = flows[i:i + size]
            a = time.perf_counter()
            res, _ = scorer.score_flows(batch)
            b = time.perf_counter()
            pipe.step(rows_for(res), datetime.now())
            c = time.perf_counter()
            times.append(c - a); t_score += b - a; t_pipe += c - b
            alerts += sum(r.tier != "none" for r in res)
        total = sum(times)
        results.append({"size": size, "flows": len(flows), "rate": len(flows) / total,
                        "slowest": max(times), "median": float(np.median(times)), "score_share": t_score / total,
                        "alerts": alerts, "incidents": len(pipe.tracker.incidents()), "peak": peak_mb()})
        r = results[-1]
        print(f"batch {size:>6,}: {r['flows']:,} flows, {r['rate']:,.0f} flows/s, slowest batch {r['slowest'] * 1000:.1f} ms, "
              f"median {r['median'] * 1000:.2f} ms, scorer {100 * r['score_share']:.0f}% of time, "
              f"alerts {alerts:,}, incidents {r['incidents']}, peak memory {r['peak']:.0f} MB")

    k = next(r for r in results if r["size"] == 1_000)
    checks = {f">= {TARGET_RATE:,} flows/s at batch 1,000 (got {k['rate']:,.0f})": k["rate"] >= TARGET_RATE,
              f"every batch of 1,000 < {TARGET_BATCH_S:.0f} s (slowest {k['slowest'] * 1000:.0f} ms)":
                  k["slowest"] < TARGET_BATCH_S}
    lines = ["# Performance test (Phase 19)", "",
             f"Run {datetime.now():%Y-%m-%d %H:%M}, {platform.machine()} {platform.system()} {platform.release()}, "
             f"Python {platform.python_version()}, single process, detector/classifier n_jobs=1 (as live).", "",
             "Path timed per batch: compute_features -> Preprocessor -> detector RF -> classifier RF (flagged "
             "flows) -> incident tracker -> decision engine (exactly what live_detect does each 1 s batch; "
             "capture and CSV writing excluded). Synthetic mix, seed 42: 40% scan probes (2 packets), 40% "
             "HTTP-like (8 packets), 20% UDP request/reply.", "",
             "Targets set before running: >= 5,000 flows/s at batch 1,000; every batch of 1,000 < 1 s.", "",
             "| batch size | flows | flows/s | slowest batch | median batch | scorer share | alerts | incidents | peak memory |",
             "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
             *[f"| {r['size']:,} | {r['flows']:,} | {r['rate']:,.0f} | {r['slowest'] * 1000:.1f} ms | "
               f"{r['median'] * 1000:.2f} ms | {100 * r['score_share']:.0f}% | {r['alerts']:,} | {r['incidents']} | "
               f"{r['peak']:.0f} MB |" for r in results], "",
             "Results vs targets:", "", *[f"- {'PASS' if ok else 'FAIL'}: {k_}" for k_, ok in checks.items()], "",
             "Peak memory = process max RSS (models + data), cumulative over the run. Live context: the busiest "
             "real runs scored up to ~1,000 flows in one batch (slowest live batch 113.8 ms)."]
    OUT.write_text("\n".join(lines) + "\n")
    for k_, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {k_}")
    print(f"written {OUT.relative_to(PROJECT_ROOT)}")
    print("\n[SUCCESS] All checks passed." if all(checks.values()) else "\n[ERROR] Some checks failed.")
