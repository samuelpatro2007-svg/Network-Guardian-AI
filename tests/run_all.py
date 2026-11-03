"""
Phase 18 - run every self-test and print one PASS/FAIL table.

PASS = exit code 0 and "[SUCCESS]" in the output. Each test runs as its own
`python -m` process from the project root.

SKIP = the test needs data that is not in the public repository: the author's private live captures
(data/live/, they hold real network endpoints) or the derived CIC-IDS2017 dataset (data/processed/,
rebuilt from the dataset with the pipeline in the README). A skipped test is never counted as a pass.

Usage:  python -m tests.run_all
"""

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE = "private live captures (data/live/)"
PROCESSED = "derived CIC-IDS2017 data (data/processed/)"
NEEDS = {LIVE: [ROOT / "data/live/known_answers.json", ROOT / "data/live/live_20261027_161038.csv"],
         PROCESSED: [ROOT / "data/processed/cicids2017_clean.csv"]}
TESTS = [
    ("packet parser", ["inference.packet_parser"]),
    ("flow features (53, hand-verified)", ["inference.flow_features"]),
    ("flow table (incl. 11.1/11.1b)", ["inference.flow_table"]),
    ("preprocess", ["inference.preprocess"]),
    ("scorer (models + Step 6 sample)", ["inference.scorer"], PROCESSED),
    ("incidents (R-I, I-1..I-7)", ["risk.incidents"], LIVE),
    ("decision engine (E-1, E-2)", ["risk.decide"], LIVE),
    ("scan accounting (every probe)", ["risk.account_scan", "--selftest"], LIVE),
    ("pipeline replay (W-1)", ["risk.pipeline"], LIVE),
    ("live state replay (final state == incidents)", ["risk.livestate"], LIVE),
    ("config.yaml", ["guardian_config"]),
    ("one-command launcher (dashboard start/stop)", ["guardian", "--selftest"]),
    ("event database", ["db.store", "--test"], LIVE),
    ("REST API + dashboard", ["api.app", "--test"], LIVE),
    ("blocker (dry run)", ["response.blocker"], LIVE),
    ("enforcer limits (fake pfctl, no sudo)", ["response.enforcer"]),
    ("explanations: benign distance", ["explain.benign_distance"], LIVE),
    ("explanations: model contribution (additivity)", ["explain.tree_contrib"], LIVE),
    ("dashboard in headless Chrome (all runs, both themes)", ["tests.check_dashboard"], LIVE),
    ("live dashboard, interactive (CDP, real time)", ["tests.check_live_ui"], LIVE),
    ("capture failure is loud (real lo0 capture)", ["tests.check_capture_failure"]),
    ("performance (>= 5,000 flows/s, batch 1,000 < 1 s)", ["tests.performance"]),
]

if __name__ == "__main__":
    results = []
    for name, args, *need in TESTS:
        missing = [n for n in need if not all(f.exists() for f in NEEDS[n])]
        if missing:
            results.append((name, " ".join(args), "SKIP", 0.0, missing[0]))
            continue
        t0 = time.time()
        p = subprocess.run([sys.executable, "-m", *args], cwd=ROOT, capture_output=True, text=True)
        ok = p.returncode == 0 and "[SUCCESS]" in p.stdout
        results.append((name, " ".join(args), "PASS" if ok else "FAIL", time.time() - t0, ""))
        if not ok:
            print(f"--- {name} output (last lines) ---\n" + "\n".join((p.stdout + p.stderr).splitlines()[-15:]))
    print(f"\n{'Test':<54}{'Module':<32}{'Result':<8}{'Time':>7}")
    for name, mod, res, dt, why in results:
        print(f"{name:<54}{mod:<32}{res:<8}{dt:>6.1f}s" + (f"  needs {why}" if why else ""))
    n = {r: sum(x[2] == r for x in results) for r in ("PASS", "FAIL", "SKIP")}
    print(f"\n{n['PASS']} / {len(results)} PASS" + (f", {n['FAIL']} FAIL" if n["FAIL"] else "")
          + (f", {n['SKIP']} SKIP (data not in the public repository; see the docstring)" if n["SKIP"] else ""))
    sys.exit(1 if n["FAIL"] else 0)
