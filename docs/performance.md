# Performance test (Phase 19)

Run 2026-10-31 13:12, arm64 Darwin 25.0.0, Python 3.13.9, single process, detector/classifier n_jobs=1 (as live).

Path timed per batch: compute_features -> Preprocessor -> detector RF -> classifier RF (flagged flows) -> incident tracker -> decision engine (exactly what live_detect does each 1 s batch; capture and CSV writing excluded). Synthetic mix, seed 42: 40% scan probes (2 packets), 40% HTTP-like (8 packets), 20% UDP request/reply.

Targets set before running: >= 5,000 flows/s at batch 1,000; every batch of 1,000 < 1 s.

| batch size | flows | flows/s | slowest batch | median batch | scorer share | alerts | incidents | peak memory |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,994 | 262 | 27.5 ms | 3.11 ms | 69% | 805 | 1 | 307 MB |
| 100 | 9,871 | 10,749 | 14.0 ms | 9.05 ms | 78% | 3,798 | 1 | 318 MB |
| 1,000 | 9,871 | 23,030 | 44.2 ms | 42.73 ms | 84% | 3,798 | 1 | 328 MB |
| 10,000 | 18,725 | 26,530 | 385.5 ms | 352.90 ms | 85% | 7,128 | 1 | 407 MB |

Results vs targets:

- PASS: >= 5,000 flows/s at batch 1,000 (got 23,030)
- PASS: every batch of 1,000 < 1 s (slowest 44 ms)

Peak memory = process max RSS (models + data), cumulative over the run. Live context: the busiest real runs scored up to ~1,000 flows in one batch (slowest live batch 113.8 ms).
