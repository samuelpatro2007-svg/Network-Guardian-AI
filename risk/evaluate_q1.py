"""
Phase 10 step 10.2 - does the AE score add anything beyond lowering the RF threshold?

For each RF (fit-RF -> M1, no-Infiltration RF -> M2):
  pool  = benign CALIB rows the RF does not flag at 0.3; target k = 0.035% of pool
  C0    = RF >= t_low; t_low gives the SMALLEST calib count >= k (RF ties)
  C2    = RF >= 0.3 OR (0.1 <= RF < 0.3 AND AE >= t_ae); t_ae gives k calib rows
  eval  = extra false alarms on the benign EVAL half (budget 41 for C2)
M1: the fit-RF's 29 val misses; M2: all 29 Infiltration rows (no-Infiltration RF).
Keep C2 if it catches >= 5 more than C0 on M1 or M2 and net gain >= 0 on the other.
R4 (acceptance only, deployed RF + C2 thresholds from the fit-RF): <= 11 of 1,124.
Test set untouched.
"""

import numpy as np
import pandas as pd

from models.train_detection import DETECTION_THRESHOLD
from risk.prepare_scores import RUN3_PATH, SCORES_PATH

CALIB_TARGET = 0.00035
BUDGET_ROWS = 41
BAND_LOW = 0.1
GAIN = 5
R4_MAX = 11


def calibrate(r, ae, calib_pool):
    """Return (t_low for C0, t_ae for C2, k, C0 calib count, C2 calib count)."""
    k = round(CALIB_TARGET * calib_pool.sum())
    vals = np.sort(np.unique(r[calib_pool]))[::-1]
    counts = np.array([(r[calib_pool] >= v).sum() for v in vals])
    t_low = vals[np.argmax(counts >= k)]                      # smallest count >= k
    band = calib_pool & (r >= BAND_LOW)
    band_ae = np.sort(ae[band])[::-1]
    t_ae = band_ae[k - 1] if len(band_ae) >= k else -np.inf
    return t_low, t_ae, k, int((r[calib_pool] >= t_low).sum()), int((band & (ae >= t_ae)).sum())


def rules(r, ae, t_low, t_ae):
    base = r >= DETECTION_THRESHOLD
    c0 = r >= t_low
    c2 = base | ((r >= BAND_LOW) & (ae >= t_ae))
    return base, c0, c2


def compare(name, target, c0, c2, fam):
    a, b = int((target & c0).sum()), int((target & c2).sum())
    only2, only0 = int((target & c2 & ~c0).sum()), int((target & c0 & ~c2).sum())
    print(f"  {name}: {target.sum()} rows   C0 catches {a}   C2 catches {b}   "
          f"gain {b - a:+d}   (C2 only {only2}, C0 only {only0})")
    for f in pd.Series(fam[target]).value_counts().index:
        m = target & (fam == f)
        print(f"      {f:<13}{m.sum():>3} rows   C0 {int((m & c0).sum()):>3}   C2 {int((m & c2).sum()):>3}")
    return b - a


if __name__ == "__main__":
    s = pd.read_parquet(SCORES_PATH)
    fam, ae = s.family.to_numpy(), s.ae_score.to_numpy()
    benign_half, part, att = s.benign_half.to_numpy(), s.part.to_numpy(), s.is_attack.to_numpy() == 1
    checks, gains, cal, budget_ok = {}, {}, {}, []

    for label, col in (("M1 (fit-RF)", "fit_rf_proba"), ("M2 (no-Infiltration RF)", "noinf_rf_proba")):
        r = s[col].to_numpy()
        pool = (benign_half == "calib") & (r < DETECTION_THRESHOLD)
        t_low, t_ae, k, n0, n2 = calibrate(r, ae, pool)
        cal[label] = (t_low, t_ae)
        base, c0, c2 = rules(r, ae, t_low, t_ae)
        ev = (benign_half == "eval") & ~base
        e0, e2 = int((ev & c0).sum()), int((ev & c2).sum())
        print(f"\n{label}")
        print(f"  calib: target {k}   C0 t_low {t_low:.4f} -> {n0}   C2 t_ae {t_ae:.4f} -> {n2}")
        print(f"  eval extra false alarms: C0 {e0}   C2 {e2}   (C2 budget {BUDGET_ROWS})")
        checks[f"{label}: C2 eval extra <= {BUDGET_ROWS}"] = e2 <= BUDGET_ROWS
        budget_ok.append(e2 <= BUDGET_ROWS)
        if col == "fit_rf_proba":
            target = (part == "val") & att & ~base
            checks["M1: 29 misses, 23 of them with RF >= 0.1 (as 9a.1 sweep)"] = (
                target.sum() == 29 and (target & (r >= BAND_LOW)).sum() == 23)
        else:
            target = fam == "Infiltration"
        gains[label] = compare(label.split()[0], target, c0, c2, fam)

    g1, g2 = gains["M1 (fit-RF)"], gains["M2 (no-Infiltration RF)"]
    keep = all(budget_ok) and ((g1 >= GAIN and g2 >= 0) or (g2 >= GAIN and g1 >= 0))
    print(f"\nDecision: gain M1 {g1:+d}, M2 {g2:+d} -> C2 {'KEPT' if keep else 'NOT KEPT'}")
    if keep and g1 >= GAIN and g2 < GAIN:
        print("  NOTE: passes only on M1 - the report must say the 0.1 band was informed by those misses.")

    run3 = pd.read_parquet(RUN3_PATH)
    t_low, t_ae = cal["M1 (fit-RF)"]
    p, a = run3.p_deployed.to_numpy(), run3.ae_score.to_numpy()
    extra = int(((p < DETECTION_THRESHOLD) & (p >= BAND_LOW) & (a >= t_ae)).sum())
    print(f"\nR4 (acceptance only{'' if keep else ', info - C2 not kept'}): C2 extra flags on run 3 own "
          f"flows {extra} / {len(run3):,} (limit {R4_MAX}) -> {'PASS' if extra <= R4_MAX else 'FAIL'}")

    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
