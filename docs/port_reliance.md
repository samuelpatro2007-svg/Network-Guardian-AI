# destination_port reliance (permutation test, Phase 16)

Rule set before running: shuffle `destination_port` across validation rows (5 seeds), re-score with the deployed detector at threshold 0.3; **relies heavily if missed attacks rise by > 50%** (mean of seeds).

Validation rows: 199,741 (34,002 attacks). Caveat: the deployed RF was trained on fit + validation, so these rows are in-sample (optimistic baseline). Test set untouched.

| | missed attacks | false alarms |
|---|---:|---:|
| baseline | 6 | 81 |
| seed 0 | 292 | 3302 |
| seed 1 | 334 | 3341 |
| seed 2 | 320 | 3359 |
| seed 3 | 316 | 3277 |
| seed 4 | 299 | 3294 |
| **mean of 5 seeds** | **312.2** | **3314.6** |

Missed-attack change: 6 -> 312.2 (+5103%). False-alarm change: 81 -> 3314.6 (+3992%).

**Reading: the detector RELIES HEAVILY on destination_port** (threshold for 'heavily': +50% missed).

Missed attacks by family (baseline -> mean of seeds):

| family | baseline | shuffled (mean) |
|---|---:|---:|
| Bot | 5 | 15.4 |
| Brute Force | 0 | 12.6 |
| DDoS | 1 | 17.8 |
| DoS | 0 | 262.8 |
| Infiltration | 0 | 0.0 |
| PortScan | 0 | 0.0 |
| Web Attack | 0 | 3.6 |

## 2b. Permutation with the fit-only RF (held-out validation)

Same rule as above (relies heavily if missed attacks rise > 50%, mean of 5 seeds). The fit-RF was trained on the fit part only, so validation is held out. Sanity: baseline 29 missed / 124 false alarms (reproduces Phase 9's 29 / 124).

| | missed attacks | false alarms |
|---|---:|---:|
| fit-RF baseline | 29 | 124 |
| seed 0 | 401 | 3678 |
| seed 1 | 386 | 3721 |
| seed 2 | 406 | 3731 |
| seed 3 | 380 | 3666 |
| seed 4 | 387 | 3780 |
| **mean of 5 seeds** | **392.0** (+1252%) | **3715.2** (+2896%) |

**Reading: the fit-RF RELIES HEAVILY on destination_port.**

## 2c. Ablation: RF retrained WITHOUT destination_port (fit part, 52 features)

Rule set before running: port can be removed iff missed attacks rise <= 20% AND false alarms rise <= 20% vs the fit-RF baseline (threshold 0.3, validation). Report only - the deployed model is unchanged.

| | missed attacks | false alarms |
|---|---:|---:|
| fit-RF (53 features) | 29 | 124 |
| fit-RF without destination_port (52) | 53 (+83%) | 181 (+46%) |

**Reading: PORT IS NEEDED BY THIS MODEL.**

Missed attacks by family:

| family | fit-RF | port shuffled (mean) | without port |
|---|---:|---:|---:|
| Bot | 18 | 31.6 | 19 |
| Brute Force | 0 | 15.2 | 5 |
| DDoS | 3 | 144.0 | 4 |
| DoS | 6 | 195.6 | 21 |
| Infiltration | 1 | 1.0 | 1 |
| PortScan | 0 | 0.0 | 0 |
| Web Attack | 1 | 4.6 | 3 |

Note: shuffling breaks the port's link to the other features (unrealistic flows); the ablation instead lets the forest re-learn without the port, so it measures whether the port is NEEDED, not just USED.
