# Detection results on public datasets

What Protego CPS detects, and what it misses, on public cyber-physical datasets. Every figure here is reproduced by one command on data the command downloads and checks against pinned SHA-256 values. The full record (every setting, the method, the experiments that were not adopted) is in [EVALUATION.md](EVALUATION.md) under "Evaluation on public datasets"; this page is its summary and holds no figure that is not there.

## Summary

The recommended configuration, `plant_dynamics` (one model over every tag, each tag judged by what the other tags imply now and 1, 5 and 30 records earlier) at `DETECTOR_CONTAMINATION=0.00003`:

| Dataset | Kind | Labelled events | Test days | Detected | By chance | False alarm episodes | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| HAI 20.07 | Boiler, turbine and pumped-storage testbed | 38 attacks | 5.2 | 76% (29) | 0.0% | 0 a day | 0.53 |
| HAI 21.03 | Same testbed | 50 attacks | 4.7 | 74% (37) | 0.2% | 0.64 a day | 0.53 |
| HAI 22.04 | Same testbed | 58 attacks | 4.2 | 57% (33) | 0.4% | 0.48 a day | 0.48 |
| HAI 23.05 | Same testbed | 52 attacks | 3.3 | 48% (25) | 0.8% | 1.2 a day | 0.36 |
| HAIEnd 23.05 | The HAI 23.05 experiment, recorded inside the boiler's controller | 52 attacks | 3.3 | 71% (37) | 0.5% | 0.91 a day | 0.65 |
| BATADAL | Simulated water distribution network | 7 attacks | 174.0 | 100% (7) | 2.7% | 1 in 174 days | 0.82 |
| Tennessee Eastman | Simulated chemical plant (held out) | 21 faults | 44.0 | 86% (18) | 0.0% | 0 in 44 days | 0.84 |
| SKAB | Water circulation testbed (held out) | 34 anomalies | 0.5 | 97% (33) | 100.0% | 108 a day | 0.20 |

Read with these in mind:

- **Many attacks are missed.** Between 48% and 76% of HAI's attacks are detected, depending on the version.
- **Detections are brief.** By eTaPR, the metric of HAI's benchmark, the models flag too few readings within most attacks: enough for a finding, often not for 10% of the attack.
- **These are testbeds and simulations, not plants.**
- **Only one layer is measured.** The datasets hold process readings only, so cross-layer correlation, which distinguishes this project, is not measured by them; the synthetic evaluation is the only measure of it.
- **HAI and BATADAL are not independent.** The detector's threshold and window significance were chosen on HAI 21.03's test split, the relation models were developed on HAI 21.03 and 22.04, and the check of the training regime on all four HAI versions and BATADAL. Tennessee Eastman and SKAB were held out: no setting was chosen on them.
- **The relation rows were measured again on 2026-11-26**, when readings outside the training regime stopped hiding a record's other tags (#159; see "Outside the training regime" in [DETECTION.md](DETECTION.md)). The whole-plant model went from 115 to 124 of the four HAI versions' 198 attacks, with fewer false alarm episodes on HAI 21.03 and the same on the others; it lost three attacks on HAI 21.03 and two on HAI 23.05.
- **Every table on this page was measured again on 2026-12-24** with the same figures.
- **SKAB's row is a failure, shown as one.** Its detections are chance (see its table).
- **No configuration is best on every plant**, and a choice made on other plants does not carry over (see "Further datasets" in [EVALUATION.md](EVALUATION.md)). `protego-cps evaluate --injected` ranks configurations on a site's own records.

## How to read the tables

- **Events detected**: the share of attacks (or faults) with a finding while the event ran or within one window after it, with the count in brackets.
- **By chance**: the share of events the same false alarms would hit at random times. A detection rate means something only well above it.
- **Median time to detection**: from an event's start to the end of the window with its first finding, when the finding can be stored.
- **False alarm episodes**: a source's false findings in consecutive windows, or with one quiet window between them, count once. This is the service's incident rule, so each episode is one alert an operator would see.
- **Record precision / recall / FPR**: per reading.
- **eTaPR F1**: enhanced time-series aware precision and recall (Hwang et al., ACM SAC 2022) with the reference implementation's defaults (θp 0.5, θr 0.1, δ 0), and in brackets the share of events it counts as detected. It was not reported for `history`, except on HAIEnd 23.05, whose table leaves out the share in brackets.

All tables are at `DETECTOR=deviation`, `DETECTOR_CONTAMINATION=0.00003`, `CORRELATION_ALPHA=1e-9`, 200,000 training records per model and one layer enough for a finding. Windows are 60 seconds for HAI and SKAB, one hour for Tennessee Eastman and 12 hours for BATADAL. The command above each table gives its figures with `DETECTOR_CONTAMINATION=0.00003` and `DB_MOCK=true` in the environment (see "Reproducing"). The figures at the default contamination (0.0003) and with Isolation Forest are in [EVALUATION.md](EVALUATION.md). Each model trains on the dataset's attack-free split and is tested on its labelled split.

The configurations:

| Configuration | Models | Each reading is judged by |
|---|---|---|
| per_record | One over all tags | Its own values |
| history | One over all tags | Its values, and each tag's mean and standard deviation over the last 20 readings |
| per_stage | One per process stage | The same, per stage |
| relations | One per stage | How far each tag is from what the stage's other tags imply |
| dynamics | One per stage | The same, with every tag's values 1, 5 and 30 records earlier as further predictors |
| dynamics_unchecked | One per stage | The same, with relations judging records outside the training regime too |
| plant_dynamics | One over all tags | As `dynamics`, with each tag also predicted from the other stages' tags |

## HAI 20.07: 38 attacks, 5.2 test days

HAI ([icsdataset/hai](https://github.com/icsdataset/hai), CC BY-SA 4.0) is a testbed of a boiler, a turbine and a pumped-storage process with a hardware-in-the-loop simulator, recorded about once a second; the four versions are separate experiments with different tags and attacks.

`protego-cps evaluate --dataset hai --version 20.07 --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 51 | 8% (3) | 0.0% | 236 s | 0 a day | 0.68 / 0.00 / 0.01% | 0 |
| history | 51 | 37% (14) | 0.0% | 167 s | 0 a day | 0.93 / 0.03 / 0.01% | not reported |
| per_stage | 30, 8, 3, 10 | 63% (24) | 0.1% | 59 s | 0.19 a day | 0.97 / 0.38 / 0.05% | 0.51 (47%) |
| relations | 30, 8, 3, 10 | 82% (31) | 75.0% | 109 s | 22 a day | 0.16 / 0.43 / 9.14% | 0.13 (66%) |
| dynamics | 30, 8, 3, 10 | 82% (31) | 0.7% | 119 s | 0.97 a day | 0.98 / 0.33 / 0.03% | 0.42 (45%) |
| dynamics_unchecked | 30, 8, 3, 10 | 92% (35) | 98.1% | 56 s | 4.1 a day | 0.08 / 0.75 / 34.75% | 0.25 (63%) |
| **plant_dynamics** | 51 | 76% (29) | 0.0% | 165 s | 0 a day | 1.00 / 0.33 / 0.01% | 0.53 (53%) |

The whole-plant model raises no false alarm in 5.2 days. The per-stage `relations` and `dynamics_unchecked` rows show relation models failing when normal operation leaves the training regime: most of their detections are chance.

## HAI 21.03: 50 attacks, 4.7 test days

`protego-cps evaluate --dataset hai --version 21.03 --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 57 | 24% (12) | 0.0% | 85 s | 0 a day | 0.93 / 0.08 / 0.01% | 0.18 (16%) |
| history | 57 | 0% | 0.4% |  | 0.86 a day | 0.00 / 0.00 / 0.01% | not reported |
| per_stage | 30, 10, 5, 12 | 64% (32) | 0.5% | 58 s | 1.1 a day | 0.79 / 0.22 / 0.14% | 0.48 (48%) |
| relations | 30, 10, 5, 12 | 72% (36) | 3.1% | 58 s | 0.64 a day | 0.49 / 0.26 / 0.62% | 0.53 (60%) |
| dynamics | 30, 10, 5, 12 | 90% (45) | 3.3% | 59 s | 1.1 a day | 0.51 / 0.28 / 0.63% | 0.49 (62%) |
| dynamics_unchecked | 30, 10, 5, 12 | 98% (49) | 0.7% | 57 s | 1.7 a day | 0.85 / 0.53 / 0.22% | 0.70 (82%) |
| **plant_dynamics** | 57 | 74% (37) | 0.2% | 59 s | 0.64 a day | 0.88 / 0.24 / 0.07% | 0.53 (56%) |

The settings were chosen on this version's test split, so its figures are the least independent of the four.

## HAI 22.04: 58 attacks, 4.2 test days

`protego-cps evaluate --dataset hai --version 22.04 --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 68 | 0% | 0.0% |  | 0 a day | 0.00 / 0.00 / 0.00% | 0 |
| history | 68 | 7% (4) | 0.3% | 50 s | 0.72 a day | 0.69 / 0.01 / 0.02% | not reported |
| per_stage | 34, 16, 7, 11 | 21% (12) | 0.5% | 52 s | 1.2 a day | 0.73 / 0.03 / 0.04% | 0.19 (17%) |
| relations | 34, 16, 7, 11 | 43% (25) | 5.0% | 53 s | 5.5 a day | 0.63 / 0.25 / 0.50% | 0.29 (34%) |
| dynamics | 34, 16, 7, 11 | 57% (33) | 0.5% | 53 s | 0.72 a day | 0.92 / 0.14 / 0.04% | 0.46 (48%) |
| dynamics_unchecked | 34, 16, 7, 11 | 64% (37) | 0.5% | 53 s | 0.72 a day | 0.91 / 0.21 / 0.08% | 0.56 (57%) |
| **plant_dynamics** | 68 | 57% (33) | 0.4% | 53 s | 0.48 a day | 0.98 / 0.24 / 0.02% | 0.48 (48%) |

One model of values alone (`per_record`) detects nothing here, and models per stage 21%; most of the attacks that are found show in how the tags relate.

## HAI 23.05: 52 attacks, 3.3 test days

`protego-cps evaluate --dataset hai --version 23.05 --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 66 | 4% (2) | 0.0% | 59 s | 0 a day | 0.98 / 0.01 / 0.00% | 0.03 (2%) |
| history | 66 | 4% (2) | 0.4% | 59 s | 0.91 a day | 0.71 / 0.00 / 0.01% | not reported |
| per_stage | 27, 16, 5, 11, 2, 2, 3 | 8% (4) | 1.1% | 58 s | 2.4 a day | 0.66 / 0.02 / 0.04% | 0.06 (6%) |
| relations | 27, 16, 5, 11, 2, 2, 3 | 19% (10) | 31.7% | 59 s | 4 a day | 0.08 / 0.13 / 6.32% | 0.13 (13%) |
| dynamics | 27, 16, 5, 11, 2, 2, 3 | 31% (16) | 1.4% | 107 s | 2.4 a day | 0.79 / 0.12 / 0.13% | 0.14 (12%) |
| dynamics_unchecked | 27, 16, 5, 11, 2, 2, 3 | 29% (15) | 1.2% | 59 s | 2.1 a day | 0.84 / 0.19 / 0.15% | 0.23 (19%) |
| **plant_dynamics** | 66 | 48% (25) | 0.8% | 59 s | 1.2 a day | 0.91 / 0.21 / 0.09% | 0.36 (35%) |

The hardest of the four versions. The same experiment seen from inside the controller is under "HAIEnd 23.05" below.

## HAIEnd 23.05: 52 attacks, 3.3 test days

The HAI 23.05 experiment recorded from inside the boiler's controller: the internal tags of its DCS logic, over the same days and with the same attacks. Measured on 2026-11-24, the three relation rows again on 2026-11-26 (#159).

`protego-cps evaluate --dataset hai --version haiend-23.05 --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| per_record | 67 | 6% (3) | 3.3% | 118 s | 1.5 a day | 0.33 / 0.05 / 0.46% | 0.04 |
| history | 67 | 0% | 0.0% |  | 0 a day | 0.11 / 0.00 / 0.00% | 0 |
| per_stage | 7, 7, 11, 2, 6, 34 | 21% (11) | 0.8% | 118 s | 2.1 a day | 0.76 / 0.09 / 0.13% | 0.12 |
| relations | 7, 7, 11, 2, 6, 34 | 33% (17) | 0.4% | 58 s | 0.91 a day | 0.90 / 0.27 / 0.12% | 0.34 |
| dynamics | 7, 7, 11, 2, 6, 34 | 65% (34) | 1.1% | 59 s | 1.8 a day | 0.86 / 0.24 / 0.16% | 0.43 |
| dynamics_unchecked | 7, 7, 11, 2, 6, 34 | 67% (35) | 1.2% | 59 s | 2.7 a day | 0.86 / 0.34 / 0.22% | 0.49 |
| **plant_dynamics** | 67 | 71% (37) | 0.5% | 58 s | 0.91 a day | 0.94 / 0.40 / 0.11% | 0.65 |

The controller's view makes more of these attacks visible: 37 of the 52 against 25 on the field tags. A deployment has these tags only if it collects them from the controller, and an attacker who controls both views could keep the internal tags plausible, so the gain is an upper estimate.

## BATADAL: 7 attacks, 174.0 test days

[batadal.net](https://www.batadal.net/data.html).

`protego-cps evaluate --dataset batadal --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.16 / 0.05% | 0.34 (29%) |
| history | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.19 / 0.05% | not reported |
| per_stage | 12, 15, 7, 2 | 71% (5) | 0.0% | 49 h | 0 in 174 days | 0.81 / 0.24 / 0.76% | 0.38 (43%) |
| relations | 12, 15, 7, 2 | 100% (7) | 53.1% | 17 h | 26 in 174 days | 0.79 / 0.36 / 1.30% | 0.58 (86%) |
| dynamics | 12, 15, 7, 2 | 86% (6) | 2.7% | 15 h | 1 in 174 days | 0.73 / 0.49 / 2.42% | 0.56 (86%) |
| dynamics_unchecked | 12, 15, 7, 2 | 86% (6) | 2.7% | 13 h | 1 in 174 days | 0.97 / 0.47 / 0.19% | 0.79 (86%) |
| **plant_dynamics** | 36 | 100% (7) | 2.7% | 9 h | 1 in 174 days | 0.92 / 0.55 / 0.62% | 0.82 (100%) |

Hourly readings and 12-hour windows, so detection takes hours, not seconds. Seven attacks are few: one attack is 14 percentage points.

## Tennessee Eastman (held out): 21 faults, 44.0 test days

[Braatz et al. data](https://github.com/camaramm/tennessee-eastman-profBraatz), University of Illinois licence.

`protego-cps evaluate --dataset tep --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 52 | 100% (21) | 94.9% | 1 h | 8 in 44 days | 0.98 / 0.72 / 6.64% | 0.88 (100%) |
| history | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% | not reported |
| per_stage | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% | 0.90 (100%) |
| relations | 52 | 100% (21) | 51.6% | 1 h | 3 in 44 days | 0.99 / 0.78 / 2.78% | 0.87 (90%) |
| dynamics | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.06% | 0.84 (86%) |
| dynamics_unchecked | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.79 / 0.72% | 0.88 (86%) |
| **plant_dynamics** | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.06% | 0.84 (86%) |

Held out: no setting was chosen on it. Faults are disturbances and failures, not attacks. The three faults the models with earlier values miss (3, 9 and 15) are the ones known to be nearly invisible; the values-only rows reach 21 of 21 only with false alarms that would hit almost every fault by chance.

## SKAB (held out): 34 anomalies, 0.5 test days

[waico/SKAB](https://github.com/waico/SKAB) v0.9, GPL-3.0.

`protego-cps evaluate --dataset skab --download`

| Configuration | Tags | Events detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 (events) |
|---|---|---|---|---|---|---|---|
| per_record | 8 | 100% (34) | 100.0% | 24 s | 123 a day | 0.38 / 0.93 / 82.24% | 0.27 (26%) |
| history | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% | not reported |
| per_stage | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% | 0.29 (29%) |
| relations | 8 | 100% (34) | 100.0% | 25 s | 112 a day | 0.38 / 0.87 / 74.87% | 0.21 (21%) |
| dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% | 0.20 (21%) |
| dynamics_unchecked | 8 | 97% (33) | 100.0% | 24 s | 104 a day | 0.40 / 0.88 / 72.10% | 0.23 (21%) |
| **plant_dynamics** | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% | 0.20 (21%) |

Held out, and it measures nothing here: the training session and the experiments ran the testbed at different flows and temperatures, 92% of the normal test readings lie outside the training range, and every configuration flags most normal readings. It is kept because it shows what a model trained on one operating setup does on another.

## SWaT and WADI

`protego-cps evaluate --dataset swat` and `--dataset wadi` run the same evaluation on SWaT A1 (2015) and WADI A2 (2019), which iTrust (SUTD) provides on request under terms that forbid redistribution and require permission to publish results. No figures are published here.

## Other results

In [EVALUATION.md](EVALUATION.md):

- **Further datasets**: research runs of the same harness on two more Tennessee Eastman sets, PRONTO, WDSEventDB and SMD, and 599 injected single-tag attacks. `protego-cps evaluate` does not reproduce these.
- **Declared invariants (experimental)**: relations known from how a plant is built, written down and checked without a model, on BATADAL, HAI, Tennessee Eastman and InTaSet (a laboratory tank rig with sensor faults, too small a test to rank configurations by, so it has no table here).
- **The cross-check (optional, off by default)**: each tag judged by what the other tags alone say about it, beside the whole-plant model. It finds more of HAI's attacks, for more false alarms, and does not suit slow processes; the figures per dataset are under "Cross-check" in [DETECTION.md](DETECTION.md).
- **Evaluation on a site's own records**: `protego-cps evaluate --injected`, which makes labelled events out of a site's attack-free records to choose between configurations.
- **Adversarial evaluation**: `protego-cps evaluate --adversarial`, which measures attacks on the detector and the pipeline themselves (poisoned training, replay, manipulated timestamps, spoofed sources, spread or weak attacks, a silenced layer, floods of invented sources), with what is defended and what is not.

## Reproducing

```bash
pip install -e .
export DB_MOCK=true   # no database is needed; without this the command asks for one
DETECTOR_CONTAMINATION=0.00003 protego-cps evaluate --dataset hai --version 21.03 --download --config plant_dynamics
```

The report is JSON. `--config` runs only the named configurations (default: all). On a four-core machine, `plant_dynamics` on HAI 21.03 took about two minutes and 4.7 GB of memory, and a full run about nine minutes. Files go to `datasets/`, which git ignores; nothing from a dataset is in this repository.
