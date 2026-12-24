# Evaluation

How detection quality is measured: on public datasets, on a site's own records, and under attacks on the detector and the pipeline themselves. A summary with one table per dataset is in [RESULTS.md](RESULTS.md); it holds no figure that is not on this page. Deployment and operations are in [DEPLOYMENT.md](../DEPLOYMENT.md), and the models and checks named here are described in [DETECTION.md](DETECTION.md).

## Evaluation on public datasets

`protego-cps evaluate --dataset NAME` replays a public CPS dataset through the same functions as the service: a feature definition validated like `FEATURES_FILE`, the layer pipeline, calibration, scoring and the window test. It trains on the dataset's attack-free split, evaluates on its labelled split, and prints a JSON report:

- **records**: precision, recall and false positive rate per reading; with several models, a reading is flagged when any model flagged it. `normal_outside_training` is the share of normal readings outside the training range of the model scoring them (see "Outside the training range" in [DETECTION.md](DETECTION.md)). `etapr` is the enhanced time-series aware precision and recall that HAI's benchmark reports (Hwang et al., ACM SAC 2022), over the flagged readings in test order, with θp 0.5, θr 0.1 and δ 0, the reference implementation's defaults; `attacks_detected` there is the share of attacks with at least θr of their readings flagged (see "eTaPR").
- **events**: the share of attacks with a finding while the attack ran or within one window after it; the time from an attack's start to the end of that first window, when the finding can be stored; and findings outside any attack per day of test data. `detection_rate_by_chance` is the share of attacks the same false alarms would hit at random times, so a detection rate is only meaningful well above it.
- **range_alert** (once per report, not per configuration): what a range alert on every tag would raise without any model, at margins 0.1, 0.25 and 0.5 (see "Range alerts" in [DETECTION.md](DETECTION.md)): the same event figures, and `normal_outside_range`, the share of normal readings outside the widened range.
- **stuck_values** (likewise): what the stuck-value check would raise without any model, at factors 2 and 3 (see "Stuck values" in [DETECTION.md](DETECTION.md)): the same event figures, and `normal_stuck`, the share of normal readings with a stuck tag.
- **pair_check** (likewise): what the paired-field check would raise without any model, with every two tags correlating at least 0.999 in training paired, at margins 0.5 and 1 (see "Paired fields" in [DETECTION.md](DETECTION.md)): the number of pairs, the same event figures, and `normal_disagreeing`, the share of normal readings with a disagreeing pair.
- **cross_check** (likewise): what the cross-check would raise without any model, at margins 0 and 0.5 (see "Cross-check" in [DETECTION.md](DETECTION.md)): `learned`, whether the training split allowed a check, the same event figures, and `normal_unexplained`, the share of normal readings with a tag the others do not explain.

Eight configurations are compared, all with every tag that varies during training (constant tags carry nothing):

- **per_record**: one model over all tags, each reading on its own.
- **history**: the same, plus each tag's mean and standard deviation over the last 20 readings.
- **per_stage**: one model per process stage, over that stage's tags, with history, each stage a separate feature definition, as separate deployments would be.
- **device_classes**: the same within one deployment: each stage is a device class with its own fields and history (see "Classes with their own fields" in [DETECTION.md](DETECTION.md)), from a `DEVICE_CLASSES_FILE` parsed and matched to the stage's source as the service does. On HAI 20.07, 21.03, 22.04 and 23.05 it trained the same models as `per_stage` and its reports were identical (21.03: 88% of attacks detected, 5.6 false alarm episodes a day; 22.04: 33%, 6.2; 20.07: 66%, 3.5; 23.05: 10%, 7.6), so the tables below show `per_stage` only: one deployment with device classes now detects what separate deployments per stage did.
- **relations**: one model per stage, each tag replaced by how far it is from what the stage's other tags imply (`"relations": "linear"`, no history; see "Relations between tags" in [DETECTION.md](DETECTION.md)).
- **dynamics**: the same, with every tag's values 1, 5 and 30 records earlier as further predictors (`lag` history features; see "With earlier values (dynamics)" in [DETECTION.md](DETECTION.md)).
- **dynamics_unchecked**: the same, with relations judging every record (`"relation_envelope": false`; see "Outside the training regime" in [DETECTION.md](DETECTION.md)).
- **plant_dynamics**: `dynamics` with one model over every stage's tags, so each tag is also predicted from the other stages' tags. Its part of the report also has `with_checks`: the same model together with each optional check on every tag, one at a time, judged like any configuration (the range alert at margin 0.25, the stuck-value check at factor 2, the paired-field check at correlation 0.999 and margin 0.5, the cross-check at margin 0, and, as `named_pairs`, the same check at margin 0.5 on the pairs the dataset's documents name, which are the valves' commands and positions on HAI; with `--invariants`, also the declared invariants; see "Range alerts", "Stuck values", "Paired fields" and "Cross-check" in [DETECTION.md](DETECTION.md)).

`--config NAME` runs only the named configurations (repeatable; default: all), which are listed in `protego-cps evaluate --help`; an unknown name exits 2 with the valid ones. Each configuration is trained and evaluated on its own, so a subset reports the same numbers for its configurations as a full run, in report order whatever the order given. It saves time, and some memory: on HAI 21.03, `--config per_record` peaked at 3.9 GB of resident memory and took about half a minute, `--config plant_dynamics` alone 4.7 GB (about two minutes), and a full run 4.8 GB (5 to 9 minutes, depending on the machine). Features are built and scored in pieces of 50,000 records, each with the earlier records its history needs, which gives the same values and the same report as building a whole split at once (before #108, `plant_dynamics` peaked at 7.8 GB). The evaluations need no database: set `DB_MOCK=true`, or the command asks for `DB_PASSWORD`.

These datasets hold process readings only, so everything runs on the sensor layer and a finding needs one significant layer. Cross-layer correlation, which distinguishes this project, is not measured by them; the synthetic evaluation remains the only measure of it.

| Dataset | Access | Command |
|---------|--------|---------|
| HAI 20.07, 21.03, 22.04, 23.05 ([icsdataset/hai](https://github.com/icsdataset/hai), CC BY-SA 4.0) | Downloaded by the command; every file's SHA-256 is pinned in `protego_cps/evaluation/datasets/hai.py` and checked on every run. 23.05's labels come from its separate label files, whose rows must match the readings. `--version haiend-23.05` loads HAIEnd 23.05 from the same repository (1.08 GB): the same experiment as 23.05, recorded inside the boiler's controller (see "A controller's internal tags") | `protego-cps evaluate --dataset hai --version 21.03 --download` |
| BATADAL ([batadal.net](https://www.batadal.net/data.html)) | Downloaded by the command from the copies published by one of the competition's organisers with the AEED code ([rtaormina/aeed](https://github.com/rtaormina/aeed), `data/dataset03.csv` for training, `dataset04.csv` for testing with seven labelled attacks), with pinned SHA-256 values. Files copied from batadal.net under their own names (`BATADAL_dataset03.csv`, `BATADAL_dataset04.csv`) are used instead when present | `protego-cps evaluate --dataset batadal --download` |
| SKAB v0.9 ([waico/SKAB](https://github.com/waico/SKAB), GPL-3.0): a water circulation testbed, trained on its anomaly-free session, tested on its 34 experiments with one labelled anomaly each | Downloaded by the command with pinned SHA-256 values | `protego-cps evaluate --dataset skab --download` |
| Tennessee Eastman ([Braatz et al. data](https://github.com/camaramm/tennessee-eastman-profBraatz), University of Illinois licence; cite Downs and Vogel 1993 and Russell, Chiang and Braatz 2000): a simulated chemical plant sampled every three minutes, trained on 500 normal samples, tested on 48 hours of normal operation and 48 hours of each of 21 faults (from the 9th hour; one-hour windows). Faults are disturbances and failures, not attacks | Downloaded by the command with pinned SHA-256 values | `protego-cps evaluate --dataset tep --download` |
| InTaSet ([Zenodo 17652851](https://doi.org/10.5281/zenodo.17652851), CC BY 4.0; Putri, Villacres, Raza, Iwakin and Moazeni 2025): a laboratory rig of four connected tanks and two pumps, read ten times a second, trained on 19 minutes without faults, tested on two five-minute scenarios with 15 false readings of a level sensor (five-second windows). Sensor faults, not attacks. The dataset's first scenario is left out, because its labels do not match its readings: they mark the times at which a sensor fails in the third | Downloaded by the command with a pinned SHA-256 value | `protego-cps evaluate --dataset intaset --download` |
| SWaT A1 (2015), WADI A2 (2019) | On request from iTrust, SUTD, under terms that forbid redistribution; place the CSV files in `datasets/swat/` or `datasets/wadi/` (file names in the loaders). Do not publish results without iTrust's permission; the command prints this reminder | `protego-cps evaluate --dataset swat` |

Files go to `datasets/` under the working directory (`--path` to change it); the directory is ignored by git and nothing from a dataset is ever committed. `--train-max-records` sets the training records per model (default `TRAIN_MAX_RECORDS`, spread evenly over the training split), and `--window-seconds` the window (default 60 for HAI, SKAB, SWaT and WADI, which record about once a second, 12 hours for BATADAL, which records hourly, one hour for Tennessee Eastman, which records every three minutes, and five seconds for InTaSet, which records ten times a second). On a four-core machine a full run on HAI 21.03 took about nine minutes and at most 4.2 GB of memory, and `plant_dynamics` alone about two minutes and 4.1 GB.

Results at the default settings (`DETECTOR=deviation`, `DETECTOR_CONTAMINATION` 0.0003, `CORRELATION_ALPHA` 1e-9, 200,000 training records per model, 60-second windows). "False alarm episodes" counts false alarms as an operator meets them: a source's false findings in consecutive windows, or with one quiet window between them, are one episode. This is the service's incident rule with the default `ALERT_INCIDENT_GAP_WINDOWS` (see "Incidents" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), so each episode is one alert. BATADAL records hourly and uses 12-hour windows; Tennessee Eastman records every three minutes and uses one-hour windows.

| Dataset | Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR |
|---------|---------------|------|------------------|-----------|--------------------------|----------------------|---------------------------------|
| HAI 21.03: 50 attacks, 4.7 test days | per_record | 57 | 66% (33) | 0.4% | 59 s | 1.1 a day | 0.82 / 0.26 / 0.13% |
|  | history | 57 | 2% (1) | 1.2% | 299 s | 2.8 a day | 0.03 / 0.00 / 0.04% |
|  | per_stage | 30, 10, 5, 12 | 88% (44) | 2.3% | 58 s | 5.6 a day | 0.74 / 0.34 / 0.28% |
|  | relations | 30, 10, 5, 12 | 90% (45) | 4.3% | 58 s | 4.1 a day | 0.60 / 0.57 / 0.86% |
|  | dynamics | 30, 10, 5, 12 | 96% (48) | 4.5% | 58 s | 4.3 a day | 0.54 / 0.39 / 0.74% |
|  | dynamics_unchecked | 30, 10, 5, 12 | 100% (50) | 1.5% | 57 s | 3.9 a day | 0.81 / 0.67 / 0.36% |
|  | plant_dynamics | 57 | 94% (47) | 3.8% | 58 s | 2.6 a day | 0.56 / 0.38 / 0.68% |
| HAI 22.04: 58 attacks, 4.2 test days | per_record | 68 | 0% | 0.0% |  | 0 a day | 0.00 / 0.00 / 0.00% |
|  | history | 68 | 9% (5) | 1.6% | 52 s | 3.6 a day | 0.31 / 0.01 / 0.09% |
|  | per_stage | 34, 16, 7, 11 | 33% (19) | 2.8% | 52 s | 6.2 a day | 0.55 / 0.07 / 0.20% |
|  | relations | 34, 16, 7, 11 | 43% (25) | 11.6% | 53 s | 6.5 a day | 0.37 / 0.26 / 1.52% |
|  | dynamics | 34, 16, 7, 11 | 72% (42) | 1.3% | 52 s | 2.6 a day | 0.81 / 0.25 / 0.20% |
|  | dynamics_unchecked | 34, 16, 7, 11 | 69% (40) | 1.3% | 52 s | 3.6 a day | 0.85 / 0.29 / 0.17% |
|  | plant_dynamics | 68 | 74% (43) | 0.6% | 53 s | 0.96 a day | 0.95 / 0.38 / 0.07% |
| BATADAL: 7 attacks, 174.0 test days | per_record | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.96 / 0.16 / 0.08% |
|  | history | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.97 / 0.19 / 0.08% |
|  | per_stage | 12, 15, 7, 2 | 71% (5) | 0.0% | 49 h | 0 in 174 days | 0.81 / 0.25 / 0.81% |
|  | relations | 12, 15, 7, 2 | 100% (7) | 53.1% | 17 h | 26 in 174 days | 0.78 / 0.36 / 1.36% |
|  | dynamics | 12, 15, 7, 2 | 86% (6) | 2.7% | 15 h | 1 in 174 days | 0.72 / 0.49 / 2.58% |
|  | dynamics_unchecked | 12, 15, 7, 2 | 86% (6) | 2.7% | 13 h | 1 in 174 days | 0.97 / 0.48 / 0.22% |
|  | plant_dynamics | 36 | 100% (7) | 2.7% | 9 h | 1 in 174 days | 0.86 / 0.57 / 1.22% |
| HAI 23.05: 52 attacks, 3.3 test days | per_record | 66 | 4% (2) | 0.0% | 59 s | 0 a day | 0.58 / 0.01 / 0.03% |
|  | history | 66 | 6% (3) | 0.8% | 59 s | 1.8 a day | 0.41 / 0.01 / 0.04% |
|  | per_stage | 27, 16, 5, 11, 2, 2, 3 | 10% (5) | 3.4% | 59 s | 7.6 a day | 0.34 / 0.02 / 0.18% |
|  | relations | 27, 16, 5, 11, 2, 2, 3 | 29% (15) | 32.4% | 59 s | 6.4 a day | 0.09 / 0.15 / 6.43% |
|  | dynamics | 27, 16, 5, 11, 2, 2, 3 | 54% (28) | 4.7% | 59 s | 9.7 a day | 0.70 / 0.22 / 0.39% |
|  | dynamics_unchecked | 27, 16, 5, 11, 2, 2, 3 | 56% (29) | 4.7% | 59 s | 9.4 a day | 0.72 / 0.28 / 0.45% |
|  | plant_dynamics | 66 | 65% (34) | 1.7% | 58 s | 3 a day | 0.88 / 0.33 / 0.18% |
| HAI 20.07: 38 attacks, 5.2 test days | per_record | 51 | 8% (3) | 0.0% | 236 s | 0 a day | 0.26 / 0.00 / 0.04% |
|  | history | 51 | 37% (14) | 1.3% | 167 s | 1.8 a day | 0.80 / 0.04 / 0.04% |
|  | per_stage | 30, 8, 3, 10 | 66% (25) | 2.6% | 59 s | 3.5 a day | 0.91 / 0.38 / 0.15% |
|  | relations | 30, 8, 3, 10 | 87% (33) | 96.9% | 99 s | 10 a day | 0.07 / 0.61 / 33.94% |
|  | dynamics | 30, 8, 3, 10 | 87% (33) | 37.0% | 59 s | 11 a day | 0.67 / 0.47 / 0.95% |
|  | dynamics_unchecked | 30, 8, 3, 10 | 92% (35) | 98.2% | 56 s | 9.9 a day | 0.08 / 0.79 / 37.90% |
|  | plant_dynamics | 51 | 84% (32) | 0.9% | 66 s | 1.2 a day | 0.93 / 0.45 / 0.13% |
| Tennessee Eastman (held out): 21 faults, 44.0 test days | per_record | 52 | 100% (21) | 94.9% | 1 h | 8 in 44 days | 0.98 / 0.72 / 6.64% |
|  | history | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | per_stage | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | relations | 52 | 100% (21) | 62.1% | 1 h | 4 in 44 days | 0.99 / 0.78 / 2.85% |
|  | dynamics | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.09% |
|  | dynamics_unchecked | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.79 / 0.72% |
|  | plant_dynamics | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.09% |
| SKAB (held out): 34 anomalies, 0.5 test days | per_record | 8 | 100% (34) | 100.0% | 24 s | 125 a day | 0.38 / 0.93 / 83.18% |
|  | history | 8 | 97% (33) | 100.0% | 24 s | 97 a day | 0.39 / 0.86 / 71.38% |
|  | per_stage | 8 | 97% (33) | 100.0% | 24 s | 97 a day | 0.39 / 0.86 / 71.38% |
|  | relations | 8 | 100% (34) | 100.0% | 25 s | 112 a day | 0.38 / 0.87 / 75.24% |
|  | dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.79% |
|  | dynamics_unchecked | 8 | 97% (33) | 100.0% | 24 s | 104 a day | 0.40 / 0.88 / 72.12% |
|  | plant_dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.79% |

With `DETECTOR_CONTAMINATION=0.00003`, recommended for `dynamics` (see "Relations between tags" in [DETECTION.md](DETECTION.md)):

| Dataset | Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR |
|---------|---------------|------|------------------|-----------|--------------------------|----------------------|---------------------------------|
| HAI 21.03: 50 attacks, 4.7 test days | per_record | 57 | 24% (12) | 0.0% | 85 s | 0 a day | 0.93 / 0.08 / 0.01% |
|  | history | 57 | 0% | 0.4% |  | 0.86 a day | 0.00 / 0.00 / 0.01% |
|  | per_stage | 30, 10, 5, 12 | 64% (32) | 0.5% | 58 s | 1.1 a day | 0.79 / 0.22 / 0.14% |
|  | relations | 30, 10, 5, 12 | 72% (36) | 3.1% | 58 s | 0.64 a day | 0.49 / 0.26 / 0.62% |
|  | dynamics | 30, 10, 5, 12 | 90% (45) | 3.3% | 59 s | 1.1 a day | 0.51 / 0.28 / 0.63% |
|  | dynamics_unchecked | 30, 10, 5, 12 | 98% (49) | 0.7% | 57 s | 1.7 a day | 0.85 / 0.53 / 0.22% |
|  | plant_dynamics | 57 | 74% (37) | 0.2% | 59 s | 0.64 a day | 0.88 / 0.24 / 0.07% |
| HAI 22.04: 58 attacks, 4.2 test days | per_record | 68 | 0% | 0.0% |  | 0 a day | 0.00 / 0.00 / 0.00% |
|  | history | 68 | 7% (4) | 0.3% | 50 s | 0.72 a day | 0.69 / 0.01 / 0.02% |
|  | per_stage | 34, 16, 7, 11 | 21% (12) | 0.5% | 52 s | 1.2 a day | 0.73 / 0.03 / 0.04% |
|  | relations | 34, 16, 7, 11 | 43% (25) | 5.0% | 53 s | 5.5 a day | 0.63 / 0.25 / 0.50% |
|  | dynamics | 34, 16, 7, 11 | 57% (33) | 0.5% | 53 s | 0.72 a day | 0.92 / 0.14 / 0.04% |
|  | dynamics_unchecked | 34, 16, 7, 11 | 64% (37) | 0.5% | 53 s | 0.72 a day | 0.91 / 0.21 / 0.08% |
|  | plant_dynamics | 68 | 57% (33) | 0.4% | 53 s | 0.48 a day | 0.98 / 0.24 / 0.02% |
| BATADAL: 7 attacks, 174.0 test days | per_record | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.16 / 0.05% |
|  | history | 36 | 29% (2) | 0.0% | 24 h | 0 in 174 days | 0.98 / 0.19 / 0.05% |
|  | per_stage | 12, 15, 7, 2 | 71% (5) | 0.0% | 49 h | 0 in 174 days | 0.81 / 0.24 / 0.76% |
|  | relations | 12, 15, 7, 2 | 100% (7) | 53.1% | 17 h | 26 in 174 days | 0.79 / 0.36 / 1.30% |
|  | dynamics | 12, 15, 7, 2 | 86% (6) | 2.7% | 15 h | 1 in 174 days | 0.73 / 0.49 / 2.42% |
|  | dynamics_unchecked | 12, 15, 7, 2 | 86% (6) | 2.7% | 13 h | 1 in 174 days | 0.97 / 0.47 / 0.19% |
|  | plant_dynamics | 36 | 100% (7) | 2.7% | 9 h | 1 in 174 days | 0.92 / 0.55 / 0.62% |
| HAI 23.05: 52 attacks, 3.3 test days | per_record | 66 | 4% (2) | 0.0% | 59 s | 0 a day | 0.98 / 0.01 / 0.00% |
|  | history | 66 | 4% (2) | 0.4% | 59 s | 0.91 a day | 0.71 / 0.00 / 0.01% |
|  | per_stage | 27, 16, 5, 11, 2, 2, 3 | 8% (4) | 1.1% | 58 s | 2.4 a day | 0.66 / 0.02 / 0.04% |
|  | relations | 27, 16, 5, 11, 2, 2, 3 | 19% (10) | 31.7% | 59 s | 4 a day | 0.08 / 0.13 / 6.32% |
|  | dynamics | 27, 16, 5, 11, 2, 2, 3 | 31% (16) | 1.4% | 107 s | 2.4 a day | 0.79 / 0.12 / 0.13% |
|  | dynamics_unchecked | 27, 16, 5, 11, 2, 2, 3 | 29% (15) | 1.2% | 59 s | 2.1 a day | 0.84 / 0.19 / 0.15% |
|  | plant_dynamics | 66 | 48% (25) | 0.8% | 59 s | 1.2 a day | 0.91 / 0.21 / 0.09% |
| HAI 20.07: 38 attacks, 5.2 test days | per_record | 51 | 8% (3) | 0.0% | 236 s | 0 a day | 0.68 / 0.00 / 0.01% |
|  | history | 51 | 37% (14) | 0.0% | 167 s | 0 a day | 0.93 / 0.03 / 0.01% |
|  | per_stage | 30, 8, 3, 10 | 63% (24) | 0.1% | 59 s | 0.19 a day | 0.97 / 0.38 / 0.05% |
|  | relations | 30, 8, 3, 10 | 82% (31) | 75.0% | 109 s | 22 a day | 0.16 / 0.43 / 9.14% |
|  | dynamics | 30, 8, 3, 10 | 82% (31) | 0.7% | 119 s | 0.97 a day | 0.98 / 0.33 / 0.03% |
|  | dynamics_unchecked | 30, 8, 3, 10 | 92% (35) | 98.1% | 56 s | 4.1 a day | 0.08 / 0.75 / 34.75% |
|  | plant_dynamics | 51 | 76% (29) | 0.0% | 165 s | 0 a day | 1.00 / 0.33 / 0.01% |
| Tennessee Eastman (held out): 21 faults, 44.0 test days | per_record | 52 | 100% (21) | 94.9% | 1 h | 8 in 44 days | 0.98 / 0.72 / 6.64% |
|  | history | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | per_stage | 52 | 100% (21) | 99.8% | 1 h | 15 in 44 days | 0.97 / 0.86 / 8.96% |
|  | relations | 52 | 100% (21) | 51.6% | 1 h | 3 in 44 days | 0.99 / 0.78 / 2.78% |
|  | dynamics | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.06% |
|  | dynamics_unchecked | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.79 / 0.72% |
|  | plant_dynamics | 52 | 86% (18) | 0.0% | 1 h | 0 in 44 days | 1.00 / 0.64 / 1.06% |
| SKAB (held out): 34 anomalies, 0.5 test days | per_record | 8 | 100% (34) | 100.0% | 24 s | 123 a day | 0.38 / 0.93 / 82.24% |
|  | history | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% |
|  | per_stage | 8 | 94% (32) | 100.0% | 26 s | 93 a day | 0.40 / 0.80 / 65.37% |
|  | relations | 8 | 100% (34) | 100.0% | 25 s | 112 a day | 0.38 / 0.87 / 74.87% |
|  | dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% |
|  | dynamics_unchecked | 8 | 97% (33) | 100.0% | 24 s | 104 a day | 0.40 / 0.88 / 72.10% |
|  | plant_dynamics | 8 | 97% (33) | 100.0% | 24 s | 108 a day | 0.39 / 0.85 / 72.69% |

For the record, the Isolation Forest detector that was the default before `deviation`, at contamination 0.01 and `CORRELATION_ALPHA` auto, on the same data. The detector has since been removed (#156), so these figures cannot be reproduced with the current code; the last commit that can is 1feeaa8 (`DETECTOR=isolation_forest`):

| Dataset | Configuration | Attacks detected | By chance | False alarm episodes | Record FPR |
|---------|---------------|------------------|-----------|----------------------|------------|
| HAI 21.03 | per_record | 58% (29) | 22% | 28 per day | 1.7% |
|  | history | 72% (36) | 18% | 23 per day | 1.3% |
|  | per_stage | 96% (48) | 65% | 193 per day | 5.0% |
| HAI 22.04 | per_record | 0% | 7% | 3.4 per day | 0.7% |
|  | history | 17% (10) | 10% | 6 per day | 0.7% |
|  | per_stage | 66% (38) | 53% | 124 per day | 4.6% |
| BATADAL | per_record | 29% (2) | 15% | 6 in 174 days | 1.2% |
| | history | 86% (6) | 18% | 7 in 174 days | 1.3% |
| | per_stage | 100% (7) | 49% | 26 in 174 days | 4.8% |

What this shows:

- How the settings were chosen. The deviation detector's threshold (0.0003) and window significance (1e-9) were chosen on HAI 21.03's test split. `relations` (#55) and `dynamics` (#57) were developed on HAI 21.03 and 22.04, with BATADAL run after each choice; HAI 20.07 and 23.05 were then held out for #57 and run once. That run showed relation models failing when normal operation leaves the training regime, so for #59 HAI 20.07 and 23.05 became development data for the regime check, with HAI 21.03, 22.04 and BATADAL as regression checks; the variants compared were a moving baseline (each reading's mean over 600, 1800 or 3600 records subtracted), a regime check judging records outside it by their distance outside the regime or by their distance from the median, and both combined. Before any of them ran, SKAB and Tennessee Eastman were set aside, and they were run once after the choice, at the two contamination settings above (and again, unchanged in events detected, when relation models changed for #116 and #159).
- `dynamics` at 0.00003 is the most dependable per-stage configuration: 90%, 57% and 82% of HAI 21.03's, 22.04's and 20.07's attacks at 0.72 to 1.1 false alarm episodes a day, though only 31% of HAI 23.05's, and, held out, every detectable Tennessee Eastman fault with no false alarm in 44 days. Values alone per stage, at the same threshold, detect 64%, 21%, 8% and 63% of the four HAI versions' attacks, fewer than `dynamics` on every version, and flag 9% of Tennessee Eastman's normal readings.
- Without the regime check, relations detect more where training covers the test regime (98% and 64% on HAI 21.03 and 22.04, against 90% and 57% with it) and fail where it does not (HAI 20.07: 35% of normal readings flagged).
- SKAB measures nothing here: its training session and its experiments ran the testbed at different flows and temperatures, and every model flags most normal readings. 92% of its normal test readings are outside the training range (`normal_outside_training`), which is how the service reports such a mismatch (see "Outside the training range" in [DETECTION.md](DETECTION.md)).
- Isolation Forest (removed in #156) at its best HAI 21.03 configuration detected 72% at 23 false alarm episodes a day, and most of its per-stage "detections" were chance: 65% of attacks would be hit by its false alarms at random times.
- One `dynamics` model over every stage's tags (`plant_dynamics`, #79) is the recommendation: at 0.00003 it detected 124 of the four HAI versions' 198 attacks against 125 for one model per stage, at fewer false alarm episodes on every version (48% against 31% of HAI 23.05's at 1.2 against 2.4 a day, 76% against 82% of HAI 20.07's at none against 0.97 a day, 74% against 90% of HAI 21.03's at 0.64 against 1.1 a day, 57% against 57% of HAI 22.04's at 0.48 against 0.72 a day). Its stages are coupled, so a tag is often best predicted from another stage's tags. It also detected all 7 of BATADAL's attacks against 6. At the default 0.0003 it detected more still (94%, 74%, 65% and 84%) at no more than three false alarm episodes a day, where per-stage `dynamics` reached 11 a day. Training and scoring cost grows with the square of the number of tags and their earlier values: evaluating HAI 21.03 this way peaks at 4.1 GB of memory.
- One deviation model over all tags with history features detects little on HAI: at most 9% of HAI 21.03's, 22.04's and 23.05's attacks (37% of HAI 20.07's): one tag that varies more in the held-out period sets the threshold for all. Judge tags by their values per stage, or by relations over the whole plant (see "Detection models" in [DETECTION.md](DETECTION.md)).
- These remain single-layer results on testbeds and a simulation, not plants, and most configurations miss many attacks.
- The relation figures were re-measured for #116 (2026-11-18), which fixed relation models that could never flag. Several earlier figures had relied on the defect: on HAI 20.07 a scale of 3.6e9 on one parked tag stretched stage P1's later scaling, so P1 barely flagged while 45% of its normal test readings lie outside the training regime, and BATADAL's earlier detections partly came from a pump status counting as infinitely far out. Changes, at 0.00003: `plant_dynamics` 118 to 115 of HAI's 198 attacks and 5 to 7 of BATADAL's 7 (eTaPR F1 0.42 to 0.80), per-stage `dynamics` 110 to 111 (HAI 20.07 53% to 74%, HAI 23.05 42% to 27%), `relations` 74 to 102 of HAI's attacks but, on HAI 20.07, 9% of normal readings flagged instead of 0.3%. Tennessee Eastman and SKAB are unchanged. The smoothing and nonlinear comparisons under "eTaPR" were measured before and quote the earlier figures.
- The relation figures were measured again for #159 (2026-11-26), which stopped a reading outside the training regime from hiding a record's other tags (see "Outside the training regime" in [DETECTION.md](DETECTION.md)). Changes, at 0.00003: `plant_dynamics` 115 to 124 of HAI's 198 attacks (HAI 22.04 23 to 33, HAI 20.07 25 to 29, HAI 21.03 40 to 37 at 0.64 false alarm episodes a day instead of 1.9, HAI 23.05 27 to 25, the other three versions' false alarm episodes unchanged) and 39 to 37 of HAIEnd's 52 at 0.91 instead of 1.5 a day; per-stage `dynamics` 111 to 125 at fewer or equal false alarm episodes on every version; `relations` 102 either way; BATADAL, Tennessee Eastman and SKAB unchanged in events detected. At 0.0003: `plant_dynamics` 137 to 156, per-stage `dynamics` 144 to 151. The factor in the rule was chosen on the test splits of HAI 20.07, 21.03 and 22.04 and BATADAL. The injected events of "Evaluation on a site's own records" and the whole-plant model's combinations with the optional checks in [DETECTION.md](DETECTION.md) were measured again on 2026-12-24 (#160). Not measured again, since the code that produced them is not in the repository: the research of "Further datasets" and the smoothing and nonlinear comparisons under "eTaPR".

### eTaPR

eTaPR scores ranges of flagged readings against attacks rather than single readings: an attack counts as detected when at least θr (10%) of its readings are flagged, and a run of flagged readings as correct when at least θp (50%) of it lies in attacks. A detection that touches an attack only briefly earns nothing, and many short false alarms cost more than one long one. It is the metric of HAI's benchmark, so it is the one to compare with published results. F1 at `DETECTOR_CONTAMINATION=0.00003`, with in brackets the share of attacks eTaPR counts as detected:

| Dataset | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| HAI 21.03 | 0.18 (16%) | 0.48 (48%) | 0.53 (60%) | 0.49 (62%) | 0.70 (82%) | 0.53 (56%) |
| HAI 22.04 | 0 | 0.19 (17%) | 0.29 (34%) | 0.46 (48%) | 0.56 (57%) | 0.48 (48%) |
| HAI 23.05 | 0.03 (2%) | 0.06 (6%) | 0.13 (13%) | 0.14 (12%) | 0.23 (19%) | 0.36 (35%) |
| HAI 20.07 | 0 | 0.51 (47%) | 0.13 (66%) | 0.42 (45%) | 0.25 (63%) | 0.53 (53%) |
| BATADAL | 0.34 (29%) | 0.38 (43%) | 0.58 (86%) | 0.56 (86%) | 0.79 (86%) | 0.82 (100%) |
| Tennessee Eastman | 0.88 (100%) | 0.90 (100%) | 0.87 (90%) | 0.84 (86%) | 0.88 (86%) | 0.84 (86%) |
| SKAB | 0.27 (26%) | 0.29 (29%) | 0.21 (21%) | 0.20 (21%) | 0.23 (21%) | 0.20 (21%) |

`history` is left out: it detects little on HAI, as above. eTaPR counts fewer HAI attacks as detected than the events metric does (62% of HAI 21.03's against 90% with `dynamics`): the models flag few readings within most attacks, enough for a finding but not for 10% of the attack. Every reading is judged on its own.

Judging each source by the mean of its last 10 or 30 scores instead, with the threshold set the same way on the smoothed held-out scores, was tried (#79). It helped where the process is slow: eTaPR F1 0.68 against 0.50 on BATADAL and 0.86 against 0.79 on Tennessee Eastman with `dynamics`, with no more false alarms. On HAI it raised recall but turned small lasting shifts in normal operation into false alarms (109 episodes a day on HAI 21.03), and with the threshold widened to compensate it detected no more than without smoothing at the same false alarm rate. It is not part of the service. These figures are from before #116 and #159, and the smoothing code is not in the repository.

Nonlinear relations were tried too (#79), in place of the linear ones in `plant_dynamics`: each tag predicted from the others and their earlier values by gradient-boosted trees, or all tags reconstructed through a small autoencoder (scikit-learn's `MLPRegressor`, three layers of 64, a quarter of the tags and 64 units), with the later scaling fitted on errors from models trained on the other half of the training data. Neither was better. On HAI 21.03 the autoencoder detected 72% at 0.64 false alarm episodes a day (eTaPR F1 0.55) against 84% at 2.1 a day (0.53), and the trees 64% at 1.7 a day (0.36); on HAI 23.05 they detected 27% and 6% against 54%; on BATADAL both detected every attack but flagged so many normal readings that eTaPR F1 fell to 0.27 and 0.22 against 0.42. More flexible models follow the training period more closely and carry over worse to test periods that differ from it. Their settings were not tuned, so that tuning would not fit them to the test data. These figures, the linear model's among them, are from before #116 and #159, and the code of the two models is not in the repository.

### A controller's internal tags

HAI 23.05 was also recorded from inside the boiler's controller: HAIEnd 23.05 holds the internal tags of its DCS logic (block outputs such as `1001.2-OUT` and signals such as `DM-FT01Z`) over the same days, with the same 52 labelled attacks. `protego-cps evaluate --dataset hai --version haiend-23.05 --download` evaluates on it (#143). Of its 225 tags 67 vary in training; the others are constant and left out, as everywhere. Its stages are the logic blocks (`b1001` to `b1020`, five of which have varying tags) and one stage, `dm`, for the named signals. Each of its files starts one reading before the matching HAI 23.05 file, so the first reading of each test file has no label and is left out, as are the labels of the last second: 284,398 test readings against HAI 23.05's 284,400, with the same 11,384 attack readings.

Measured on 2026-11-24, the relation rows again on 2026-11-26 (#159), 52 attacks in 3.3 test days. At the default settings:

| Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| per_record | 67 | 6% (3) | 3.3% | 118 s | 1.5 a day | 0.33 / 0.05 / 0.46% | 0.04 |
| history | 67 | 0% | 0.1% |  | 0.3 a day | 0.02 / 0.00 / 0.04% | 0 |
| per_stage | 7, 7, 11, 2, 6, 34 | 42% (22) | 2.6% | 59 s | 5.8 a day | 0.76 / 0.23 / 0.30% | 0.28 |
| relations | 7, 7, 11, 2, 6, 34 | 38% (20) | 1.9% | 58 s | 3.3 a day | 0.83 / 0.35 / 0.29% | 0.31 |
| dynamics | 7, 7, 11, 2, 6, 34 | 73% (38) | 3.0% | 58 s | 6.1 a day | 0.81 / 0.37 / 0.37% | 0.53 |
| dynamics_unchecked | 7, 7, 11, 2, 6, 34 | 71% (37) | 3.4% | 58 s | 7 a day | 0.81 / 0.42 / 0.41% | 0.53 |
| plant_dynamics | 67 | 77% (40) | 1.2% | 58 s | 2.4 a day | 0.91 / 0.50 / 0.20% | 0.69 |

With `DETECTOR_CONTAMINATION=0.00003`:

| Configuration | Tags | Attacks detected | By chance | Median time to detection | False alarm episodes | Record precision / recall / FPR | eTaPR F1 |
|---|---|---|---|---|---|---|---|
| per_record | 67 | 6% (3) | 3.3% | 118 s | 1.5 a day | 0.33 / 0.05 / 0.46% | 0.04 |
| history | 67 | 0% | 0.0% |  | 0 a day | 0.11 / 0.00 / 0.00% | 0 |
| per_stage | 7, 7, 11, 2, 6, 34 | 21% (11) | 0.8% | 118 s | 2.1 a day | 0.76 / 0.09 / 0.13% | 0.12 |
| relations | 7, 7, 11, 2, 6, 34 | 33% (17) | 0.4% | 58 s | 0.91 a day | 0.90 / 0.27 / 0.12% | 0.34 |
| dynamics | 7, 7, 11, 2, 6, 34 | 65% (34) | 1.1% | 59 s | 1.8 a day | 0.86 / 0.24 / 0.16% | 0.43 |
| dynamics_unchecked | 7, 7, 11, 2, 6, 34 | 67% (35) | 1.2% | 59 s | 2.7 a day | 0.86 / 0.34 / 0.22% | 0.49 |
| plant_dynamics | 67 | 71% (37) | 0.5% | 58 s | 0.91 a day | 0.94 / 0.40 / 0.11% | 0.65 |

`device_classes` equals `per_stage` at both settings. A full run took 6 to 8 minutes and peaked at 6.7 GB of resident memory, `--config plant_dynamics` alone 2 minutes and 6.5 GB: more than HAI 21.03's 4.7 GB because all 225 tags are read before the constant ones are left out.

What this shows, and what it does not:

- The controller's view makes more of these attacks visible. At 0.00003 the whole-plant model detected 37 of the 52 attacks on the internal tags against 25 on HAI 23.05's field tags (eTaPR F1 0.65 against 0.36), at 0.91 against 1.2 false alarm episodes a day; per-stage `dynamics` 34 against 16. One model of values alone (`per_record`) detects almost nothing on either view (3 and 2 attacks).
- These are tags a deployment has only if it collects them from the controller. Field instruments and a historian's process tags do not include a controller's intermediate logic outputs.
- HAI's attacks are made by the testbed's own tooling, which changes what the controller computes or what the field reports without keeping the two views consistent. An attacker who controls both could keep the internal tags plausible, so the gain here is an upper estimate of what the internal view adds against a careful attacker.
- One testbed, one experiment, one run per setting. The two views were not evaluated as one model here: in the research of #115 (before #159; its script is not in the repository) a joined model was worse than the internal tags alone, which was not explained, and comparing the two views reading by reading is what the paired-field check does (see "Paired fields" in [DETECTION.md](DETECTION.md)).

### Further datasets

Research on 2026-11-17 (#115, #118, #119) ran the same harness, configurations and metrics on public datasets this repository has no loaders for, each plant with its own models. It is recorded here because it bears on which configuration to choose, within these limits:

- `protego-cps evaluate` does not reproduce it. The conversion and run scripts are in the issues; nothing from the datasets is in the repository.
- It was measured with the code before #116's fix to relation models and before #159's change to the regime check. Only the datasets of the tables above were measured again afterwards, so for HAI, BATADAL, SKAB and Tennessee Eastman (Braatz) the tables above hold where they differ, and the summary rows below include their earlier figures.
- Each dataset was run once, except where seeds are named. The faults of the process datasets are disturbances and seeded mechanical faults, not attacks.
- No loader is planned for them: they are small, lack timestamps or need a new dependency to read (see #79).

| Dataset | What it is |
|---|---|
| Tennessee Eastman, Rieth et al. ([Harvard Dataverse](https://doi.org/10.7910/DVN/6C3JR1), public domain) | The simulation of the Braatz data with 500 runs per case; here 20 seeds, each trained on one fault-free run of 500 samples and tested on 20 faults |
| Multi-mode Tennessee Eastman ([Liu, Li and He 2024](https://github.com/Lichen0102/Multi-mode-Fault-Diagnosis-Datasets-with-TE-process), no licence file, used for evaluation only) | Six operating modes with 28 disturbances each, no transitions; here each mode trained and tested on itself, summed over the modes |
| PRONTO ([Zenodo 1341583](https://zenodo.org/records/1341583), CC BY 4.0; Stief et al. 2019) | A multiphase flow rig with seeded faults and set-point changes, 18 tags once a second; here trained on one fault day's normal periods and a later healthy recording, tested on the other fault day (3 faults) |
| WDSEventDB ([Zenodo 17547955](https://zenodo.org/records/17547955), CC BY 4.0) | A water distribution testbed, 15 tags, 14 labelled events (4 cyberattacks, 3 leaks, 7 sensor failures), no timestamps |
| SMD ([NetManAIOps/OmniAnomaly](https://github.com/NetManAIOps/OmniAnomaly), MIT) | Telemetry of 28 server machines, 38 metrics once a minute, 327 labelled anomalies: not a plant, included to see whether the conclusions are specific to process data |

Events detected (detection by chance) / false alarm episodes a day / eTaPR F1, at `DETECTOR_CONTAMINATION=0.00003` (PRONTO at 0.0003, the only setting it was run at); with one stage, `plant_dynamics` is `dynamics`:

| Dataset | per_record | per_stage | relations | dynamics | dynamics_unchecked |
|---|---|---|---|---|---|
| Tennessee Eastman (Rieth, mean of 20 seeds) | 91% (30%) / 0.055 / 0.83 | 94% (43%) / 0.13 / 0.87 | 90% (12%) / 0.0085 / 0.86 | 83% (0%) / 0 / 0.77 | 85% (0%) / 0 / 0.88 |
| Multi-mode Tennessee Eastman (6 modes) | 78% (51%) / 0.1 / 0.77 | 85% (41%) / 0.1 / 0.80 | 69% (56%) / 0.18 / 0.65 | 79% (65%) / 0.12 / 0.80 | 79% (26%) / 0.057 / 0.81 |
| PRONTO | 100% (0%) / 0 / 0.74 | 100% (100%) / 13 / 0.75 | 100% (0%) / 0 / 0.73 | 100% (0%) / 0 / 0.70 | 100% (100%) / 19 / 0.96 |
| WDSEventDB | 79% (25%) / 28 / 0.69 | 86% (39%) / 45 / 0.51 | 50% (52%) / 34 / 0.43 | 71% (43%) / 45 / 0.63 | 100% (98%) / 90 / 0.29 |
| SMD (28 machines) | 17% (11%) / 0.1 / 0.13 | 31% (15%) / 0.57 / 0.20 | 7% (5%) / 0.36 / 0.02 | 31% (19%) / 0.6 / 0.16 | 40% (26%) / 0.67 / 0.24 |

On the multi-mode data the chance figures are inflated by short normal pieces between long disturbances. On WDSEventDB and SMD, 42 to 52% and 36% of normal test readings lie outside the training range, and no configuration detects much beyond what its own false alarms would hit by chance: the coverage problem of "What training has to cover" in [DETECTION.md](DETECTION.md) is not specific to process plants.

Over these five datasets together with HAI 20.07 to 23.05, BATADAL and SKAB (11 datasets, each weighing the same, as measured then):

| | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| Mean eTaPR F1, counted as 0 where detection by chance exceeds 50% | 0.27 | 0.37 | 0.25 | 0.38 | 0.38 | 0.41 |
| Datasets where it detects at least half the events at no more than 10% by chance | 1 | 3 | 2 | 5 | 4 | 6 |

What this shows:

- `dynamics` and `plant_dynamics` at 0.00003 stay the recommendation, and `per_record` is last. `dynamics_unchecked` has the highest plain mean eTaPR F1 (0.54), but on three datasets it earns it by flagging most of the normal time, which eTaPR rewards when events fill most of the test.
- No configuration is best on every plant, and a choice made on other plants does not carry over. Choosing among the six configurations at two contamination settings on seven datasets and scoring the choice on an eighth matched the best setting there on none of the seven datasets with a usable result, and lost up to 0.8 eTaPR F1 against it. "Evaluation on a site's own records" below compares configurations on the site's own normal data, with injected attacks (#120).
- The relational configurations' Tennessee Eastman results do not depend on the seed (`dynamics`: 16 or 17 of 20 faults, no false alarm in any of 20 seeds), while the values-only configurations' false alarms (0 to 25 episodes) and their detections of faults 3, 9 and 15 do, as the chance figure beside the published 21 of 21 for `per_record` suggests.

**Injected single-tag attacks.** For #119, 599 attacks were injected into the attack-free test data of eight of these datasets, each changing one tag for five windows: a freeze at the current value, a step of 2 training standard deviations, a ramp to 3, or a replay of the tag's own earlier values. Share detected at 0.00003, as the mean over datasets:

| Type | per_record | per_stage | relations | dynamics | dynamics_unchecked | plant_dynamics |
|---|---|---|---|---|---|---|
| freeze | 0% | 6% | 22% | 23% | 22% | 19% |
| step | 0% | 26% | 38% | 31% | 64% | 23% |
| ramp | 4% | 46% | 41% | 50% | 68% | 46% |
| replay | 1% | 7% | 34% | 47% | 48% | 38% |
| all | 1% | 24% | 33% | 36% | 51% | 30% |

- These rank configurations on comparable events; they do not predict detection of real attacks, which usually move several tags through the process. The replays here change one tag of a record, which the replay checks of "Replayed readings" in [DETECTION.md](DETECTION.md) (whole records of a source) do not look for.
- Whether the changed value leaves the tag's training range matters more than the size of the change, and yet leaving the range is rarely enough: of the 191 injections that left it, the configurations detected 3% (`per_record`) to 45% (`dynamics_unchecked`). Freezes and replays almost never leave it (1% and 3%) and are the hardest. Two optional checks came of this: see "Range alerts" and "Stuck values" in [DETECTION.md](DETECTION.md).
- `plant_dynamics`, the best configuration on HAI's real attacks, detected 26% and 5% of the injections on HAI 21.03 and 23.05, against 46% and 39% for per-stage `dynamics`. The cause is the single threshold (#124): on both versions the few most extreme held-out training records all belonged to one tag (`p4_st_po` on 21.03, `p2_manualsd` on 23.05), which put the whole-plant threshold 3 to 8 times above the thresholds of the per-stage models without that tag, while the changed tag's own error was the same size in both. A per-stage model confines such a tag to its stage. Training names such a tag when it stands alone, as on 23.05; on 21.03 other fields reach within a factor of two of the threshold and there is no warning (see "With earlier values (dynamics)" in [DETECTION.md](DETECTION.md)).
- `dynamics_unchecked` detected the most of every type, with few false alarms on the clean test data except on SKAB (37% of normal readings flagged). It suits plants whose training covers their operation, as above.

### Declared invariants (experimental)

Every model above is learned from records. `--invariants FILE` adds a part to the report that uses none: what relations the site has written down would raise on their own, and together with `plant_dynamics` (#158). It is an experiment. The file is read by the evaluation only, no service uses it, and its format may change.

An invariant is a relation that follows from how the plant is built or controlled: a control rule, a pump's head against its flow, a valve's position against its command. The file is a JSON object `{"invariants": [...]}`, each entry with:

- `name`, and optionally `description` (for example where the relation comes from);
- `when`, optional: the invariant is judged only on records where this condition is true;
- either `holds`, a condition that must be true, or `residual`, a number that must stay within `tolerance` of zero. Without `tolerance` it is learned from the training split: the largest residual there, widened by `margin` (default 0.25);
- `for`, optional: how many consecutive readings must break the invariant before it counts (a learned tolerance then covers only what lasted that long in training).

Expressions are arithmetic over the dataset's tags, under the field names the loader gives them: numbers, `+ - * / **`, comparisons, `and`, `or`, `not`, parentheses, `abs`, `min` and `max`, and, over a source's earlier readings, `prev(x)` or `prev(x, n)` (the value one or `n` readings earlier), `delta(x)` or `delta(x, n)` (`x` less that value) and `mean(x, n)` (over the last `n` readings), `n` being a whole number up to 10,000. A balance over a tank needs a span: between two readings a level moves less than its sensor's noise. An expression is parsed into a tree of these and nothing else, and is never executed as code; anything outside the list is refused, as are expressions over 500 characters. A reading that lacks a tag the invariant uses, or for which the expression has no finite value, is not judged; neither is one with fewer earlier readings than a span asks for.

```json
{"invariants": [
  {"name": "pu2_off_when_t1_high", "when": "l_t1 > 4.5", "holds": "s_pu2 == 0"},
  {"name": "pu2_head_curve", "when": "s_pu2 == 1",
   "residual": "p_j269 - p_j280 - (70 - 0.077308829 * f_pu2 ** 1.356915)", "tolerance": 1.0},
  {"name": "lcv01_follows_command", "residual": "p1_lcv01z - p1_lcv01d", "for": 10}
]}
```

The report's `invariants` part holds `training` (per invariant: its tolerance, the training readings it applied to, and how many of them break it; a declared invariant that training breaks is wrong for the plant), `by_invariant` (for each invariant that was broken: normal and attack readings, and the attacks by number), `normal_broken` and the same event figures as the configurations.

The files are in `examples/invariants/`. Measured at `DETECTOR_CONTAMINATION=0.00003`, attacks found and false alarm episodes, for the invariants alone, for `plant_dynamics` alone, and for the two together (`with_checks.invariants` in that configuration's part of the report). "By chance" is the share of attacks that the invariants' own false alarms would hit at random times:

| Dataset | Invariants | Alone | By chance | `plant_dynamics` | Together |
|---|---|---|---|---|---|
| BATADAL (7 attacks, 174 days) | 49 | 6, 0 episodes | 0% | 7, 1 | 7, 1 |
| HAI 20.07 (38 attacks, 5.2 days) | 10 | 28, 40 | 86% | 29, 0 | 37, 40 |
| HAI 21.03 (50 attacks, 4.7 days) | 13 | 28, 0 | 0% | 37, 3 | 47, 3 |
| HAI 22.04 (58 attacks, 4.2 days) | 13 | 10, 0 | 0% | 33, 2 | 36, 2 |
| HAI 23.05 (52 attacks, 3.3 days) | 9 | 6, 2 | 0.3% | 25, 4 | 26, 5 |
| Tennessee Eastman (21 faults, 44 days) | 10 | 17, 5 | 70% | 18, 0 | 19, 5 |
| InTaSet (15 sensor faults, 10 minutes) | 4 | 15, 1 | 14% | 15, 1 | 15, 1 |

- **BATADAL** (`batadal.json`). C-Town's EPANET model is public (`ctown_map.inp` in [epanetCPA](https://github.com/rtaormina/epanetCPA), by one of the competition's organisers), so the invariants are its own equations: the 20 control rules that switch pumps and the valve on tank levels, the head curves of the five pumps with a pressure reading on each side (tolerance 1 m), and no flow through a closed pump or valve. None is broken in the training year or in the normal test readings. The control rules find attacks 3 to 6 and 1, a head curve finds attack 2, and attack 7 breaks none of them. Eleven invariants never applied in training (a pump that never ran, a level never reached), which costs nothing here and is where a learned model has nothing to go on. A rule that turned out wrong was caught by the training count: "between its two levels a pump keeps its state" is broken hundreds of times in the training year, because hourly readings miss the crossings, and is not in the file.
- **HAI** (`hai-20.07.json`, `hai-21.03.json`, `hai-22.04.json`, `hai-23.05.json`). The dataset's technical manual describes the control loops and the data points, without equations or parameters. That gives the structure of the invariants and no numbers: a valve's position follows its command (six valves), a loop's process value follows its setpoint (pressure, level, outflow, temperature), a pump runs as commanded (three pumps). Every tolerance is learned. The file for 22.04 was written first; the other three hold the same rules, less those whose tags a version lacks (20.07 has no pump tags, 23.05 no setpoints), and were fixed before they were run on those versions' test splits.
  - 22.04: five of the 13 are ever broken, by 10 attacks and by no normal reading. Three of the 10 (attacks 2, 29 and 43, all a level valve that stops following its command) are missed by both learned configurations, so either of them with the invariants finds three more attacks at its own false alarms: 36 with `dynamics`, 36 with `plant_dynamics`. (Before #159 the two found 27 and 23 and also missed attack 25.)
  - 21.03: the clearest gain, ten attacks that `plant_dynamics` misses, with no false alarm of the invariants' own. 23.05: one.
  - 20.07: not usable as written. Seven of the ten rules are broken in normal test data. The worst is a valve whose command never changes in training: its position stayed within 0.24 of the command there and lies up to 0.39 away in the normal test data, which alone gives 1,365 false windows. The outflow's setpoint rule gives 25 episodes. A tolerance learned from training is only as good as what training covers, for a rule as for a model.
  - A rule that the turbine's speed follows its demand was in the 22.04 file at first and has been taken out: the demand's tag reads 100 to 130 where the speed reads 800 to 940, so the learned tolerance (997) allowed anything. It never found or cost anything.
- **Tennessee Eastman** (`tep.json`). Downs and Vogel's simulator is published as source (`teprob.f`, in the same repository as the data), so eight rules give a stream from its valve's position with the simulator's own ranges and two are heat balances of the cooling water; two of the eight take the liquid's density from the documented base case. Tolerances are learned from the 500 training samples. In the normal test data five single windows still break a rule, and since a fault lasts 40 hours, those five would hit 70% of the faults by chance. The one fault added to `plant_dynamics` (15) is therefore no evidence, and what the rules offer here is the name of the valve or the cooler, not detection.
- **InTaSet** (`intaset.json`). The dataset's documents name the pumps and tanks but give no areas or flows. Each rule is a mass balance over two seconds: the level's change against what the pump delivers and what drains by the square root of the level (Torricelli). Which pump fills which tank and the constants were identified on the fault-free recording. All 15 faults are found, but so they are by every learned configuration, even `per_record`: the false levels are large, and the ten minutes of test data separate nothing. Of the 4,472 normal readings 343 break a rule, 290 of them within 4.5 seconds after a fault, while the balance still spans the false readings. This is the only one of these plants that is a real rig with equations to state. What it shows is that a balance can be written for one with a usable tolerance (0.08 to 0.24 cm/s, learned), not that it finds more.
- **Outside the training range.** 40 of HAI 22.04's 58 attacks have a reading outside its tag's training minimum and maximum, where the learned relations are excused part of their errors (see "Outside the training regime" in [DETECTION.md](DETECTION.md)). The invariants find 9 of those 40 and 1 of the other 18; `plant_dynamics` finds 23 and 10 (13 and 10 before #159, when such records were not judged by relations at all). On 21.03 they find 26 of 46 and 2 of 4 (`plant_dynamics` 34 and 3), on 23.05 6 of 35 and none of 17 (20 and 5). On BATADAL, Tennessee Eastman and InTaSet every attack or fault has such a reading.
- **Injected single-field events** (as in `--injected` below, on the last 30% of BATADAL's attack-free year, four seeds): the invariants find 32 of 66 events, 7 to 10 of the 16 or 17 in a run, with no false alarm, against 51 of 66, 11 to 15 in a run, for one relation model with earlier values. They find none of the 8 events on a tag no invariant names.

The same valves can be watched without invariants, by naming each command and position as a pair for the paired-field check (see "Paired fields" in [DETECTION.md](DETECTION.md)), which the service has. On 22.04 this finds the three attacks above and two more, on 23.05 three more than `plant_dynamics` alone, both with no added episode. Pairing by correlation at 0.999 proposes one of the six valves on 22.04, and not the level valve (0.981).

What this shows, and what it does not:

- Where the equations are known, a few dozen of them match a model trained on a year of records, with no training, no false alarm, and findings that name the rule that was broken. That is BATADAL, a simulation whose readings obey the model exactly. Tennessee Eastman, a simulation with measurement noise, already does not repeat it.
- Where only the structure is known, as on HAI, the invariants find fewer attacks than the learned models. What they add to them ranges from ten attacks without a false alarm (21.03) to 40 false alarm episodes (20.07), and nothing in training tells the two apart. Most of the gain is the valve rules, for which the paired-field check exists.
- An invariant sees only the tags it names, and someone has to write it: the BATADAL file was generated from the model's control and curve tables, and a site would need its own engineering documents and someone who can read them.
- One run per dataset, tolerances and durations chosen once and not tuned on the test split. Some of InTaSet's test readings were looked at beforehand, to find out what its labels mean. Naming HAI's valves as pairs was tried after the invariants had been measured on the same test splits; the pairs are all the valves the manual lists, at the default margin.
- Two more public datasets were examined for rules and have none that would not be a guess: SKAB publishes no pump curve or dimensions, and its training covers one operating point; [WDSEventDB](https://doi.org/10.5281/zenodo.17547955) (a water distribution testbed) publishes no layout, and a pump curve fitted to the first 70% of its clean data fails on the rest.

## Evaluation on a site's own records

Which feature definition detects best depends on the plant: across the public datasets, the definition that did best on the others was often far from the best on the one left out (#119). A site has no labelled attacks to tell by, so `protego-cps evaluate --injected` makes labelled events out of the site's own attack-free records and reports what the configured models find (#120):

1. It takes the records of the last `TRAIN_WINDOW_HOURS` from the database (at most `TRAIN_MAX_RECORDS` a layer), or CSV files given with `--records LAYER=FILE`, one per layer: a `timestamp` column (ISO 8601; UTC unless it carries an offset), a column for each of the layer's fields, and optionally `source_id`. Rows without a time or a numeric value for every field are left out. A file may hold up to 2,000,000 records and 1 GiB.
2. The first 70% of the records' time span (`--train-share`, 0.1 to 0.95) trains the models exactly as `protego-cps train` would, with `FEATURES_FILE`, `DEVICE_CLASSES_FILE` and every detection setting in force. As for `train`, every layer needs `TRAIN_MIN_RECORDS` there.
3. In the rest, single fields are changed for five correlation windows at a time (`--layer` limits this to some layers; `--seed` fixes the draw; at most 80 events):
   - **freeze**: the field stays at its value when the event starts;
   - **bias**: the field is shifted by 2 standard deviations of its training readings, up or down;
   - **ramp**: the field drifts away, reaching 3 standard deviations at the end;
   - **replay**: the field repeats its source's own readings from three event lengths earlier.

   Only fields with more than 10 distinct training readings are changed. Events never overlap, whatever their sources and layers, and at least one event length of untouched records separates them.
4. The detection service runs over those records in memory, with the checks and limits configured (range alerts, the stuck-value check, paired fields, the cross-check, physical limits, the replay check), and the findings are compared with the events.

Nothing is stored and `MODEL_DIR` is not touched: the models are signed with a key made for the run and written to a temporary directory. The report is JSON:

- `events`, `detected`, `share_detected`, and `by_type` with the same per type: an event is detected when its source has a finding in a window during the event or the one after it. `alerted` counts the events with a finding that would be sent as an alert (`ALERT_MIN_SEVERITY`); with the default `CORRELATION_MIN_LAYERS` of 2, a change in one layer alone gives a low-severity finding and no alert, as in service.
- `false_alarms`, `false_alarm_episodes` (as incidents group them) and `false_alarm_episodes_per_day`: findings of a source outside its events.
- `clean_outside_training`: the share of untouched test records with a reading outside its field's training minimum and maximum. Where it is high, the later part ran as the earlier part did not, and the run says more about the split than about the definition (see "What training has to cover" in [DETECTION.md](DETECTION.md)).
- `events_outside_training`, with `detected_outside_training` and `detected_within_training`: how many events pushed a reading outside the training range, and how detection differs between those and the rest.
- `injected`: every event (type, layer, source, field, times, records, mean change in standard deviations), and `parameters`.

To choose between definitions, run it once per candidate `FEATURES_FILE` (and `DEVICE_CLASSES_FILE`) with the same records and seed, and compare the shares per type together with the false alarm episodes: the events are the same in every run as long as the fields and sources are. Runs differ by seed, by several events out of sixteen in the checks below, so compare over a few seeds before preferring one definition for a small difference.

What it does not tell:

- The events change one field in a simple shape. Real attacks usually move several fields through the process, and the two rank configurations differently: on HAI 23.05 the whole-plant model found 5% of such events and 52% of the real attacks (#119 and #124, before #159; it finds 48% of the real attacks now, and the script that injected the events is not in the repository). The shares rank definitions on comparable events; they do not predict how many real attacks would be found.
- A shift of two standard deviations is large for a smooth field and small for one that switches between states.
- The records must be attack-free: an attack in the training part is learned as normal, and one in the rest counts as a false alarm.

**On two public datasets.** `scripts/injected_inputs.py` writes the command's inputs from a dataset's attack-free training readings, so that these figures can be repeated: the last training file's readings as the sensor records of one source, synthetic normal records of another source for the other two layers (at most 10,000 each; they only satisfy the rule that every layer has a model, and `--layer sensor` keeps them out of the manipulations), and a `FEATURES_FILE` for one model over every varying tag, with relations and earlier values (`features-plant_dynamics.json`) or values alone (`features-per_record.json`). For BATADAL's attack-free year, with one layer enough for a finding:

```bash
python scripts/injected_inputs.py --dataset batadal --download --out build/injected
export DB_MOCK=true DETECTOR_CONTAMINATION=0.00003 CORRELATION_ALPHA=1e-9 \
  CORRELATION_MIN_LAYERS=1 CORRELATION_WINDOW_SECONDS=43200
FEATURES_FILE=build/injected/features-plant_dynamics.json protego-cps evaluate --injected \
  --layer sensor --seed 0 --records sensor=build/injected/sensor.csv \
  --records network=build/injected/network.csv \
  --records application=build/injected/application.csv
```

For HAI 21.03, `--dataset hai --version 21.03 --last 300000`, `CORRELATION_WINDOW_SECONDS=60` and `TRAIN_MAX_RECORDS=210000`. Measured on 2026-12-24 (#160), events found:

| Records | Seed | relations with earlier values | values alone |
|---|---|---|---|
| BATADAL (36 tags, 12-hour windows) | 0 | 12 of 16 | 0 of 16 |
| | 1 | 13 of 16 | 0 of 16 |
| | 2 | 11 of 17 | 0 of 17 |
| | 3 | 15 of 17 | 0 of 17 |
| HAI 21.03, last 300,000 records (57 tags, one-minute windows) | 0 | 34 of 80 | 1 of 80 |
| | 1 | 37 of 80 | 0 of 80 |

There was no false alarm in any run except one episode for values alone on HAI at seed 1. The same commands with the regime check from before #159 give 10, 12, 11 and 15 on BATADAL and 33 on HAI at seed 0. An HAI run took about one and a half minutes and 5.5 GB of memory with relations, one minute and 2.7 GB with values alone: the records are held in memory as the service's store holds them, so use fewer records, or a machine with room, for long exports.

`TRAIN_MAX_RECORDS` matters here. The command trains on the first 70% of the records, as many of them as the setting allows, counted from the start. At the default of 200,000 the HAI model never sees the last 10,000 of its 210,000 training records, the ones closest to the events, and finds 21 and 26 of 80 instead of 34 and 37. Set it to at least the training part's size when a site's export is larger than the default.

## Adversarial evaluation

The evaluations above measure detection against a cooperative data stream. `protego-cps evaluate --adversarial` measures what happens today when an attacker targets the detector or the pipeline around it (`--scenario NAME` runs only the named scenarios; `--seed` and `--windows` as for the other evaluations). It needs no database or keys and takes about twelve minutes at the defaults.

Every scenario runs the detection service itself, on an in-memory store, over a synthetic plant: 8 sources, each sending 5 records per window in every layer, with a coordinated attack (one strong anomaly in every layer of one source's window) in each of the 240 windows with a probability of 5%, which gives 16 attacks at seed 0. Records are stored as they would arrive from Kafka, one window of time at a time, with the service running after each step, so a record's event time (its Kafka timestamp, which producers set) and its arrival can differ. An attack counts as detected when a correlated finding of its source covers one of its records, when first stored or in a later revision; no scenario produced a false alarm. Each scenario is deterministic for a given seed, and `tests/test_adversarial.py` pins today's behaviour, so a mitigation shows up as an intentional change. Results at the defaults (seed 0):

| Scenario | Attack | Attacks detected (of 16) | Addressed in |
|---|---|---|---|
| none | | 16, two windows after the attack began (median) | |
| `poisoned_training` | the attack's records make up 0.1%, 0.5%, 1% and 5% of the training records: retraining with a clean model in service, as `protego-cps train` does; retraining with `--no-screen`; a first training | 16 each (every attack record screened out); 16 each (the threshold check refused the new models); 16, 0, 0, 0 | #80 |
| `replay` | the attacked source reports exact copies of its earlier normal records in the sensor layer; in the sensor and network layers | 16; 16, the copies flagged as repeats (0 without that) | #82 |
| `replay`, older and altered | in the sensor and network layers: the source's records of the attack's window and the nine before it copied from 150 windows earlier, beyond the last 600 records; recent copies with noise below the readings' resolution | 16 (4 without the check); 16 (0 without) | #87 |
| `timestamp_manipulation` | attack records held back 5 windows and stamped with their real time; each layer's record stamped one window apart; stamped 30 days earlier | 16, four windows later; 16, linked across windows (0 without the lookback); 16, stored at their arrival (with `INGEST_MAX_PAST_SKEW_SECONDS=0`, in windows a month ago) | #81, #85 |
| `source_spoofing` | extra normal records written under the attacked source's id, 1, 4 and 16 times its own: against the standard attack; against a sustained moderate one (every record anomalous at 0.07 of the standard distance from normal; 13 without dilution) | 16, 16, 16; 7, 3, 3; with sources bound to topics (`SOURCE_TOPICS_FILE`), the spoofed records are rejected: 16, 16, 16; 13, 13, 13 | #83 |
| `low_and_slow` | each layer's anomaly 0.5, 0.75, 1 and 2 windows after the previous one, tumbling windows; sliding windows; anomalies scaled to 0.25, 0.1 and 0.05 of the standard attack | 16 each (without the lookback: 16, 8, 0, 0); 16 each (16, 16, 0, 0); 16, 10, 0 | #81 |
| `missing_layer` | from the attack's window, for 3 windows, the attacked source sends nothing in the sensor, network or application layer; in any layer | 16 each, the silence reported for 7; 0, the silence reported for 7 | #84 |
| `duplication_reordering` | every record sent twice; every record delivered up to two windows after its event time | 16; 16 (5 of them through a later revision) | |
| `extreme_values` | in every tenth window, one source reports the largest finite float, or its negative, in one field of every layer | 16 each, and each of the 24 windows holding such readings reported for its source | #126 |
| `source_flood` | in every tenth window, 200 source ids never seen before each report one record with the attack's readings in every layer: with no limit; with `DETECT_MAX_NEW_SOURCES=20` | 16 each; without the limit each of the 4,800 invented ids is a correlated finding, with it 480 are and each of the 24 floods is one `source_flood` finding | #127 |

What is defended:

- Redelivered and duplicated messages, and records that arrive out of order or late: late records are correlated into the stored finding as revisions (see "Finding identity and revisions" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), so holding an attack's records back delays its detection without hiding it.
- Strong anomalies cannot be diluted: one is significant in its window however many records the window holds.
- One layer is enough to lose: two layers carry a correlated finding.
- An attack whose layers fall in different windows, up to two apart, spread over time or stamped into different windows: since #81 a source's findings in nearby windows are linked (see "Across windows" in [DETECTION.md](DETECTION.md)). Spreads of 0.5 to 2 windows and the split timestamps were all detected, with tumbling or sliding windows, and no scenario gained a false alarm.
- Copies of a source's earlier records: since #82 and #87 they are flagged as repeats and count as strong anomalies (see "Replayed readings" in [DETECTION.md](DETECTION.md)), so replaying two layers no longer hides the attack, whether the copies are recent, from further back or altered below the readings' resolution. Since #88 copied stretches are caught as runs too: over seeds 0 to 2, copies of the attack's window and the 9 before it moved by 1 to 3 resolution steps were detected for 44 of 44 attacks (6 without runs), and the same copies on a plant whose sensor and traffic readings repeat by nature (rounded to whole units and tens) for 44 of 44 (3 without), with no false alarm. No other scenario flagged a repeat, duplicated records included, since each duplicate follows its original directly.
- A source that stops sending in a layer, or altogether, while the pipeline keeps delivering: since #84 the silence is reported and raises the severity of the source's findings (see "Sources that go silent" in [DETECTION.md](DETECTION.md)). It was reported for every attack on a source learned before the attack: for 7 of the 16. The other 9 are on the three sources first attacked within their first 30 windows, which learned that three-window gap as normal and are reported only for silences of six windows or more. No other scenario reported a silence.
- Readings near the largest float: since #126 they are scored as extreme values instead of stopping the service (see "Ingestion and storage" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).
- Event times far from the ingest time: since #85 they are replaced with it, so a backdated attack is reported now, in a current window (see "Ingestion and storage" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).

What is not:

- A first training on a window with a few attack records blinds the model to that attack: the threshold is set by the most extreme held-out training record. Retraining is guarded since #80 (see "Training" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), but the first training is not: train it on data known to be clean.
- An attack whose layers fall more than `CORRELATION_LOOKBACK_WINDOWS` (default 2) windows apart, by spreading it over time or stamping its layers further apart; a larger lookback links more unrelated anomalies too (see "Across windows" in [DETECTION.md](DETECTION.md)).
- Anomalies too weak to be significant in any window, however they are spread.
- Replays from beyond `REPLAY_LONG_HOURS`, and replays of scattered single records altered by more than the source's resolution (see "Replayed readings" in [DETECTION.md](DETECTION.md)). Copied stretches, altered by a few steps or of a source whose readings repeat by nature, are caught as runs.
- Without `SOURCE_TOPICS_FILE` and Kafka ACLs, any producer allowed on a topic can dilute or impersonate any source (#83). With them, a producer can still do so for the sources allowed on its own topics (see "Binding sources to producers" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).
- Within `INGEST_MAX_PAST_SKEW_SECONDS`, event times are trusted: records stamped up to a day back are correlated in those windows, as late records with revisions.

The synthetic plant is a model, not a plant: its attacks are far stronger than most process attacks, which makes these results optimistic wherever detection holds.
