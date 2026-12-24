# Detection reference

How the models, the optional checks and the correlation work, and every setting that shapes them. Deployment and operations are in [DEPLOYMENT.md](../DEPLOYMENT.md); how detection was measured is in [EVALUATION.md](EVALUATION.md), with a summary in [RESULTS.md](RESULTS.md).

## Detection models

Each layer has one shared model file (`<layer>_model.skops`), plus optional per-class model files (see "Device classes"), each holding a fitted scikit-learn pipeline in skops format:

1. Feature derivation by name from the layer's feature definition (see "Measurement fields and features"), for example the mean and spread of the three sensor readings.
2. Median imputation of missing values.
3. With `"relations": "linear"` in the feature definition, each field replaced by how far it is from what the other fields imply (see "Relations between tags").
4. Robust scaling, fitted on the training data. A constant column scales to zero rather than producing NaN.
5. With relations and `lag` features, each scaled error divided by its training reach (see "With earlier values (dynamics)").
6. The detector.

The detector (`deviation`, the only one) scores a record by its most deviant feature: after robust scaling each feature is its distance from the training median in interquartile ranges, and the score is the largest of these. A record is anomalous when that distance exceeds what `DETECTOR_CONTAMINATION` (default 0.0003) of the held-out training records reach. One tag far outside its normal range is enough however many other tags behave normally, which is what most process attacks look like, and it says which feature it was. A strong anomaly (significant on its own in correlation) deviates twice as far as the most deviant held-out record.

Two earlier detectors, Isolation Forest and One-Class SVM, were removed (#156): Isolation Forest scored the whole feature vector at once, which dilutes a deviation in one tag among many and flags operating points not seen in training, and it measured much worse on the public datasets (see "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md)); One-Class SVM was never measured there. `DETECTOR=isolation_forest` or `one_class_svm` is refused at start, and a model trained with either is refused when loaded, both with a message that says to retrain.

Calibration holds out the last 20% of each source's training records in time, not a random 20%: the model is judged on data that comes after what it was fitted on, as production data does, so drift during the training period shows up in the measured false positive rate. The detector is fitted on the first 80% only and its threshold set on the last 20%. With fewer than 250 training records in total no records are held out, and the model is calibrated on the records it was fitted on. A threshold of 0.0003 rests on the most extreme few held-out records unless training holds tens of thousands of records per source; with less data the share of flagged records is less certain.

Use one feature definition per group of tags that belong together. With relations, a group can be a whole plant whose stages are coupled: on HAI, one relation model with lag features over every stage's tags detected as many attacks as one per stage (124 against 125 of 198), at about half the false alarms (see "What this shows" under "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md)), because a tag is often best predicted from another stage's. Its cost grows with the square of the number of tags and their earlier values, and a definition holds at most 128 fields. For plant tags, relations with lag features (see "With earlier values (dynamics)") and `DETECTOR_CONTAMINATION=0.00003` were the most dependable across the public datasets, including held-out ones: they detected the most, or nearly the most, on HAI at no more than 2.4 false alarm episodes a day, and did not fail where values alone worked. Keep their default check of the training regime (see "Outside the training regime"). Judging each tag by its own range alone (no `relations`) is simpler but detected far fewer attacks on HAI 22.04 and 23.05 and flagged 9% of normal Tennessee Eastman readings. Whatever the model, check the share of records it flags on recent normal data from the plant before relying on it. One deviation model over every tag of a plant with history features can fail: on HAI 21.03, 22.04 and 23.05 it detected at most 9% of attacks, because one tag that varies more in the held-out period than before sets the threshold for all. Stages with different tags can each be a device class with its own fields within one deployment (see "Classes with their own fields").

The whole pipeline is fitted at training time and saved together, so detection transforms new records exactly as training did. Without history features a record's score depends only on that record; with them, also on its source's earlier records. The signed manifest next to it records the layer, device class (none for shared models), feature definition and names, detector settings, calibration, the range of each field in training (see "Outside the training range"), the sources whose replayed readings are flagged (see "Replayed readings"), and the id and time range of the training records. Loading a model for the wrong layer, or one trained on other fields, history features or `relations` settings, is refused with a message asking to retrain.

### Outside the training range

A model knows only the operation its training data covered. Each model records the range of each of its fields in training, computed as relation models compute their regime (each field between its 0.05th and 99.95th percentiles, widened by a tenth of that span each side), and the detection service counts the records with any reading outside it in `protego_records_outside_training_total{layer}`. The first such records after a model is loaded are logged once, at INFO. Missing readings never count.

This is a signal for the operator, not a change in judgement: a values-only model still judges such records by how far they are from the training median, and a relation model excuses the part of each relation error that the readings outside can explain (see "Outside the training regime"). A record outside the range may be an attack or a new way of running the plant; the count says that the model is judging operation it has not seen. A small share outside is common, since training rarely covers every state a plant passes through: on the public datasets, 15% of Tennessee Eastman's and 18% of BATADAL's normal test readings, where the recommended models work, against 1.3% on HAI 21.03 and 92% on SKAB, where no model trained on that session can judge the experiments.

Changing how values-only models judge these records was evaluated and not adopted (#75), on `per_record`, `history` and `per_stage` across SKAB, Tennessee Eastman, BATADAL and HAI 20.07 to 23.05 (figures measured before rolling features were made exact in #109, which changed `history` and `per_stage` on HAI):

- Raising a record's threshold by how far its most outside reading lies beyond the range lost attacks wherever it removed false alarms. At one times the distance, in spans of the range, it cut SKAB's false alarm episodes from 58 to 12 but detected 12 of 34 anomalies instead of 34 (73% by chance), and it detected 23 of HAI 21.03's 50 attacks instead of 33 with `per_record`, with the same false alarms. At ten times, and when such records are never flagged, detection fell further: `per_stage` detected 24 instead of 44 on HAI 21.03 either way, and 17 (ten times) or 14 (never flagged) instead of 21 faults on Tennessee Eastman.
- Marking findings whose anomalous records are all outside the range would not tell operators which to trust: the mark was as common on attacks as on false alarms. With `per_stage` on HAI, 15 of 82 false alarm episodes would carry it, and so would every finding of 24 of the 89 attacks detected. On SKAB every false alarm and every detected anomaly would.

An attack that drives a tag outside its normal range is what values-only models detect, so the judgement stays as it is, and the count and warning below are how operation outside the range is reported.

So the service warns about a source only when the move lasts: once at least `TRAINING_RANGE_WARN_SHARE` (default 0.5) of the source's records over the last `TRAINING_RANGE_WARN_MINUTES` (default 60) of its event time were outside the range, its records cover that whole period, and there are at least 30 of them. The warning names the layer, the source, the share and the fields most often outside, once; the source is logged as back within the range (INFO) when its share falls below half the threshold, and is warned about again if it moves again. `protego_sources_outside_training{layer}` counts the sources warned about now. A source sending fewer than 30 records per period is never warned about. Loading a new model for a layer starts its sources afresh.

A warned source may be an attack that drives readings out of range, or the plant running a new way; the warning says to retrain only if it is the latter. On the public datasets, replaying the attack-free test data with the defaults (`normal_sources_warned_outside_training` in `protego-cps evaluate --dataset`, each process stage being one source over time): the SKAB testbed is warned about, as it runs outside its training range almost throughout; so is one of HAI 21.03's four stages, P1, which ran entirely outside its range for about an hour (`p1_pcv02z`, the valve position that also leaves the range on HAI 20.07), while the other three never exceed 15% in any hour; Tennessee Eastman and BATADAL are never warned about, but only because they record every three minutes and every hour, too rarely to reach 30 records in an hour. Watch the share of records outside the range (`protego_records_outside_training_total` divided by `protego_records_scored_total`) as well: when it rises and stays up, retrain on data that covers the new operation.

Relation models check their own regime on the records their relations were fitted on (the first 80% of training in time, for the deviation detector), including the earlier values of lag features, so more records count as outside the regime for them than this count suggests: on HAI 21.03's stage P2, 13% of normal readings against 0.4% outside the training range. This is deliberate (#73). Computing the regime on all training records and on the fields only brings P2 down to 0.4%, and with `dynamics` detected more attacks on HAI 20.07 (66% against 53%), HAI 21.03 (94% against 84%) and BATADAL (5 of 7 against 4), the same on HAI 22.04 and Tennessee Eastman; but it halved detection on HAI 23.05 (21% against 42%), with more false alarm episodes there and on HAI 20.07. On HAI 23.05 under 1% of normal readings are judged by their values either way: the check on earlier values pays off during attacks, when it is what sends attacked records to be judged by their values. These comparisons were made before #159, when a record with a reading outside the regime was judged by its values in every field, and with a changed regime rule that is not in the repository, so they cannot be repeated with the shipped command.

Models trained before the range was recorded keep working and report nothing outside it; the service logs once that retraining enables the count. `protego-cps evaluate --dataset` reports the share of normal test readings outside the training range as `normal_outside_training`.

#### What training has to cover

A model that has not seen a way of running the plant cannot judge it, and no configuration or transformation that was tried changes that. This was measured on public data from plants that run in several ways (#115, #118; "Further datasets" under "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md) says what these measurements are and are not):

- **A mode absent from training is flagged as a whole.** On six operating modes of the Tennessee Eastman process (the multi-mode data of Liu, Li and He, IEEE Transactions on Industrial Informatics 20(4), 2024), every configuration trained on one mode flagged essentially all normal readings of every other mode, in all 30 pairs, with 100% of them outside the training range. Training on five modes and testing the sixth failed too: `dynamics` flagged 87% of the held-out mode's normal readings, and the other configurations 20% to 100%.
- **Training over all the modes works, with one model.** One `dynamics` model trained on all six modes detected 129 of 168 disturbances with 5 false alarm episodes in 216 normal hours, against 133 and 12 for six models each trained on its own mode. Models per mode, or something choosing among them, would add little. Values-only models lose more from pooled training (`per_record`: 55 of 168 against 131), since one range has to hold every mode.
- **Normalising per regime and a moving baseline are not remedies.** Standardising readings within regimes found by k-means was worse in every setting. Subtracting each tag's mean over the previous readings made an unseen Tennessee Eastman mode usable, but that data has no transitions. On a real flow rig stepping through about 20 air and water flow settings in four hours (PRONTO, Cranfield University; Stief et al., Journal of Process Control 79, 2019), `dynamics` raised a finding in 51% of one-minute windows, in 27% with a 10-minute baseline and in 55% with a 30-minute one, and the baseline spoiled the one case that worked without it (1.7% of normal readings flagged became 37%).
- **Another day at the same set points is enough; another season, or other set points, is not.** On that rig, trained on one day's normal periods together with a healthy recording from nine months later, and tested on a day four days earlier at the same two flow settings, `relations` and `dynamics` detected all 3 seeded faults with no false alarm and flagged 1 to 2% of normal readings. Trained on the later recording alone, every normal reading was outside the training range and every configuration flagged everything. The reverse direction failed as well: the other day's normal periods lacked one flow setting and the transitions of the day tested.
- **Training on a sweep of set points can blind a model.** Trained on the four-hour sweep, every configuration detected none of the 7 faults and raised no alarm. Part of the cause is where the threshold is set: on the last fifth of the training records in time, which here were flow settings the model had not been fitted on, so their novelty set the threshold (#123). Holding out every fifth stretch of the training period instead of the last fifth was measured on the repository's datasets and not adopted: on HAI 20.07 to 23.05 the whole-plant model then detected 15, 29, 14 and 6 attacks where it detected 25, 40, 23 and 27 with the last fifth (per-stage `dynamics` 29, 36, 25 and 12 against 28, 42, 27 and 14; all before #159), with fewer false alarms; BATADAL lost detections in three of four configurations, and Tennessee Eastman and SKAB hardly changed. The last fifth stays: it is what comes closest to the data a model sees next. A training window that ends in settings its earlier part never visited is a matter of training coverage, as above.

So train on a period that contains every way the plant is run on purpose (each mode, product or set point, and the transitions between them), recent enough that slow drift has not moved the readings. Nothing in a training window shows what it lacks; the count and the warning above are how that comes to light, and when the plant is running as intended the answer is to retrain on a window that includes the new operation.

### Replayed readings

An attacker who reports an earlier normal record of a source, copied, instead of what is happening, is invisible to every model in that layer: the copy looks normal. Readings of most sources carry measurement noise, so once anything has changed they never repeat exactly; a source with few, quantised or discrete readings (valve states, setpoints) repeats them as a matter of course.

Readings are compared at the resolution the source shows in training: each field rounded to the finest decimal step of its non-zero training readings (0 lies on every grid, so it says nothing about the resolution; a field that is always 0 gets the finest step), so a copy altered by less than half a step, below what the source can report, still matches. Models trained before this rule (#106) learned the step from all readings, so a field often exactly 0 got the finest step and was compared exactly; they keep that step, and `train --reproduce` learns their check again by the rule they were trained with. Retrain to apply the current rule. A record repeats an earlier one of its source when the rounded readings are equal, the event times differ (a record delivered twice keeps its time; a replay does not), and the record just before it was different (a reading that holds steady is not a replay). The earlier records it is compared with are all of the source's last `REPLAY_LOOKBACK_RECORDS` (default 600), and those of the last `REPLAY_LONG_HOURS` (default 24) hours, of which one in 16 is kept, chosen by its content so that a replayed copy is chosen exactly when its original was: a replay of n records from further back is caught with probability 1 - (15/16)^n, about one in two for 10 records, 99.8% for 100.

`protego-cps train` learns, per model, which sources to judge: those with at least 100 training records of which none repeats an earlier one by that rule, comparing with every record of the horizons. The judged sources (at most 10,000), each field's resolution and the horizons are signed with the model. The detection service then flags a repeated record of a judged source that lies within the model's training range: a replayed record is a copy of normal operation, and operation the model never saw is reported as outside the training range instead. A repeated record is a strong anomaly in its layer, so it makes the layer significant in its window; the finding's per-layer `repeated` counts such records. `protego_records_repeated_total{layer}` counts them, and each detection cycle with any logs one warning naming the sources.

Measured on the public datasets (each process stage a source, judged on its training data, the test data compared after it): the stages with continuous readings were judged and none of HAI 20.07 to 23.05's normal test readings, nor Tennessee Eastman's or SKAB's, was flagged; HAI's stage P3 and two of HAI 23.05's three extra stages (two or three tags each), and BATADAL's valve stage, repeat in training and are not judged. BATADAL's pump stage (15 tags, hourly) flagged 6 normal readings in 174 days, all within its last 600 records. Two of the datasets repeat themselves: HAI 21.03's second test file holds 12 hours of the training data, and some of SKAB's experiments share readings, in both cases at the same timestamps; requiring different event times keeps them from being flagged.

Limits:

- A replay of records older than `REPLAY_LONG_HOURS` is not flagged; nor is a short replay from beyond the last 600 records, unless one of its records was kept (one in 16); nor is a source that is not judged, including one first seen after training (retrain to judge it). Copies altered by more than half the source's resolution, and replays of sources that repeat by nature, are caught only as runs (below).
- Each judged source keeps 16 bytes for each of its last 600 records (9.6 KB) and for each record kept from the last day, one in 16 (at one record a second, 5,400 records and 86 KB; at most 50,000 per source), for at most 10,000 sources per layer: at one record a second and the bound, about 1 GB per layer. Lower `REPLAY_LONG_HOURS`, or set it to 0, where that is too much. After a restart the memory is loaded again from the stored records of the horizon, at most 1,000,000 records per layer.
- A model trained before this check, or with `REPLAY_LOOKBACK_RECORDS=0`, judges no source; one trained when only exact copies of the last 600 records were compared (before #87) keeps that behaviour until retrained.
- A producer that sends a record again as a new message with a new timestamp, after other records of its source, makes it a repeat. With its original timestamp it is not, and Kafka's own redelivery is stored once (see "Ingestion and storage" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).

#### Runs: repetitive sources and altered copies

Two replays escape the rule above: one of a source whose readings repeat by nature (it is not judged), and one whose copies are altered by a step of the resolution or more (no reading repeats). Both copy a stretch of the source's records in order, so they are caught as a run: consecutive records each matching the record a fixed number of records earlier (1 to `REPLAY_LOOKBACK_RECORDS`), on every field, exactly or within `REPLAY_TOLERANCE_STEPS` (default 4) resolution steps. A run's score is how many of its records change from the one before, so a source holding steady scores nothing however long it holds.

`protego-cps train` learns, per source with at least 100 training records, the highest score its training records reach either way (its ceiling), and signs the ceilings with the model; a source whose runs score more than 50 in training (a strictly periodic one) is not run-judged that way. The detection service flags a record ending a run that scores more than twice the ceiling and more than 2 above it, as a repeat: a strong anomaly, counted in `repeated`. The margin allows for the detection service seeing many more pairs of records than training did, and so chance runs a little longer than training's.

Measured with the defaults, through the check as implemented (each process stage one source, learned on the first 200,000 training records, the whole test split followed in order), and with 20 replays per stage of 300 normal test records by a copy of those 300 to 600 records earlier, unchanged or with every reading moved by 1 to 3 resolution steps:

| Dataset | Normal readings flagged | Replays caught, unchanged | Replays caught, moved 1 to 3 steps |
|---------|-------------------------|---------------------------|-------------------------------------|
| HAI 20.07, 21.03, 22.04, 23.05 (4 to 7 stages; 273,016 to 427,073 normal readings each) | none | 20 of 20 in every stage, P3 and 23.05's x1001 and x1003 included (before: those 0), except x1002, below | 20 of 20 in every stage (before: 0) |
| BATADAL (4 stages, 3,685 normal readings each) | 6 in the pump stage, in 2 windows, all by the single-record rule as before; none by runs | 20 of 20 in every stage, the valve included (before: valve 0) | 20 of 20 in every stage (before: 0) |
| Tennessee Eastman (4,320 normal readings) | none | too little attack-free test data to place replays | |

Without the margin, the same rule flagged a few normal readings of HAI's stage P3 within 4 steps (38 of 349,170 on 22.04, 11 of 273,016 on 23.05); with it, none. A source that holds one value nearly throughout, such as HAI 23.05's x1002, has next to nothing to copy: an unchanged replay of it is not detectable, by this check or any other.

These figures hold with the current resolution rule (#106), which learns each field's step from its non-zero readings: it changed the step of 60 of the 330 fields above (fields often exactly 0, in every dataset but Tennessee Eastman), and every figure in the table stayed the same.

Limits of runs:

- A replay of scattered single records, each altered beyond the resolution, forms no run and is not flagged; neither is a copy moved by more than `REPLAY_TOLERANCE_STEPS` steps in any field.
- Cost: learning compares each training record with each of the previous `REPLAY_LOOKBACK_RECORDS` of its source, which took 30 seconds for HAI's 30-tag stage on 200,000 records. Following a record costs about 140 microseconds (HAI, 30 tags), against about 5 for the single-record rule: fine at a record a second per source, and about 7,000 records a second per layer when catching up on a backlog.
- Memory: each run-judged source keeps its last `REPLAY_LOOKBACK_RECORDS` readings, 8 bytes a field plus 24 bytes a record (about 158 KB at 600 records and 30 fields), for at most 1,000 sources per layer, those seen most recently.
- Models trained before runs carry no ceilings and flag as before until retrained.

## Measurement fields and features

By default each layer has its built-in fields (see the message format in the README) and derived values computed from each record: the mean and spread of the sensor readings, the sum and maximum of the traffic values, and the difference between the two log values. `FEATURES_FILE` names a JSON file that changes the fields of any layer and adds history features computed from each source's earlier records:

```json
{
  "sensor": {
    "fields": ["temperature", "pressure", "flow"],
    "history": [
      {"type": "rolling_mean", "records": 20},
      {"type": "rolling_std", "records": 20}
    ]
  },
  "network": {"history": [{"type": "interval"}]}
}
```

- `fields`: the numeric fields every message for the layer must carry; messages without them are rejected. Names are lowercase letters, digits and `_`, starting with a letter, up to 63 characters (not `id`, `timestamp`, `source_id` and a few other reserved names), at most 128 per layer. Omit `fields` to keep the built-in fields and their derived values; custom fields have no derived values of their own.
- `history`, up to 16 entries: `delta` (change since the source's previous record), `lag` (the value `records` records earlier, 1 to 1000; before a source has that many, its earliest known value), `rolling_mean` and `rolling_std` (population standard deviation) over the source's last `records` records (2 to 1000, including the current record), computed from that window's readings only, so a value does not depend on the records before it and is the same in training and in the detection service, each computed per field, and `interval` (seconds since the source's previous record), once per layer.
- `relations`: `"linear"` replaces each field by how far it is from what the layer's other fields imply, and with `lag` features also from earlier values (see "Relations between tags"). Omit it to model the values themselves.
- `limits`: the physical range of some fields, `{"<field>": {"low": <number>, "high": <number>}}`, either bound optional, `low` below `high`, for the layer's fields (built-in or its own). See "Physical limits".
- `relation_envelope`, `range_alert`, `stuck_check`, `pair_check` and `cross_check`: see "Outside the training regime", "Range alerts", "Stuck values", "Paired fields" and "Cross-check".
- Layers not in the file keep their defaults. The file is validated at startup (at most 256 KiB).

### Physical limits

Some readings are impossible whatever the data shows: a negative level, a valve position above 100%, a temperature beyond what the sensor can measure. Unlike the training range, which the data sets, limits are facts about the plant, so they also hold for the first training, when no model is in service to screen the training records (#105). Limits are optional, per field, in `FEATURES_FILE` or in a device class's own features (`DEVICE_CLASSES_FILE`):

```json
{"sensor": {"limits": {"sensor_1": {"low": 0, "high": 100}, "sensor_3": {"high": 80.5}}}}
```

- **Training** leaves out every record with a reading beyond its limits, and logs how many per model. The model's provenance records the limits applied (`config.limits`) and the number of records left out (`data.beyond_limits`), so `verify-model` and `train --reproduce` select the same records whatever is configured later. Only the records that remain count towards `TRAIN_MIN_RECORDS`.
- **Detection** flags a record with a reading beyond its limits as anomalous whatever the model scores, and as a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `beyond_limits` counts such records. Such a finding is at least `medium` in severity even when no other layer is involved, so at the default `ALERT_MIN_SEVERITY` it is sent as an alert: the limit says the reading cannot happen, so it is a fault or a manipulation whatever else is seen (#148). `protego_records_beyond_limits_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources. The detection service applies the limits configured when it starts, not those a model was trained with, and adding or changing limits needs no retraining (the models' inputs are unchanged). A reading equal to a limit is within it, and a missing reading is never beyond one.
- Ingestion still stores such records: rejecting them would hide what they show.

Set limits at what the plant cannot do, not at what it usually does: a limit inside normal operation flags every record that crosses it, and alerts on it.

### Range alerts

A reading that no training record came near is counted (see "Outside the training range") but is not by itself an alert: models judge it by how far out it lies against a threshold set on held-out data, and a manipulation of two standard deviations often stays below it (#119, #121). Where a field's training covers its normal operation, a site can make leaving that range an alert, per field, in `FEATURES_FILE` or in a device class's own features:

```json
{"sensor": {"range_alert": {"fields": ["sensor_1", "sensor_3"], "margin": 0.25}}}
```

- `fields` lists the fields alerted on; left out, every field of the layer is. `except` lists the fields left out instead (not together with `fields`).
- `margin` widens each field's training minimum and maximum, on each side, by that share of their distance: 0.25 for a field that ran from 40 to 60 in training alerts below 35 and above 65. It is 0 to 10, and 0.1 when omitted. A field constant in training alerts on any other value.
- **Training** saves every field's smallest and largest reading with the model (`training_extent`, signed like the other fitted values), whether or not an alert is configured.
- **Detection** flags a record with such a reading as anomalous whatever the model scores, and as a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `outside_range` counts such records. `protego_records_outside_range_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources. The alert configured when the service starts applies, to the minimum and maximum the model saved: changing the fields or the margin needs no retraining. A model trained before these were saved raises no range alert, and the service says so once. A reading equal to a widened bound is within it, and a missing reading is never outside.
- A range alert is not a physical limit: training keeps the records, and the bounds move with every retraining.

Use it only for fields whose training covers how the plant is run. Measured on the public datasets with an alert on every tag and no model (`protego-cps evaluate --dataset` reports this as `range_alert`), attacks with a finding and false alarm episodes in the attack-free test data:

| Dataset | margin 0.1 | margin 0.25 | margin 0.5 |
|---|---|---|---|
| HAI 21.03 (50 attacks, 4.7 days) | 46, 4 episodes | 45, 4 | 40, 3 |
| HAI 22.04 (58, 4.2 days) | 21, 3 | 15, 0 | 10, 0 |
| HAI 23.05 (52, 3.3 days) | 15, 5 | 10, 3 | 6, 1 |
| HAI 20.07 (38, 5.2 days) | 34, 28 | 34, 22 | 33, 18 |
| BATADAL (7, 174 days) | 7, 40 | 3, 0 | 2, 0 |
| Tennessee Eastman (21, 44 days) | 21, 36 | 21, 9 | 20, 0 |
| SKAB (34, 0.46 days) | 34, 60 | 34, 57 | 34, 55 |

- Where the test data runs as training did (HAI 21.03, 22.04 and 23.05, Tennessee Eastman at 0.5), the alert alone finds attacks at few or no false alarms, within a minute on HAI. Where it does not, it alerts continuously: 37% of HAI 20.07's normal readings and 86% of SKAB's lie outside a range widened by 0.25, so the detections there mean nothing (attacks would be hit as often by chance).
- The false alarms usually come from a few fields. On BATADAL all 40 episodes at 0.1 come from one pressure tag; with it left out (`"except"`), 5 of 7 attacks are found with none. On HAI 20.07, at 0.1, 20 of 51 tags leave their range on normal test data; the other 31 find 21 of 38 attacks with no false alarm. Which fields those are is not visible in training: choosing the fields whose first four fifths of training bound the last fifth did not separate them. Start with the fields known to be regulated or bounded, read the warning's field names, and take out the ones that alert in normal operation.
- Of #119's injected manipulations (80 per HAI version; a tag frozen, shifted by two standard deviations, ramped or replayed), the alert at 0.1 found 20 on HAI 21.03 and 20 on HAI 23.05, with 5 and 1 false alarm episodes; at 0.5, 11 and 6 with none. Shifts and ramps that stay within the range, freezes and replays are not its business.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`; `with_checks` in its report), an alert on every tag at 0.25, attacks found and false alarm episodes, eTaPR F1:

  | Dataset | model alone | with the alert |
  |---|---|---|
  | HAI 21.03 (50 attacks) | 37, 3 episodes, 0.53 | 48, 6, 0.72 |
  | HAI 22.04 (58) | 33, 2, 0.48 | 39, 2, 0.58 |
  | HAI 23.05 (52) | 25, 4, 0.36 | 27, 6, 0.44 |
  | HAIEnd 23.05 (52) | 37, 3, 0.65 | 37, 4, 0.64 |
  | HAI 20.07 (38) | 29, 0, 0.53 | 35, 22, 0.18 (37% of normal readings flagged) |
  | BATADAL (7) | 7, 1, 0.82 | 7, 1, 0.82 |
  | Tennessee Eastman (21) | 18, 0, 0.84 | 21, 9, 0.87 |

- Alerting when a source's share of readings outside the training range passes a level (the warning of "Outside the training range" turned into a finding) was measured too and not adopted: at half the readings over 60 minutes it found 0 or 1 attack on every dataset, since attacks are shorter than that.

History is computed per `source_id` in event-time order. A source's first records, before enough earlier ones exist, get missing values, which are imputed. The detection service keeps the latest records of up to 10,000 sources between cycles to continue their history, and restores them from the database after a restart. A source that drops out of the 10,000 most recently seen starts its history afresh when it returns.

Changing the definition changes the models' inputs, so retrain afterwards. Limits, range alerts, `stuck_check`, the `margin` of a `pair_check` and the `except` and `margin` of a `cross_check` apply without retraining (see their sections). After a change of `fields`, `history`, `relations` or `relation_envelope` the detection service refuses the old models and reports not ready until you retrain; after a change of only the pairs of a `pair_check`, or with a `cross_check` the model was trained without, it keeps using the old model as it was trained. Give the trainer and the detection service the same file, and update producers first, since messages without the new fields are rejected. Records store only the fields configured when they arrived. Training leaves out records that lack any configured field (and logs how many), so a model for new fields can be trained once enough records with them have been ingested (`TRAIN_MIN_RECORDS` within `TRAIN_WINDOW_HOURS`).

Choose history features sparingly. `protego-cps evaluate --history` compares per-record features with the mean and standard deviation of the last 20 readings on a sensor, over slow drifts (the process value creeps up by 1.7 standard deviations, so every reading stays plausible) and frozen sensors (one normal reading repeated). Over five seeds with the default (deviation) detector, the per-record model detected none of the 92 drifts and 96 freezes, and the history model detected all of them, with 0.25% of normal readings flagged. Using 10 readings instead of 20 detected fewer (92% of drifts, 71% of freezes). With the Isolation Forest detector, before it was removed (#156), the history model detected 77% of drifts and 71% of freezes, and adding more history features detected fewer, because every extra feature diluted it.

### Stuck values

A reading frozen at a normal value (a failed sensor, a held or spoofed signal) stays inside everything a model has seen: values cannot show it, and relations show it only when the other fields move enough meanwhile. Of #119's injected freezes (one tag held for five minutes), no configuration found more than 23% (#122; before #159, with scripts that are not in the repository). What does show a freeze is that the field has not changed for longer than it ever did in training. The check is off by default; `STUCK_VALUE_FACTOR=2` (or more) turns it on in the detection service:

- **Training** records, per source and field, the longest run of consecutive records with the same reading, in records and in seconds, and saves them with the model (`stuck`, signed like the other fitted values, and compared by `train --reproduce` as `stuck_identical`). It does so for every model, so turning the check on needs no retraining; a model trained before it carries none and flags nothing. A field that never changes in a source's training records is not judged, and neither is a source with fewer than 100 training records by its own runs. Sources that training did not see are judged by the longest runs over all the sources it did see, and not at all on a field that never changed in one of them. The runs of the 1,000 sources seen most recently are kept.
- **Detection** flags a record when a field's current run is longer than `STUCK_VALUE_FACTOR` times its longest training run, in records and in seconds, and more than 10 records longer. Both counts must be passed, so a source that reports faster or slower than in training does not trip the check, and the 10 records keep a field that changed with every training record from being stuck after two equal readings. Every further record of the run is flagged, so a freeze is reported for as long as it lasts. Such a record is anomalous whatever the model scores, and a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `stuck` counts such records. `protego_records_stuck_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources.
- A missing reading ends a run and is never stuck. A record whose event time is not after its source's latest (delivered twice, or late) neither extends nor ends a run. A record dated ahead therefore holds its source's check off until the clock catches up, which ingestion bounds at five minutes (see `protego_event_times_replaced_total`).
- After a restart every run starts afresh, so a freeze in progress is reported later than it would have been, never sooner. The service keeps the current run of each field for up to 10,000 sources per layer (24 bytes a field).
- Cost, when on: following a cycle's records took about 60 microseconds per source in it plus 3 per record (10,000 records of one source with 50 fields: 30 ms; of 10,000 sources with 3 fields: 0.6 s). Off, it costs nothing.
- Fields that hold their value for longer in normal operation than they did in training can be left out, in `FEATURES_FILE` or a device class's own features: `{"sensor": {"stuck_check": {"except": ["valve_position"]}}}`. Like limits, the definition in force when the service starts applies.

Whether it can be turned on depends on how much training the models had. Measured on the public datasets with the check alone and no model (`protego-cps evaluate --dataset` reports this as `stuck_values`), attacks with a finding and false alarm episodes in the attack-free test data:

| Dataset (training) | factor 2 | factor 3 |
|---|---|---|
| HAI 20.07 (6.4 days) | 21 of 38, 0 episodes | 21, 0 |
| HAI 21.03 (10.7 days) | 17 of 50, 0 | 14, 0 |
| HAI 22.04 | 6 of 58, 0 | 5, 0 |
| HAI 23.05 | 2 of 52, 0 | 2, 0 |
| Tennessee Eastman | 3 of 21, 0 | 3, 0 |
| SKAB | 1 of 34, 2 | 0, 0 |
| BATADAL | 7 of 7, 36 | 7, 36 |

- With the whole of HAI's training data, the check raised no false alarm in 17 days of test data and found attacks that hold a signal still. Of the 20 injected freezes per version it found 9 on HAI 21.03 (with one false alarm episode in 3.2 days) and 11 on HAI 23.05 (none); the others froze a tag that holds still for longer than five minutes in normal operation. It finds nothing else: none of the 60 shifted, ramped or replayed tags per version.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`; `with_checks` in its report), at factor 2: 34 of HAI 20.07's 38 attacks where the model alone finds 29 (eTaPR F1 0.59 against 0.53), 41 of HAI 21.03's 50 against 37 (0.57 against 0.53) and 38 of HAIEnd's 52 against 37, with the model's false alarm episodes unchanged. HAI 22.04 and 23.05 and Tennessee Eastman are unchanged in attacks found and false alarm episodes. On BATADAL it adds its own false alarms (36 episodes against 1) to a model that already finds every attack.
- With less training it alarms in normal operation. Learned from HAI 20.07's first training file alone (3.6 days), it raised 236 false alarm episodes in the 5.2 days of test data: one valve signal never held for more than 3 records there, and for up to 625 in the second file. From the second file alone (2.8 days) it raised 9 at factor 2 and none at 3; from the last 24 hours of training, 10 and none; from the last 6 hours, 43 and 37. On HAI 21.03: from one training file alone 0, 1 and 4 episodes (0, 0 and 1 at factor 3), from the last 24 hours 6 (2), from the last 6 hours 37 (14). `TRAIN_WINDOW_HOURS` is 24 by default, which is why the check is off by default: turn it on when training spans several days of every way the plant is run, start at 3, and except the fields the warning names in normal operation.
- BATADAL's false alarms all come from one pressure tag that never repeats a value in the training file and holds it for up to 47 hours in the test file (the same tag that leaves its training range, see "Range alerts"); with it excepted the check finds 2 of 7 attacks with no false alarm. SKAB's two come from one flow tag, in under half a day of data.

### Paired fields

Plants often report one quantity twice: a transmitter and the controller's copy of it, a valve's demand and its position, two transmitters on one line. Someone who changes one of the two, or what one of them reports, makes them disagree while each reading stays within everything a model has seen. A relation model sees both fields among all the others and does not single this out (#115). The paired-field check does (#142). It is off unless a layer's definition in `FEATURES_FILE`, or a device class's own features, has a `pair_check`:

```json
{"sensor": {"fields": ["flow", "flow_dcs", "valve_demand", "valve_position", "level"],
            "pair_check": {"pairs": [["flow", "flow_dcs"], ["valve_demand", "valve_position"]], "margin": 0.5}}}
```

- `"pairs"` names the pairs (up to 256). `"correlation": 0.999` (0.9 to 1) also pairs every two fields whose readings correlate at least that strongly in the model's training records, the strongest first, up to 256 pairs in all; fields with fewer than three different readings (constants, on/off signals) are not paired this way. One of the two is required.
- **Training** records, per pair, each field's mean and standard deviation over the records that carry both readings, whether the two move together or against each other, and the largest difference between the two standardised readings. It saves them with the model (`pairs`, signed like the other fitted values, and compared by `train --reproduce` as `pairs_identical`). A named pair with fewer than 100 such records, or with a field that does not vary, is left out with a warning. The pairs are the model's: changing them needs retraining, and a model trained without a `pair_check` flags nothing and logs one warning asking for retraining.
- **Detection** flags a record when a pair's standardised readings differ by more than that largest training difference times 1 + `"margin"` (0.5 when omitted, 0 to 100; the margin in force when the service starts applies). Such a record is anomalous whatever the model scores, and a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `disagreeing` counts such records. `protego_records_disagreeing_total{layer}` counts them, and each cycle with any logs one warning naming the pairs (`flow~flow_dcs`) and sources.
- A record without a finite reading of both fields is not judged for that pair. Both readings far outside training but consistent with each other are not this check's business.
- The statistics pool every source the model was trained on, so the check suits sources of one kind (a device class); a pair that relates differently from source to source gets a wide largest difference and finds little.
- Cost: learning with `"correlation"` took 1.5 seconds for 50 fields and 8 seconds for 128 over 200,000 training records; judging 10,000 records against 25 pairs took 9 ms.

Measured on the public datasets with the check alone and no model (`protego-cps evaluate --dataset` reports this as `pair_check`), pairs found by correlation: attacks with a finding and false alarm episodes in the attack-free test data, at margins 0.5 and 1:

| Dataset | Pairs at 0.999 | margin 0.5 | margin 1 | Pairs at 0.99 | margin 0.5 | margin 1 |
|---|---|---|---|---|---|---|
| HAI 20.07 | 3 | 12 of 38, 0 episodes | 3, 0 | 8 | 35, 20 | 33, 36 |
| HAI 21.03 | 5 | 9 of 50, 2 | 7, 2 | 12 | 17, 2 | 15, 2 |
| HAI 22.04 | 4 | 0 of 58, 0 | 0, 0 | 17 | 15, 0 | 10, 0 |
| HAI 23.05 | 4 | 0 of 52, 0 | 0, 0 | 9 | 7, 1 | 6, 1 |
| HAIEnd 23.05 (the controller's tags) | 39 | 26 of 52, 3 | 20, 2 | 54 | 29, 3 | 22, 3 |
| HAI 23.05 and HAIEnd 23.05 joined on time | 94 | 32 of 52, 4 | 25, 2 | | | |
| the 51 of those pairs with one tag from each | | 28 of 52, 2 | 23, 0 | | | |
| BATADAL | 3 | 4 of 7, 0 | 2, 0 | 7 | 7, 26 | 3, 0 |
| Tennessee Eastman | 3 | 12 of 21, 0 | 11, 0 | 5 | 13, 0 | 11, 0 |

- Where a quantity really is reported twice, the check finds attacks at few false alarms. HAIEnd's controller tags hold many copies of one another and of the field tags (see "A controller's internal tags" in [EVALUATION.md](EVALUATION.md)), and the pairs with one tag from each view found 28 of HAI 23.05's 52 attacks with 2 false alarm episodes in 3.3 days (23 with none at margin 1), where the whole-plant model on the field tags finds 25 with 4. The field tags alone hold few true copies: the check finds nothing on HAI 22.04 and 23.05 at 0.999.
- Pairs found at 0.99 are mostly fields that moved together in training without being the same quantity. On HAI 20.07 and BATADAL they alarm through most of the normal test data (20 and 26 episodes, a third and a quarter of normal readings flagged at margin 0.5). Use `"correlation"` at 0.999 or above for a first look, read the pairs the model saved, and name the ones that are the same quantity.
- A margin of 0 is not usable with short training: on Tennessee Eastman (500 training samples) a margin of 0.25 flagged normal readings often enough to hit 21% of the faults by chance; 0.5 flagged none.
- On top of the whole-plant model (`plant_dynamics` at `DETECTOR_CONTAMINATION=0.00003`, pairs at 0.999, margin 0.5; `with_checks` in its report): 32 of HAI 20.07's 38 attacks where the model alone finds 29, with no false alarm episode either way; 40 of HAIEnd's 52 against 37, with 5 episodes against 3 (eTaPR F1 0.71 against 0.65); HAI 21.03, 22.04 and 23.05, BATADAL and Tennessee Eastman unchanged in attacks found and false alarm episodes.
- On manipulations injected into attack-free records (`protego-cps evaluate --injected`, see "Evaluation on a site's own records" in [EVALUATION.md](EVALUATION.md); one tag frozen, shifted, ramped or replayed), with a model of values alone and pairs at 0.999: 19 of 80 on the HAI 21.03 slice where values alone found 1, and 3 of 16 on BATADAL against none, with no false alarm in either. A manipulated tag is found when it has a partner; most tags have none.
- Naming the pairs finds more than correlation does. HAI's manual lists a position command and a position for each of the boiler's six valves; correlation at 0.999 finds two of them on 20.07 and 21.03, one on 22.04 and none on 23.05. Named (five on 20.07 and 21.03, where the sixth's command never changes in training), at margin 0.5, on top of the whole-plant model (`named_pairs` in `with_checks`), attacks found and false alarm episodes:

  | Dataset | Model alone | With pairs by correlation | With the named valves |
  |---|---|---|---|
  | HAI 20.07 | 29 of 38, 0 | 32, 0 | 33, 8 |
  | HAI 21.03 | 37 of 50, 3 | 37, 3 | 44, 4 |
  | HAI 22.04 | 33 of 58, 2 | 33, 2 | 38, 2 |
  | HAI 23.05 | 25 of 52, 4 | 25, 4 | 28, 4 |

  On 21.03 and 22.04 most of the gain comes from one pair, the level valve's, whose position stops following its command. On 20.07 it costs 8 episodes in 5.2 days, so watch the pairs' findings on normal operation before relying on them. This was measured after the invariants of #158 had pointed to these valves on the same data, so it is not an independent result.
- HAI's attacks are made by the testbed's own tooling, which does not keep the controller's view and the field's consistent. Someone who controls both readings of a pair can keep them consistent: the check narrows what can be changed unseen, it does not close it. One testbed and one run per setting.

### Cross-check

A relation model predicts each tag from the others and, with `lag` features, from the tag's own recent values. That has two blind spots. A reading that is changed and then held is soon explained by its own past, and one threshold serves every tag, so the tag that is hardest to predict sets it for all. The cross-check is a second opinion with neither: it predicts each field from the other fields only, now and 1, 5 and 30 records earlier, and judges each field by a limit of its own. It is off unless a layer's definition in `FEATURES_FILE`, or a device class's own features, has a `cross_check`:

```json
{"sensor": {"fields": ["flow", "level", "pressure", "valve"],
            "cross_check": {"except": ["level"], "margin": 0.5}}}
```

- `{"cross_check": {}}` turns it on for every field. `"except"` names fields that are not judged (they still help to predict the others). `"margin"` widens every limit by that share of it (0 when omitted, up to 100). The layer needs at least two fields. It works with any detector settings, with or without `relations`.
- **Training** fits, per field, a ridge regression on the other fields. Its error is in the field's training standard deviations, averaged over the last 10 seconds. The limits come from held-out errors: training is cut into eight consecutive parts, each judged by a model of the other seven, and a field's limit is the largest error of any part, raised by how far it exceeds the second largest. One factor on all limits (1 to 20) is then the smallest with which those parts raise at most one alarm per 2,880 minutes of training (two days); a source that reports less than once a minute counts records instead of minutes. All of it is saved with the model (`cross_check`, signed like the other fitted values, and compared by `train --reproduce` as `cross_check_identical`). A field that does not vary in training is not judged. With fewer than 400 usable training records (those after their source's first 30, and the average's), or fewer than two varying fields, the check is left out with a warning.
- **Detection** flags a record when a field's error passes its limit times the factor times 1 + `"margin"`. Such a record is anomalous whatever the model scores, and a strong anomaly, so it makes its layer significant in its window; the finding's per-layer `unexplained` counts such records. `protego_records_unexplained_total{layer}` counts them, and each cycle with any logs one warning naming the fields and sources. The field named is where the disagreement shows, which is not always the field that was changed.
- **A lasting shift is reported when it begins, and then no longer.** An error is divided by twice its usual size over the last 120 minutes (the median of the minutes' largest errors) once that is above the limit. A plant moved to a new set point therefore stops alarming after about an hour, and so does an attack that lasts for hours.
- Turning the check on needs retraining: a model trained without it flags nothing and logs one warning asking for it. `except` and `margin` apply from the next start of the service, without retraining.
- A source is judged once it has sent the 30 records the lags need, and the average's. A record without a finite reading of every field, or whose event time is not after its source's latest (delivered twice, or late), is neither judged nor followed. After a restart the service restores what it needs from stored records.
- Learning pools every source the model was trained on, so the check suits sources of one kind (a device class).
- Cost: learning over 200,000 records took 0.6 seconds for 50 fields and 2.2 for 128; judging 10,000 records of one source took 21 and 64 ms, and of 2,000 sources with 3 fields 0.12 s. The model's manifest grows by about 0.1 MB for 50 fields and 0.7 MB for 128. The service follows up to 2,000 sources per layer, about 120 KB each with 128 fields at one record a second; beyond that the longest unseen is dropped and starts afresh.

Measured on the public datasets (`protego-cps evaluate --dataset` reports it as `cross_check`, and with the whole-plant model under `with_checks`), at `DETECTOR_CONTAMINATION=0.00003`: attacks with a finding, false alarm episodes in the attack-free test data, and eTaPR F1:

| Dataset | Model alone | With the cross-check (margin 0) | Cross-check alone, margin 0 | Alone, margin 0.5 |
|---|---|---|---|---|
| HAI 20.07 (38 attacks, 5.2 days) | 29, 0 episodes, 0.53 | 35, 18, 0.59 | 33, 18 | 32, 12 |
| HAI 21.03 (50, 4.7 days) | 37, 3, 0.53 | 49, 14, 0.72 | 49, 14 | 49, 5 |
| HAI 22.04 (58, 4.2 days) | 33, 2, 0.48 | 41, 2, 0.64 | 26, 0 | 18, 0 |
| HAI 23.05 (52, 3.3 days) | 25, 4, 0.36 | 32, 5, 0.57 | 32, 2 | 22, 1 |
| HAIEnd 23.05 (the same 52) | 37, 3, 0.65 | 42, 6, 0.75 | 41, 4 | 33, 1 |
| Tennessee Eastman (21, 44 days) | 18, 0, 0.84 | 20, 0, 0.85 | 20, 0 | 17, 0 |
| BATADAL (7, 174 days) | 7, 1, 0.82 | 7, 8, 0.79 | 7, 8 | 6, 2 |
| SKAB (34, 0.46 days) | 33, 50, 0.20 | 34, 55, 0.23 | 34, 54 | 32, 45 |

- Over the five HAI sets it adds 38 attacks to the model's 161 (of 250), and more of each attack's readings are flagged. The price is false alarms: 45 episodes against 12. On HAI 20.07 and 21.03 that is 3 a day or more. Nearly all of them are close to an attack, often while the plant recovers from it: with findings less than 30 minutes apart taken together, three groups on these two datasets hold no attack. The count above does not excuse them.
- **A higher `DETECTOR_CONTAMINATION` buys nearly as many attacks.** The whole-plant model alone at 0.0003 finds 196 of the 250 with 40 episodes, where the model with the check finds 199 with 45. What the check adds over that is coverage (mean eTaPR F1 0.65 against 0.58, and 0.51 for the model at 0.00003) and fewer false alarms away from attacks (nine groups without an attack, counted as above, against 22).
- **Do not turn it on for a slow process.** BATADAL reports hourly, over a process that moves in days: a year of training holds few independent stretches to learn limits from, and the check adds seven false alarm episodes and finds nothing new. Where the model already fails because training does not cover the test data (SKAB), so does the check.
- On single tags changed in attack-free records (`protego-cps evaluate --injected`, see "Evaluation on a site's own records" in [EVALUATION.md](EVALUATION.md)), judged by the detection service with the whole-plant model: on a slice of HAI 21.03, 104 of 160 against 47 without the check (shifts 34 of 40 against 15, ramps 32 against 12, replays 24 against 13, freezes 14 against 7) with one false alarm episode over two seeds against none; on BATADAL, 61 of 66 against 51, with 5 episodes over four seeds against none.
- The method and its settings were chosen on Tennessee Eastman and HAI 20.07 and 22.04; HAI 21.03 and 23.05, HAIEnd and BATADAL were held out. After the held-out run, BATADAL's 30 false alarm episodes led to two changes: the alarm target counts windows of data instead of days, and the factor is never below 1. Its figures above are therefore not held out. All figures here are of the check as built, measured after that. One testbed, two simulations, and one run per setting.
- Watch it on normal operation before relying on it: read which fields the warnings name, then set `"margin"` or `"except"`. For 30 records after a large change ends, its readings are still inputs of the prediction, so records just after it are flagged too.
- Someone who changes several fields consistently is not seen, and since a lasting error is forgiven, neither is a change that grows slowly enough to stay under the limit while it becomes usual. The relation model and the physical limits do not forgive: use the check beside them, not instead.

### Relations between tags

The deviation detector looks at each feature on its own, so it misses an attack that keeps every value within its normal range: a tank level reading held at a normal value while the inflow rises, or a flow reported unchanged while its valve opens. With `"relations": "linear"`, each field is predicted linearly from the layer's other fields at the same time, fitted on the training records, and replaced by the prediction error in its own units:

```json
{"sensor": {"fields": ["p1_fcv01d", "p1_fcv01z", "p1_ft01", "p1_lit01", "p1_pit01"], "relations": "linear"}}
```

A change that the related tags follow, such as a new setpoint, is explained by the other tags and gives a small error; a tag that stops agreeing with the others gives a large one. A tag related to nothing keeps its own deviation as its error, so out-of-range values are still detected. The errors then go through the usual scaling and detector. All predictions come from one regularised inverse covariance matrix (ridge penalty 0.01 on standardised fields), which costs one matrix product per record, and the model stores one weight per pair of fields.

#### With earlier values (dynamics)

Adding `lag` history features makes every field's earlier values further predictors: each field is then predicted from the other fields now and from every field's values some records earlier, so an attack that keeps the relations at each instant but changes how the process evolves (a reading replayed from another time, a controller that stops responding) is seen too:

```json
{"sensor": {"fields": ["p1_fcv01d", "p1_fcv01z", "p1_ft01", "p1_lit01", "p1_pit01"],
            "history": [{"type": "lag", "records": 1}, {"type": "lag", "records": 5}, {"type": "lag", "records": 30}],
            "relations": "linear"}}
```

Lag features are predictors only; they are not judged themselves. Because errors predicted from earlier values have very different tails (a setpoint that steps when an operator changes it, a smooth level that never jumps), each scaled error is divided by its training reach (its 99.99th percentile) before the detector, so one threshold fits all. Set `DETECTOR_CONTAMINATION=0.00003` with these models: the threshold is then about the most extreme held-out record, which on HAI kept false alarms at one or two episodes a day. Lags count records, not time: a source whose data pauses for long resumes with forecasts from before the pause, which can raise a false alarm once.

The reach is measured on the records the model is fitted on, and the threshold on the held-out last fifth. A field that behaves differently in that last fifth than before (a manual switch used once, a load that steps) keeps a long tail there, and since the threshold is about the most extreme held-out record, a handful of its records set the threshold for every field. The other fields' deviations must then be that much larger to be flagged. Training warns when this happens: `The sensor model's threshold (10.8) is set by p2_manualsd alone: its held-out training records reach 12.2, those of every other field 2.68 at most, ...`, when the threshold lies more than twice above every other field's largest held-out value. Across the 46 per-stage and whole-plant models of HAI 20.07 to 23.05, trained on all and on the first 70% of the attack-free data, that was 2 models at 0.00003 (both set by `p2_manualsd`) and none at 0.0003 (#124; before #159, with a script that is not in the repository). The model is written all the same. What to do depends on the field: leave it out of the model's fields if it carries no process information, put it in a device class of its own, or use one model per stage, where it limits only its own stage. Scaling each field by its held-out records as well was measured and not adopted (#124): it removed the effect on one HAI version and multiplied false positives a hundredfold on another.

#### Outside the training regime

Relations learned in one operating regime need not hold in another. On HAI 20.07, stage P1 runs in normal operation at valve positions training never saw (`p1_pcv02z` down to 11.61, against 11.98 to 12.24 in training), and relation models without a check flagged a third of normal readings there (#59). The regime is each input between its 0.05th and 99.95th percentiles in training, widened by a tenth of that span each side. A reading outside it excuses what it can explain of each field's relation error: its distance beyond the regime, times its weight in that field's error, times 10, since the weight is not known to hold out there (#159). This covers the field's own reading, whose weight in its own error is 1. What is left of a field's error is never less than its distance from its training median, in its own interquartile ranges, which is how a model of values alone would judge it. So:

- a tag that depends on nothing outside the regime is judged by relations as before, whatever the record's other readings do;
- a modest move to an untrained regime is excused, in the tags that moved and in the tags that depend on them;
- far-out values still stand out, through the distance from the median.

Until #159 a record with any input outside the regime was not judged by relations at all, in any field. One reading slightly out of range among the 272 inputs of a whole-plant model on HAI 22.04 then hid all 68 tags, which cost detection wherever test data left the training range while most relations still held: the whole-plant model found 23 of HAI 22.04's 58 attacks where it now finds 33, and 25 of HAI 20.07's 38 where it now finds 29, at the same false alarm episodes; on HAI 21.03 it found 40 of 50 at 1.9 false alarm episodes a day where it now finds 37 at 0.64, on HAI 23.05 27 of 52 where it now finds 25 at the same 1.2 a day. Results change little with the factor between 3 and 100. The factor was chosen on the test data of HAI 20.07, 21.03 and 22.04 and BATADAL (see #159 for the variants compared), so those figures are not independent of it. A model trained before #159 is scored this way with the scaling and threshold it got under the earlier rule; retrain relation models after upgrading.

A field that sits at one value for most of training (a parked valve, a pump status, a manual/auto switch) has no interquartile range to measure a distance in, so it is excused nothing and keeps its whole relation error (#116). Before #116 its other usual values counted as infinitely far out, and a model whose held-out training data held one could never flag anything: stage P1's `relations` model on HAI 20.07, 22.04 and 23.05, and stage P2's `dynamics` model on HAI 23.05. Records with a reading outside the regime are counted in `protego_relation_outside_records_total`; they are not logged, but a source that stays outside its training range is (see "Outside the training range"). If the plant now runs in that regime, retrain on data that covers it, and relations judge it in full again.

The allowance still costs detection where an attack moves a tag out of its range and the tags that depend on it with it. Set `"relation_envelope": false` to let relations judge every record in full, only for plants whose training data covers every regime they run in, checked as below.

#### Results and when to use them

Per-stage models on public datasets (see "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md)); `dynamics` at `DETECTOR_CONTAMINATION=0.00003`, the others at their defaults. HAI 20.07 and 23.05 were used to develop the regime check, and HAI 20.07, 21.03 and 22.04 and BATADAL to choose the factor of its present form (#159); SKAB and Tennessee Eastman were held out:

| | per_stage (values) | dynamics | dynamics, unchecked | dynamics, whole plant |
|---|---|---|---|---|
| HAI 21.03 | 88%, 5.6 false alarm episodes a day | 90%, 1.1 a day | 98%, 1.7 a day | 74%, 0.64 a day |
| HAI 22.04 | 33%, 6.2 a day | 57%, 0.72 a day | 64%, 0.72 a day | 57%, 0.48 a day |
| BATADAL | 5 of 7, none in 174 days | 6 of 7, 1 in 174 days | 6 of 7, 1 in 174 days | **7 of 7, 1 in 174 days** |
| HAI 23.05 | 10%, 7.6 a day | 31%, 2.4 a day | 29%, 2.1 a day | **48%, 1.2 a day** |
| HAI 20.07 | 66%, 3.5 a day | 82%, 0.97 a day (0.03% of normal readings flagged) | fails: 35% of normal readings flagged | **76%, none** (0.01%) |
| Tennessee Eastman (held out) | 21 of 21, but 9% of normal readings flagged (chance 99.8%) | **18 of 21, none in 44 days** | 18 of 21, none in 44 days | one stage: as `dynamics` |
| SKAB (held out) | every configuration fails: 65 to 83% of normal readings flagged | | | |

The whole-plant column (`plant_dynamics`) was added after the others, in #79, and was run once on every dataset with nothing tuned for it.

`dynamics` fails nowhere a values-only model works, but detects two thirds as many of HAI 23.05's attacks as the whole-plant model. On Tennessee Eastman it detects every fault except 3, 9 and 15, the three known to be nearly invisible in the data, with no false alarm in 44 days, where values alone flag 9% of normal readings. Unchecked relations detect more on HAI 21.03 and 22.04, whose training covers their test regimes well enough, and fail on HAI 20.07. SKAB's training session ran the testbed at flows of 121 to 128 l/min and motor temperatures of 88 to 91 degrees, its experiments down to 31 l/min and 66 degrees: 92% of normal test readings lie outside the training range, and no model trained on that session can judge them; `protego_records_outside_training_total` shows this (see "Outside the training range").

Before relying on any model, check the share of records it flags on recent normal operation (`protego_record_anomalies_total` divided by `protego_records_scored_total`) and the share outside its training range (`protego_records_outside_training_total`, see "Outside the training range"). Retrain when the first rises above about 1%, or the second rises and stays up. Limitations:

- The relations are linear and fixed at training. Relations that change with the operating mode (a pump switching between two regimes) are learned as an average, and a lasting change in how tags relate within the training range, after maintenance or recalibration, raises false alarms until retraining; the regime check only covers values outside the training range. In a diagnostic on HAI 22.04, fitting separate relations per combination of on/off tags separated attacks no better, and subtracting each reading's mean over the last 600 to 3600 records (to absorb lasting shifts) reduced HAI 20.07's false alarms less than the regime check and cost detection on HAI 23.05 (#57 and #59, before #159; neither variant is in the repository).
- A tag that the others predict almost exactly is watched very closely, so readings reported with fewer decimals than in training (after a historian, gateway or export change) could look anomalous through rounding alone. Each reading's resolution is the coarsest decimal grid it lies on (0.01 for 2.98). When more than half of a record's non-zero readings are at least 1000 times coarser than their tag's typical resolution in training, each relation error is reduced by the most that rounding those readings can explain (half a grid step each, times its weight in the error) and only the excess counts. Single round values, such as a setpoint of 25, are taken as exact, because a resolution change affects a source's readings together. On BATADAL, whose test file has two decimals and training file up to nine, relations without this flagged 33% of normal readings (59 false alarm episodes, two junction pressures that vary by less than 0.01); with it, the attacks detected, false alarm episodes and time to detection equal those with the training data rounded to two decimals (and the share of normal readings flagged is 0.43% instead of 0.57%). These were measured when the allowance was added, before #159; relations without it are no longer in the code. Relations that lean on a rounded tag become less sensitive, since rounding hides what that tag said: such records are counted in `protego_relation_rounded_records_total`, and the first ones per layer are logged as a warning, so retrain on data at the new resolution when they appear. A recalibration offset is not a resolution change and still needs retraining.
- Errors replace the values; history features listed in the same definition are kept. Combining relations with the rolling mean and standard deviation of 20 readings detected no more attacks on HAI and BATADAL, but raised HAI 22.04's false alarms to 6.5 episodes a day (measured when relations were added, before #159, on a combination the shipped command does not run), so keep drift and frozen-sensor features (see above) for the tags that need them, in their own definition.
- Each source needs training records well beyond the number of fields; with fewer, the ridge penalty keeps the predictions stable but weak.

`protego-cps-generate` and `protego-cps demo` produce the built-in fields only. The generator refuses to start when ingestion would reject its messages for lack of fields, from `FEATURES_FILE` or from a device class matching its sources (see "Classes with their own fields"); the demo refuses to run when `FEATURES_FILE` defines other fields. `protego-cps evaluate` always uses the built-in definitions.

## Device classes

By default each layer has one model trained on the records of every source, so all devices share one baseline. When devices have different normal ranges (a pump around 50 units, a boiler around 300), the shared model learns both ranges and misses a pump reading that would be normal for a boiler. Device classes give such groups their own models.

Set `DEVICE_CLASSES_FILE` to a JSON file mapping each class to the `source_id`s in it:

```json
{
  "pump": ["pump-*"],
  "boiler": ["boiler-*", "plc-7"]
}
```

- Class names are 1 to 64 lowercase letters, digits, `_` or `-`, starting with a letter or digit; they appear in model file names.
- Patterns are exact `source_id`s or shell-style globs (`*`, `?`, `[...]`), matched case-sensitively. An exact `source_id` takes precedence over any glob; among globs, the first class in the file wins. A `source_id` listed exactly in two classes is rejected at startup.
- Sources that match no class, including `unknown`, use the shared model.
- The file is validated at startup like the other settings (at most 1 MiB, 100 classes and 10,000 patterns). Give the trainer, the detection service and ingestion the same file.

`protego-cps train` trains the shared model for every layer, on all records (but see "Classes with their own fields" below). It then trains `<layer>__<class>_model.skops` for each layer and class with at least `TRAIN_MIN_RECORDS` records in the training window. A class with fewer records is logged, and any earlier model for it is removed, so its sources use the shared model rather than a stale class model; the same happens to models of classes no longer in the file, and to all class models when the trainer runs without `DEVICE_CLASSES_FILE`. Class models are signed and verified like shared models, and a class model file cannot be renamed to serve another class or layer.

The detection service scores each record with its class's model when one is loaded, and otherwise with the shared model. Correlation uses the false positive rate and strong-anomaly threshold of the model that scored the record. Readiness requires the shared models only, except in layers with classes that have their own fields (below). `protego_class_model_loaded{layer, device_class, key_id}` shows which class models are in use, and each finding records the source's `device_class`.

`protego-cps evaluate --device-classes` compares the two approaches on synthetic data from a pump and a boiler (six times larger), where the attack gives the pump values that are normal for a boiler. On the default settings the shared model detects none of these attacks and per-class models detect all of them, at a similar false positive rate.

### Classes with their own fields

A layer has one set of fields (`FEATURES_FILE`, or the built-in ones), but real plants have equipment with different tags: on HAI, the boiler stage has 30 varying tags, the turbine stage 10, and they share none. A class can instead be an object with its patterns under `sources` and its own fields per layer under `features`, each layer defined as in `FEATURES_FILE` ("Measurement fields and features") with `fields` required:

```json
{
  "pump": ["pump-*"],
  "boiler": {
    "sources": ["boiler-*"],
    "features": {
      "sensor": {
        "fields": ["steam_pressure", "drum_level", "feedwater_flow"],
        "history": [{"type": "rolling_mean", "records": 20}, {"type": "rolling_std", "records": 20}]
      }
    }
  }
}
```

- **Ingestion** checks each message against the fields of its source's class in that layer: a `boiler-*` sensor message must carry the boiler's fields, not the layer's, and is rejected (`missing_field`) without them. Sources outside such classes, and every layer the class does not define, use the layer's fields. Records are stored as they are, so no migration is needed; give ingestion the file too.
- **Training**: the class's model in that layer is trained on its fields, history and relations. A class whose fields there differ from the layer's is left out of the layer's shared model (the shared model's provenance lists it under `separate_classes`, so `verify-model` selects the same records later), and its sources have no fallback. A class with the layer's fields and, say, other history is kept in the shared model and falls back to it.
- **Without enough records**: a class with its own fields and fewer than `TRAIN_MIN_RECORDS` records keeps its model in service, since it has no fallback; without one, its records are not scored. Its model is removed only when the class no longer has its own fields there, or leaves the file. In a layer with such classes, a shared model is trained only when the other sources have enough records; otherwise the one in service, if any, stays. Training fails only when a layer ends up with no model at all.
- **Detection**: the layer is ready once its shared model or the model of one class with its own fields is loaded. `/readyz` and the container's health check follow the same rule. Records no loaded model can score (a class with its own fields but no model, or other sources while the layer has no shared model) are counted in `protego_records_unscored_total{layer}` and named in a warning once per class; they are not scored, so they raise no finding. History features continue per class.
- A class model trained with other fields than the file now gives it is refused, as for `FEATURES_FILE`; retrain after changing a class's fields.
- **Test data**: `protego-cps-generate` sends the built-in fields only, so it refuses to start when a class with other fields matches one of its sources (`device-1` to `device-N`, or `unknown` without `--sources`); the error names the layer, class and missing fields.

On HAI, with each process stage a class with its own fields and history, one deployment detects what separate deployments per stage did (`device_classes` in "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md)).

With compose, mount the file (readable by uid 10001) into ingestion, the detection service and the trainer, for example in a `docker-compose.override.yml`. `FEATURES_FILE` is mounted the same way, and ingestion needs it as well, since it checks each message's fields:

```yaml
services:
  ingest:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
  protego-cps:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
  trainer:
    environment:
      DEVICE_CLASSES_FILE: /etc/protego/device-classes.json
    volumes:
      - ./device-classes.json:/etc/protego/device-classes.json:ro
```

## Cross-layer correlation

Records are grouped into windows of `CORRELATION_WINDOW_SECONDS`, aligned to the Unix epoch, by event time; windows are fixed unless `CORRELATION_MODE=sliding` (see "Tumbling and sliding windows" below). Within a window, a layer is significant when either:

- **Its anomaly count is unlikely for its record count.** The binomial probability of seeing that many false positives among the window's records is at most `CORRELATION_ALPHA`. The layer's false positive rate is measured when the model is trained, on the last 20% of the training data in time, held out from fitting. With the deviation detector's defaults (0.0003 of records flagged, `CORRELATION_ALPHA` 1e-9) a window of 60 records needs five anomalous records, and a window of 5 or 12 records three or four: a finding needs a deviation that persists over several readings, or one strong anomaly. With `auto` the count must be at least as surprising as a single false positive: one anomalous record is enough in a window that holds no other, and a window of 5 to 60 records needs two.
- **One record is a strong anomaly.** It deviates twice as far as any held-out training record. A single severe anomaly is not lost in a busy window. A record flagged as a replayed reading, beyond a physical limit, outside a range alert, stuck, with disagreeing paired fields, or with a reading the cross-check finds unexplained counts as one too (see those sections).

Each window with a significant layer becomes a finding with the layers involved and, per layer, the anomaly count, record count, lowest score, tail probability, strong flag and up to 100 record ids. Severity is `high` when all three layers are significant, `medium` for two, and `low` for one; layers in which the source has gone silent count too (see "Sources that go silent"). One layer alone is `medium` when a record has a reading beyond a configured physical limit (see "Physical limits"). Every other single-layer finding stays `low` whatever shows it (a model, a range alert, a stuck value, a replay, paired fields that disagree, a silent source), and at the default `ALERT_MIN_SEVERITY` of medium it is stored and not sent as an alert: set `ALERT_MIN_SEVERITY=low` to be alerted on those as well. A finding is `correlated` when at least `CORRELATION_MIN_LAYERS` layers are significant. Windows whose anomalies are consistent with ordinary false positives produce no finding.

On the synthetic evaluation with the default settings, over five seeds at 5, 60, 120 and 300 records per layer per window, every coordinated attack was detected and normal records alone raised no correlated finding, with tumbling and with sliding windows. Two real anomalies in different layers of a source, close in time but unrelated, do correlate (see "Across windows"). The detection service logs a warning when a window holds more than 120 records for a layer.

Correlation is per source: records with the same `source_id` (see the message format in the README) are compared across layers, and each finding names its source. Different sources in the same window do not correlate with each other, and record counts are per source; a source's findings in nearby windows can (see "Across windows"). Records without a `source_id` share the source `unknown`.

### Across windows

An attack whose layers fall into different windows, because the attacker spreads it over time or stamps each layer's records into another window (producers set the timestamps), would correlate in no window. So the layers significant in a source's findings whose windows start up to `CORRELATION_LOOKBACK_WINDOWS` windows (default 2) before or after a finding's own count towards it too: the finding lists them in `linked_layers`, and the findings they come from in `linked_findings`. It is `correlated` when its own and its linked layers reach `CORRELATION_MIN_LAYERS`, and its severity counts them, so the second layer of a spread attack raises a `medium` correlated finding and an alert. Each finding keeps its own window; a finding stored before the link, for an earlier window, is not revised. A late finding, for a window before one already stored, links to that one as well. The findings of the last few windows are kept per source (at most 10,000 sources) and saved in the detection checkpoint, so a restart does not break links.

On clean synthetic data (5 seeds, 500 windows each, 5 to 300 records per layer per window, tumbling and sliding windows) a lookback of 2 added no correlated false alarm, and it correlated every two-layer attack whose layers straddled a window boundary, which tumbling windows alone never did. What it does add: two unrelated anomalies in different layers of the same source, up to two windows apart, now correlate. On the standard synthetic timeline, where a real single-layer anomaly falls in 5% of a source's windows, that made 3 to 9 correlated findings per 500 windows out of pairs of them, against none without the lookback. The public datasets hold one layer each, so their findings need one layer and are unaffected.

### Sources that go silent

An attacker who suppresses a layer of a source while acting (stops a producer, drops its traffic) leaves detection fewer layers to correlate, and one who suppresses every layer leaves no anomaly at all. The detection service therefore follows, per layer, when each source sends records, by event time over the windows that have closed.

A window counts against a source when it holds none of the source's records in a layer although the pipeline evidently delivered records for that time: from other sources in the layer, or from the same source in another layer. A window with no record anywhere counts for nothing, so an ingestion outage is not reported as every source going silent (it is reported as the loss of the layer's feed instead; see "Whole layers that stop"). A source is silent once that lasts `SILENCE_WINDOWS` windows (default 2), or twice its longest such run while it was being learned if that is longer, so a source that normally skips windows is reported only for an unusually long gap. A source is learned over at least its first 30 windows, with records in at least 10 of them, before it is judged; after that its threshold is fixed, so stretching silences one at a time cannot raise it. What has been learned, and which sources are silent, is saved in the detection checkpoint with each cycle (see "Running detection" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), so a restart neither forgets a silence that began before it nor learns every source again. Changing `CORRELATION_WINDOW_SECONDS` or `CORRELATION_MODE` starts the tracking afresh, with a warning, as does a saved state that cannot be read. At most 10,000 sources per layer are followed, those unseen longest dropped first; at that bound the saved state is about 2 MB per layer, written with every cycle.

On the public datasets every process stage reports in every reading, so replaying them (each stage one source, at each dataset's window) reported no silence, but they cannot show how irregular reporting behaves; on the synthetic plant, records duplicated or delivered up to two windows late gave none either (see "Adversarial evaluation" in [EVALUATION.md](EVALUATION.md)).

When a source goes silent the service logs a warning naming the source, the layer and since when, counts it in `protego_source_silences_total{layer}`, and stores a finding for each window from the start of the silence to when it was noticed. A finding lists the layers its source was silent in during its window in `silent_layers`, and they count towards its severity: a source silent in one layer while another is significant gives a `medium` finding, one that stops sending altogether a `high` one. The silence findings merge into any stored finding for the same window, and later findings during the silence carry it too. `correlated` still needs significant layers. `protego_sources_silent{layer}` counts the sources silent now; the service logs at INFO when a source sends again.

Limits:

- A source in a layer that no other source uses, which stops sending altogether, leaves no record in that layer to show the pipeline was delivering, so that layer's silence is not reported (its other layers' are). The same holds for a deployment with a single source that stops. Both are reported as the loss of the layer's feed instead (see "Whole layers that stop").
- Records that arrive more than one window late (after their window closed) count as missing when their window is judged. A source whose records are often that late should get a higher `SILENCE_WINDOWS`.
- A gap while a source is being learned is learned as normal, attack or not: a source silenced for three windows then is reported only for longer silences.
- A source whose reporting becomes more irregular after it was learned is reported for its new gaps; raise `SILENCE_WINDOWS`, or restart the service so it is learned again.
- With `CORRELATION_MODE=sliding`, a silence finding is stored per window length from the start of the silence, and may not coincide with the windows anomaly findings are kept for; both are grouped into the source's incident.

### Whole layers that stop

Silence judges a source against the others, so it says nothing when every source of a layer stops at once: a gateway or network down, ingestion stopped, a topic emptied, or the feed cut by an attacker to blind the detector. The detection service therefore also follows, on its own clock, when it last saw new stored records of each layer. A layer that has had records, and then has no new one for `FEED_LOSS_WINDOWS` correlation windows (default 3, three minutes with the default window), is lost: the service logs a warning, sets `protego_feed_lost{layer}` to 1, counts `protego_feed_losses_total{layer}`, reports `/readyz` as `degraded`, and stores a `feed_lost` event (severity `high`). When records of the layer arrive again it logs that, clears the gauge and stores a `feed_restored` event (severity `low`). Each loss is reported once, however long it lasts, and its recovery once. The events go to every exporter, outside incidents and whatever `ALERT_MIN_SEVERITY` is (see "Alerts" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).

The state is saved in the detection checkpoint, so a restart during an outage neither reports the loss again nor forgets it, and a loss that began while the detection service was down is reported when it starts. Records already stored but not yet scored, as after a restart with a backlog, count as arriving.

Limits:

- A layer is followed from the first new records the detection service sees after its models were trained. A layer that never had any, as on a fresh install or in a deployment without that layer, is never reported, and neither is a feed cut between training and the first start of the detection service.
- It is judged on arrival, not on event time: producers that keep sending replayed or stale records keep the feed alive (see "Replayed readings" for that).
- A layer whose records arrive in bursts with gaps longer than `FEED_LOSS_WINDOWS` windows by nature is reported at every gap; raise the setting, or set 0 to turn it off.
- It runs while the detection service runs with its models; while it waits for models, nothing is judged.

### Floods of new source ids

Every source the detection service judges costs it state, and a finding when its readings are anomalous. A producer allowed on a layer's topic can invent source ids, and without a limit a flood of them fills the windows with sources and the findings table with one finding each, delaying every other finding. `SOURCE_TOPICS_FILE` stops ids nobody declared at ingestion (see "Binding sources to producers" in [../DEPLOYMENT.md](../DEPLOYMENT.md)) and is the first control. The detection service's own bound is `DETECT_MAX_NEW_SOURCES` (default 1000; 0 turns it off):

- A source the service has judged before is known and is always judged, in every layer.
- In each correlation window of the service's own clock (not event time, which the sender sets), at most `DETECT_MAX_NEW_SOURCES` source ids it has never seen are admitted per shard of the sources, over all layers together, and become known. There are 16 shards (see "Several detection instances" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), so ids spread over all of them are admitted at up to 16 times the setting. A source is judged in every layer or in none.
- Records of further new source ids are stored as usual but not judged: they are counted in `protego_source_flood_records_total{layer}` and keep no state in the detection service. They are not judged later either.
- While records are refused there is a flood: the service logs a warning with the first refused ids, sets `protego_source_flood` to 1, counts `protego_source_floods_total`, and stores one `source_flood` finding per shard with refused records (severity `high`, see "Alerts" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), alerted on once. The stored finding's counts and layers are revised while the flood goes on. The flood is over when a whole window passes without a refused record; a later one is a new finding.

A real fleet that grows by more than the setting in one shard within one window is admitted over the following windows, the setting's worth per shard and window, with a `source_flood` finding meanwhile: raise the setting before bringing more new sources online at once than it allows, since the records refused in between are never judged. On the first start with the limit (a new installation, an upgrade, or the setting changed from 0), the sources of the records stored so far, those the models were trained on included, are taken as known, so an existing fleet raises nothing.

The known source ids are kept in the detection checkpoint as short digests, at most 20,000 per shard (320,000 over the 16 shards, see "Several detection instances" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), the least recently seen dropped first; a source dropped that way counts as new when it sends again. A restart neither forgets them nor reports a flood again.

Limits:

- The service cannot tell an invented source id from a real new one: during a flood, real new sources compete with the invented ones for the window's allowance. The finding's `sample_sources` and the warning show what the ids look like.
- An attacker who sends fewer new ids per window than the setting is not stopped by it; each admitted id still has to be anomalous in a layer to become a finding. Lower the setting where the fleet changes rarely.
- A fleet with more than 20,000 sources in one shard exceeds what is remembered: sources beyond it return as new and use up the allowance. For such a fleet set `DETECT_MAX_NEW_SOURCES=0` and rely on `SOURCE_TOPICS_FILE`.

### Records that cannot be scored

Scoring a stored record must never raise: ingestion validates every message, and readings are bounded before features are derived. Should it happen all the same (a defect in a feature, a detector or a check, met by some record's content), the detection service does not fail the cycle, which would stop detection for every source and repeat at every restart for as long as the record is stored. Instead:

- It tries the layer's batch again in halves of its sources until the sources whose records raise are alone, scores every other source's records in the same cycle, and skips the failing sources' records of that batch. After 64 failed attempts within one batch it skips what is left of it, so a batch that fails throughout costs a bounded amount of work.
- It logs one error per group of skipped records, `Could not score 1 sensor record(s) of 1 source(s) in shard 4: ValueError. Skipped and reported as a scoring_failed finding; sources plc-x, record ids 4711`, with the layer, the shard, up to ten sources and record ids, and the type of the error. The error's own text is neither logged nor stored, since it may quote readings.
- It counts them in `protego_records_scoring_failed_total{layer}`.
- It stores one `scoring_failed` finding (high) per layer and cycle with such records, in the same transaction that moves the checkpoint past them, and every exporter delivers it (see "Alerts" in [../DEPLOYMENT.md](../DEPLOYMENT.md)). So a sender cannot use a scoring defect to have its records dropped unseen.

The skipped records stay stored and are not scored later. Look at them by their ids (`SELECT * FROM cps_data.sensor_data WHERE id IN (...)`), report the defect with the error type and the shape of the record, and treat the sources as suspect until it is understood: a record that makes scoring fail is either a defect met by chance or an attempt to exploit one.

If the error is raised after the replay check has remembered a batch's records (the last step of scoring), the batch cannot be tried again in parts without entering them twice, so that whole batch of the layer is skipped and reported. Training does not do any of this: it runs attended and fails with the error.

### Tumbling and sliding windows

With `CORRELATION_MODE=tumbling` (the default) windows are fixed, so related anomalies on either side of a window boundary fall into different windows. A network anomaly at 12:00:59 and an application error at 12:01:01 become two findings: a low one, and a correlated one of medium severity that is linked to it (see "Across windows"). With `CORRELATION_LOOKBACK_WINDOWS=0` both would be low.

With `CORRELATION_MODE=sliding` a window of the same length starts every quarter window, so each record belongs to four overlapping windows, and any two anomalies at most three quarters of a window apart share a window wherever the boundaries fall. One attack then makes several overlapping windows significant, so only the best are reported: of a chain of overlapping windows, the window with the most significant layers (then the fewest anomalous records, then the earliest) is kept, and windows overlapping a kept window are dropped. Each reported finding is one real window of `CORRELATION_WINDOW_SECONDS`. A finding is reported once no later window could overlap it, which with the default settings adds up to 45 seconds of delay.

`protego-cps evaluate --windowing` compares both modes on the standard scenarios and on two-layer attacks (network and application) whose anomalies straddle a window boundary, 5% to 50% of a window apart. Measured on 2026-12-24 over five seeds of 500 windows, with the default settings and without links between windows (`CORRELATION_LOOKBACK_WINDOWS=0`):

| Scenario | Tumbling | Sliding |
|----------|----------|---------|
| Attacks within one window: detected | 100% | 100% |
| Attacks straddling a boundary: detected | 100%, 1.2 correlated findings each | 100%, one finding each |
| The same without links | 0% | 100%, one finding each |
| Correlated false alarms, 5 records per layer per window | 0.96% of windows | 0.84% |
| The same without links | 0 | 0 |
| Correlated false alarms, 60 records per layer per window | 0.88% of windows | 0.68% |
| The same without links | 0 | 0.04% |

The false alarms are pairs of unrelated single-layer anomalies, which the standard scenarios put in 5% of the windows; without those there were none in either mode, at up to 300 records per window. With links, the two modes find the same attacks: sliding windows report an attack across a boundary as one finding rather than sometimes two, tumbling windows report without the added delay. Tumbling stays the default. (Session windows, which open at an anomaly and close after a quiet gap, were not implemented: their length depends on the anomalies themselves, which biases the record-count test that keeps false alarms down.)

Records that arrive after every window containing them has been reported are correlated on their own, as with tumbling windows.

### Correlation between sources

Correlation is per source: layers of one source corroborate each other, sources do not. Letting sources corroborate each other along a graph of dependencies was measured and not adopted (#46). It was tried offline on the public datasets, with each process stage as a source (per-stage `dynamics` and `per_stage` models, detector thresholds 0.00003 and 0.0003): a source's window counted when it passed the usual test, or when it passed a looser one and another source did so within 0, 1 or 2 windows. The other source was any source, one of the most strongly coupled half or quarter of source pairs (coupling being the largest correlation between a tag of one and a tag of the other in training, at lags up to five minutes), or one that the lagged correlations place earlier. Every setting of both levels was run, and so were tumbling and sliding windows at every level, and the most attacks each found within a given number of false alarm episodes were compared. These figures are from before #159, and the script that produced them is not in the repository.

| Per-stage `dynamics` at 0.00003, attacks found within 10 (20) false alarm episodes | Tumbling | Sliding | Graph, any source | The same, the other sources moved 500 windows |
|---|---|---|---|---|
| BATADAL (7 attacks) | 7 (7) | 7 (7) | 7 (7) | 7 (7) |
| HAI 20.07 (38) | 28 (29) | 28 (29) | 28 (29) | 28 (29) |
| HAI 21.03 (50) | 40 (44) | 41 (44) | 40 (44) | 40 (44) |
| HAI 22.04 (58) | 28 (28) | 28 (28) | 28 (28) | 28 (28) |
| HAI 23.05 (52) | 15 (19) | 16 (19) | 15 (20) | 15 (19) |
| HAIEnd 23.05 (52) | 36 (39) | 34 (37) | 36 (37) | 36 (38) |

No variant found more than one attack more than tumbling windows at the same number of false alarm episodes in any of the 24 runs, and restricting the graph or ordering its edges changed nothing. Moving the other sources' windows 500 windows away, so that what corroborates is unrelated, did as well, which says the few gains were chance. The reason is in the data: at 0.00003 an attack leaves flagged records in two or more stages in 5 of 7, 13 of 38, 10 of 50, 5 of 58, 6 of 52 and 17 of 52 cases (in the table's order), so for most attacks a second source has nothing to add. What a second stage knows about a first is better used in the model: one model over every stage's tags (`plant_dynamics`) found as many attacks as one model per stage (124 against 125 of HAI's 198) at about half the false alarms (see "Evaluation on public datasets" in [EVALUATION.md](EVALUATION.md)).

The order of anomalies across a source's layers (network, then application, then process) could not be measured: every public dataset here holds process readings only, and in the synthetic plant the order would be whatever the generator was given. Layers that fall in different windows are linked in either order (see "Across windows"). Both questions are open again once recorded data with several layers, or several devices with their own network and application records, is available.

## Model integrity

Two separate protections apply to every model:

- **Loading a model cannot run code.** A model file (`<name>.skops`) holds only the fitted pipeline, in [skops](https://skops.readthedocs.io/) format, which is loaded without pickle. Before anything is built, every node of the file is checked against an exact list of allowed types: the scikit-learn classes of the pipeline (`Pipeline`, `FunctionTransformer`, `SimpleImputer`, `RobustScaler`), numpy arrays and dtypes, plain containers, the project's own pipeline steps (`MaxDeviation`, `RelationResiduals` and `TailScaler` in `protego_cps.processing.detectors`), and one project function, `protego_cps.processing.features.derive_features`. Anything else is refused (`untrusted_type`), including types that skops itself would trust by default, and skops is given the same list as a second check. Everything else about the model is plain JSON in the manifest.
- **Only the trainer can create models the detection service accepts.** Each model file has a manifest (`<name>.skops.manifest.json`) signed with the trainer's Ed25519 private key. The detection service holds only public keys (`MODEL_TRUSTED_KEYS_FILE`), so even a compromised detection service cannot create a model that it, or any other detector, would accept. The trainer and the detection service are separate trust domains.

Before building the pipeline, the detection service checks, in order: that the manifest is version 2 and signed by a trusted key, that the signature is valid, that the file name matches (so signed models cannot be swapped between layers or classes by renaming), that the model file's SHA-256 matches, and that the signed metadata (layer, device class, format and feature names) matches its configuration. Only then does it build the pipeline from the bytes it verified, with the type check above, and it also checks that the pipeline is the one the metadata describes (its steps, layer, feature definition, detector type and number of features). Each rejection is logged with its reason and counted in `protego_model_rejected_total{reason}`.

A model is loaded again only when its manifest changes, so the files of the models in use are also watched: each is hashed again when its size or modification time changes, and every `MODEL_VERIFY_INTERVAL_SECONDS` (300 by default) in any case, and compared with the hash that was verified at load. If a file was changed in place, removed or made unreadable, and its manifest has not followed within a few seconds (training writes the model, then its manifest), the service logs an error naming the file, counts `protego_model_rejected_total{reason="model_hash"}` once, sets `protego_model_file_altered{layer}` and reports `degraded` with `models_altered` in `/readyz`. The verified model in memory stays in use, so detection goes on; but the next restart would refuse the file and leave the layer without a model, and the service waits until every layer has one. Restore the file from the trainer or retrain before restarting. The error is repeated every ten minutes while it lasts, and the state clears when the file matches again. Someone who can write to the model directory can still remove or corrupt a model; this makes it visible when it happens, not at the next deployment. Mount the directory read-only in the detection service, as the compose stack does.

The manifest:

```json
{"version": 2, "algorithm": "Ed25519", "key_id": "<32 hex>", "model_file": "sensor_model.skops",
 "model_sha256": "<64 hex>", "sklearn_version": "...",
 "bundle": {"format": 3, "layer": "sensor", "device_class": null,
            "features": {"fields": ["sensor_1", "sensor_2", "sensor_3"], "builtin": true, "history": []},
            "feature_names": ["..."],
            "detection": {"detector": "deviation", "contamination": {"$float": "0.0003"}, "random_state": 42},
            "calibration": {"fp_rate": {"$float": "0.0025"}, "strong_threshold": {"$float": "-2.912"},
                            "holdout_records": 400},
            "training_range": {"fields": ["sensor_1", "sensor_2", "sensor_3"],
                               "low": [{"$float": "41.7"}, "..."], "high": [{"$float": "58.4"}, "..."]},
            "trained_at": "...", "train_rows": 2000, "train_first_id": 1, "train_last_id": 2000,
            "train_start": "...", "train_end": "...", "sklearn_version": "...",
            "provenance": {"run": {"run_id": "<32 hex>", "started_at": "..."}, "code": {...},
                           "environment": {...}, "data": {...}, "config": {...}, "seed": 42}},
 "signature": "<base64>"}
```

Shortened: the bundle also holds `training_extent`, `repeats`, `stuck` and, with a `pair_check` or a `cross_check`, `pairs` and `cross_check` (see "Range alerts", "Replayed readings", "Stuck values", "Paired fields" and "Cross-check"). `repeats` and `stuck` hold values per source, so the manifest grows with the number of sources, to about 13 MiB at the limits of those checks; one over 16 MiB is neither written nor read.

The signature covers the ASCII string `protego-cps.model-manifest.v2`, a newline, and the canonical JSON of every field except `signature`: keys sorted, no insignificant whitespace, UTF-8, and no floating-point numbers, so there is exactly one byte encoding to sign. Floats are written as `{"$float": "<repr>"}`, which restores every finite float exactly. A key's `key_id` is the first 16 bytes of SHA-256 over its raw 32-byte public key, in hex. Loaded models log the key that signed them, and `protego_model_loaded` carries it as the `key_id` label.

Keys:

- `protego-cps keygen --out DIR` writes `DIR/model_signing_key.pem` (mode 0600) and `DIR/model_signing_key.pub.pem`, and prints the `key_id`. `--trust FILE` also appends the public key to a trusted keys file, `--name` chooses another file name, `--passphrase-file FILE` encrypts the private key (then set `MODEL_SIGNING_KEY_PASSPHRASE_FILE` for the trainer), and `--if-missing` succeeds without changes when the key pair exists. It never overwrites a key.
- The trainer refuses a private key file that the group or others can access, and the detection service refuses to start when any private key setting (`MODEL_SIGNING_KEY_FILE`, `MODEL_SIGNING_KEY_PASSPHRASE_FILE`, or the old `MODEL_SIGNING_KEY`) is present, or when the trusted keys file holds a private key.
- Keep the private key with the trainer only, ideally in a secrets store, and back it up; models signed with a lost key keep working, but new models need a new key (see rotation).
- Back up manifests together with model files.
- The manifest records the scikit-learn version; a mismatch on load is logged as a warning.

Rotation, without downtime:

1. Create a new key pair and add its public key to the trusted keys: `protego-cps keygen --out DIR --name <new name> --trust <trusted keys file>` (compose: `docker compose run --rm keygen --name <new name>`). The detection service picks up the change at its next cycle.
2. Switch the trainer to the new private key (`MODEL_SIGNING_KEY_FILE`; compose: `MODEL_SIGNING_KEY_NAME=<new name>` in `.env`) and retrain.
3. Remove the old public key from the trusted keys file. Removal is also revocation: models it signed are rejected at the next cycle, so retrain first. If a private key may have leaked, remove its public key at once and retrain; detection waits for models in the meantime.

A compromised trainer, or a stolen private key, can still sign a model that detects nothing or flags everything, but not one that runs code in the detection service.

## Model provenance

Every model trained by `protego-cps train` records, in its signed manifest, which data, code and configuration produced it (`provenance`), so that "which records and which version trained this model?" has an answer that cannot be altered without breaking the signature:

- `run`: `run_id`, shared by every model of one training run, and when the run started. Findings and alerts carry it per layer as `model_runs`.
- `code`: the package version, and the git commit the image was built from (`PROTEGO_BUILD_COMMIT`; null for an installation from a source tree).
- `environment`: the Python, numpy, pandas, scikit-learn, scipy and skops versions.
- `data`: the training query (`since`, `until`, `limit`, and `max_id`, the highest record id it returned), how many records it returned (`fetched`), how many were left out for lacking a configured field (`skipped`) and used (`used`), the first and last id used, and `sha256`, a digest of the records used: id, timestamp, `source_id` and every field value, in id order, with values written exactly. When the model in service screened the training records (see "Training" in [../DEPLOYMENT.md](../DEPLOYMENT.md)), `screened` holds what identifies that model and the ids of the records it left out; `used` and `sha256` count the rest.
- `first_training`: for a model trained with no model in service, the report on its training window (see "Training" in [../DEPLOYMENT.md](../DEPLOYMENT.md)).
- With physical limits configured for the model's fields, `config.limits` holds them and `data.beyond_limits` how many records they left out; `used` and `sha256` count the rest (see "Physical limits").
- `config`: a digest of the device classes in force and the model's class. The detection settings and feature definition are signed fields of the manifest already.
- `seed`: the random state.

Records stored after training have higher ids than `max_id`, so running the recorded query again selects the same records as long as none was changed or deleted.

`protego-cps verify-model PATH` (the model file or its manifest) checks the signature, with the keys in `MODEL_TRUSTED_KEYS_FILE` or `--trusted-keys FILE` (and the trainer's own key when `MODEL_SIGNING_KEY_FILE` is set), then runs the recorded query again and compares the records. It prints a JSON report and exits with:

| Exit | `status` | Meaning |
|------|----------|---------|
| 0 | `unchanged` | Every training record is as it was |
| 1 | `changed` | A training record was changed, or the query now selects different records |
| 1 | `invalid` | The model failed verification (signature, key, hash, metadata), or a `--training-data` export is not its training data (see below) |
| 3 | `unavailable` | The check could not be made: some training records are no longer stored (`RETENTION_DAYS` prunes them), the model predates provenance, `DEVICE_CLASSES_FILE` changed since a class model (or a shared model that left out classes with their own fields) was trained, or the model's fields are no longer configured |
| 4 | | The database could not be reached or used: one line on stderr names the database, host, port and user (never the password), and no report is printed |

`protego-cps train --reproduce MANIFEST`, where the trainer runs, trains the model again from the recorded records with the manifest's own detection settings and feature definition, without saving anything, and compares it with the signed model: the scores of every training record, the calibration, the training range and extent, and the replay, stuck-value, paired-field and cross-checks. It exits 0 when they are identical, 1 when they differ or the data changed, 3 when the check cannot be made, as above, and 4 when the database cannot be reached. Identical results need identical library versions as well as data; the report lists the versions that differ from the ones recorded (`environment_differences`).

### Exporting the training records

Both checks need the training records, so once `RETENTION_DAYS` has pruned them they report `unavailable`. To keep a model verifiable for longer, train with `protego-cps train --export-training-data DIR`: next to saving each model, it writes the records the model was trained on to `DIR/<model name>.training-data.jsonl.gz`. The file is exactly the text the signed data digest is computed over (`provenance.data.sha256`: a domain line, then one line per record with its id, timestamp, `source_id` and field values written so they restore exactly, in id order), gzip-compressed. Later, `protego-cps verify-model MODEL --training-data FILE` and `protego-cps train --reproduce MANIFEST --training-data FILE` use the file instead of the database (which they then do not open): the decompressed content's SHA-256 must equal the signed digest and its record count the signed count, so nothing in the file is trusted before it is checked. A file that differs in any byte, holds more or fewer records, or is not such an export is refused (`invalid`, exit 1); one that cannot be opened is `unavailable` (exit 3). Reading stops at the signed record count and at 1 MB per line, so a hostile file cannot exhaust memory.

The export holds plant data, as the database does, and needs the same protection. It is written only when asked for, readable by its owner only (mode 0600, in a directory created with mode 0700, on POSIX), and refused inside `MODEL_DIR`, which the detection service reads. Keep it where the trainer's backups go, under the same retention and access rules as the database.

Limits: without an export, reproduction needs the training records still stored, so with `RETENTION_DAYS` shorter than the training window's age it reports `unavailable`. Models trained before provenance was recorded have none, and neither do the models `protego-cps evaluate` fits, which are never saved.
