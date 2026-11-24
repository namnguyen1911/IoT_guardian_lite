# Baseline training

## Purpose and current scope

Training calculates a separate statistical profile for each `(device_id,
window_seconds)` present in the selected interval. It learns the union of
outbound destination IPs, plus the mean and population standard deviation of
`new_connection_count` and `byte_count`. It does not learn time-of-day sequences,
apply rules to held-out windows, or establish whether a device is compromised.

## Ring time split

All intervals below use UTC dates and an exclusive end boundary:

| Purpose | Start inclusive | End exclusive | Active windows |
| --- | --- | --- | ---: |
| Training | 2017-03-07 | 2017-04-05 | 277 |
| Validation, reserved | 2017-04-05 | 2017-04-09 | 101 |
| Testing, reserved | 2017-04-09 | 2017-04-14 | 117 |

These total 495 active windows (approximately 56%, 20%, and 24%). The earlier
conversation's proposed counts of 297/101/97 were an arithmetic error. Exact
dates were kept unchanged; counts above were verified from the CSV. No rows
were moved to force 60/20/20 proportions or optimize results. Dates without
recorded traffic do not introduce zero rows.

The full feature CSV is read to validate keys and select dates, but only complete
windows in the training interval enter destination sets or numerical statistics.
Validation/test feature values are not used for tuning or scoring in this step.
Whole windows crossing a selection boundary are rejected rather than partly
included. A converted capture is the same session, not independent test data.

## Normal eligibility

The Ring baseline relies on the dataset paper's description of benign lab
traffic. This is a disclosed dataset-level assumption, not independent labels
for every minute. The required `--normal-source` option records the justification
and does not certify the data as normal. Unknown-status or anomalous traffic
must not be selected without a valid normal-data justification.

If a feature CSV includes an `is_anomaly` field, selected rows must contain
`false` or `0`; true, blank, and unknown labels are rejected. The Ring feature
CSV does not contain this field. Real and synthetic selected data cannot be
mixed in one baseline file. `data_source_type` is provenance, not an attack label.

## Threshold definition

For each numerical feature:

```text
threshold = max(minimum_floor, training_mean + sigma * training_population_std)
```

Defaults: sigma 3 for both features; connection floor 3 starts/window; volume
floor 1,024 captured bytes/window. A later rule should trigger only when the
observed value exceeds the threshold. Integer observations need not be rounded:
an initial threshold of 3.017 starts/window means 4 or more exceeds it.

Population standard deviation uses `ddof=0`, consistent with feature extraction.
When variance is zero, the threshold becomes `max(floor, mean)`. No additional
tiny-sample formula is claimed; insufficient samples are rejected. Each profile
requires at least 30 valid windows by default, configurable with a hard minimum
of two. Thirty active windows do not establish hours of continuous observation.

Parameters: `--min-training-windows`, `--connection-sigma`, `--volume-sigma`,
`--min-connection-threshold`, and `--min-volume-threshold-bytes`. All sigma and
floor values must be finite and nonnegative. Defaults are initial assumptions,
not measured optimal settings or guarantees of low false-positive rates.

The destination union retains local, multicast, and broadcast IPs as observed.
The detector's unexpected-destination rule applies documented external-unicast
exclusions; a destination list alone is not an alert policy. See `detection.md`.

## JSON output and input safeguards

`outputs/ring_baseline.json` has schema version 1, training provenance,
configuration, warnings, and a `profiles` list. Each profile contains:

- Device ID and window size; original training capture IDs.
- Training start and exclusive end as window boundaries, not packet timestamps.
- Training window count and exact capture/window keys for future overlap checks.
- Known destination IPs and feature statistics/thresholds.

Top-level provenance includes source CSV path and SHA-256, selected interval,
normal-data justification, real/synthetic marker, and included/excluded counts.
The CSV hash identifies the complete source artifact; it does not mean all its
rows were used for training. The selected window list identifies actual inputs.

Training rejects missing columns, duplicate columns/keys, invalid MACs, unaligned
or unsupported windows, invalid selected destinations/counts, selected anomalies,
mixed real/synthetic input, and overlapping device windows even under different
capture IDs. It validates counts and destinations only for selected rows. It
does not resolve arbitrary duplicate captures with nonoverlapping timestamps or
different device IDs. The detector checks overlap conservatively against the
saved training spans; this trainer does not score tests. A future evaluator must
also preserve the separation.

The baseline is created only after validation/calculation succeeds; existing
files are never overwritten. Write failures may still leave an incomplete file
and return an error. Profiles and window keys are sorted for deterministic JSON.

## Executed commands and results

```powershell
python -m pytest -q
python -m iot_guardian.cli train --features data/processed/ring_60s.csv --start 2017-03-07 --end 2017-04-05 --normal-source 'UNSW-IoTraffic paper describes benign lab traffic; normal eligibility is a dataset-level assumption, not independently labeled per minute. See docs/dataset_inventory.md.' --out outputs/ring_baseline.json
```

The full suite passed 35 tests (14 new baseline cases). Synthetic checks cover
hand-calculated statistics, separate device/size profiles, zero variance/floors,
held-out extreme values and destinations excluded from training, normal source
requirements, explicit anomaly labels, duplicate/overlapping keys, malformed
values, boundaries, minimum counts, CLI output, and preserving existing files.

Real baseline results, before any validation tuning:

| Item | Value |
| --- | ---: |
| Selected training windows | 277 |
| Excluded validation/test windows | 218 |
| Known destination IPs | 31 |
| Connection mean per active minute | 0.2490974729241877 |
| Connection population std | 0.9226634541937841 |
| Connection threshold | 3.0170878355055404 |
| Byte mean per active minute | 68831.71480144405 |
| Byte population std | 566935.376690138 |
| Byte threshold | 1769637.844871858 |

PowerShell independently recomputed training means and population standard
deviations from the CSV and matched the saved results within 0.000001. A separate
destination union matched all 31 addresses. Its initial destination-check script
needed explicit JSON-array flattening; the corrected check matched. This was a
verification-script issue, not a failed application test.

The large byte standard deviation reflects highly variable training activity.
It does not justify changing thresholds based on the final test set. No
validation/test scoring, threshold tuning, confusion matrix, or attack-detection
accuracy was produced during baseline training. Initial validation scoring has
since been completed without tuning; see `detection.md`. Final test windows
remain unscored and the baseline file remains unchanged.
