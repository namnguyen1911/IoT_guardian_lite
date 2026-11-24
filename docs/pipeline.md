# Project pipeline and current status

Status checked: November 24, 2026. This page describes actual implementation
and separates completed work from planned work. Start here for team onboarding.

## Goal

Read previously recorded IoT network traffic, learn a reference for each known
device's usual behavior, and flag unusual destinations, connection counts, or
traffic volume. An alert means review is needed; it does not prove an attack.
The application runs offline. Live capture and automated blocking are out of scope.

## Begin-to-end pipeline

```mermaid
flowchart TD
    A["1. Obtain authorized dataset and document its source — DONE"]
    B["2. Inspect capture, device identity, timestamps and format — DONE for Ring"]
    C["3. Extract active one-minute feature table — DONE: 495 rows"]
    D["4. Reserve chronological training, validation and test dates — DONE"]
    E["5. Train normal baseline — DONE: 277 training rows"]
    F["6. Implement three detection rules and explanatory alerts — NEXT"]
    G["7. Apply rules to validation period; review and choose thresholds — PLANNED"]
    H["8. Freeze baseline, exclusions and thresholds — PLANNED"]
    I["9. Score untouched test period — PLANNED"]
    J["10. Evaluate with independent labels, if available — PLANNED"]
    K["11. Package CLI, documentation and demo; optional dashboard — PLANNED"]
    L["Obtain trustworthy labels or document synthetic injections — PENDING"]
    A --> B --> C --> D --> E --> F --> G --> H --> I --> J --> K
    L --> G
    L --> J
```

**We are between steps 5 and 6.** The baseline is saved. There is no detector,
validation scoring, final test scoring, or evaluation implementation yet.
Implementing the detector is the next development milestone; it has not started.

## What happens at each stage

| Stage | Input | Work performed | Output / completion evidence |
| --- | --- | --- | --- |
| 1. Obtain data | Official UNSW-IoTraffic dataset | Download, preserve original files, record licensing and limitations | Dataset extracted locally; source and CC0 policy evidence in `dataset_inventory.md` |
| 2. Inspect | Ring capture | Check packet count, UTC range, endpoint MAC/IP mapping and traffic distribution | 39,107 packets; Ring MAC `88:4a:ea:31:66:9d`; observed assigned IPv4 `192.168.1.221` |
| 3. Extract features | Classic-PCAP copy plus verified Ring MAC | Group packets into UTC minute bins; calculate counts, bytes, sizes, destinations, protocols and TCP starts | `data/processed/ring_60s.csv`: 495 active minutes |
| 4. Reserve dates | Feature table | Choose chronological date boundaries and keep final test data out of tuning | Training 277 rows; validation 101; testing 117; boundaries below |
| 5. Train | Only eligible training rows | Union known destinations; calculate means, population standard deviations and initial thresholds | `outputs/ring_baseline.json`; 31 destinations and two numerical thresholds |
| 6. Detect (next) | Feature rows plus a matching device/window baseline | Implement R1, R2 and R3; reject training overlap for held-out scoring; explain each alert | Planned alerts table and one prediction/status per window |
| 7. Validate | Reserved validation rows and baseline | Review alerts, compare predefined settings, investigate false alarms where labels support that conclusion | Planned validation report and chosen settings |
| 8. Freeze | Reviewed baseline and configuration | Record fixed thresholds, destination exclusions and evaluation design | Planned reproducible final configuration |
| 9. Test | Untouched reserved test rows and frozen settings | Apply the same rules without retuning on results | Planned final alerts and per-window predictions |
| 10. Evaluate | Predictions plus trustworthy independent labels | Match capture/device/window keys; compute confusion matrix and defined metrics | Planned metrics only if labels support them; otherwise report detections and limitations |
| 11. Deliver | Implemented pipeline and verified results | Document reproducible setup, prepare demo/report/slides; optional Streamlit dashboard after CLI | Planned final project package; current README is partial setup documentation |

The application already supports `inspect`, `extract`, and `train`. Future
`detect` and `evaluate` commands are not available yet. No application feature
is being claimed complete just because it appears in this plan.

## How the data is divided

All dates below are UTC in 2017. End boundaries are exclusive.

| Purpose | Start inclusive | End exclusive | Active rows | Current use |
| --- | --- | --- | ---: | --- |
| Training | March 7 | April 5 | 277 | Used to calculate the saved baseline |
| Validation | April 5 | April 9 | 101 | Reserved; no detector scoring or tuning yet |
| Final test | April 9 | April 14 | 117 | Reserved; no detector scoring or tuning yet |

This is a time split of one device recording, not three independent datasets.
Rows remain in one CSV; the trainer selects the training interval. Separate
validation/test CSV files have not been created. The actual proportions are
approximately 56% / 20% / 24%; preserving whole dates was preferred to forcing
equal proportions. Initial baseline configuration is not validation-tuned.

The whole recording was explored for data quality and media traffic before
training. Therefore, the test period is held out from baseline calculations and
threshold tuning, but has not been entirely unseen during exploratory analysis.
Disclose this limitation in any final evaluation.

Do not shuffle individual packets into train/test sets. Do not call the converted
Ring copy an independent test capture. If final test findings lead to changes,
that period becomes development data; a new untouched final check is needed.

## What training has learned so far

| Item | Initial Ring baseline |
| --- | ---: |
| Known destination IPs | 31 |
| Average new TCP connections per active minute | 0.2491 |
| Connection threshold | 3.0171; integer counts of 4 or more would exceed it |
| Average bytes per active minute | 68,831.71 |
| Traffic-volume threshold | 1,769,637.84 bytes per active minute |

Thresholds use `max(minimum_floor, mean + 3 × population_std)`. The file records
exact statistics, source CSV SHA-256, selected dates and training window keys.
The current CSV fingerprint matches the baseline's recorded source.

These are descriptions of the selected training data, not detection accuracy.
The baseline includes a large media burst; high traffic variation is reflected
in the volume threshold. No trained time-of-day pattern or complex ML model is used.

## The next milestone: three explainable rules

| Rule | Question | Planned output |
| --- | --- | --- |
| R1: unexpected destination | Did the device contact a new external unicast IP, after configured exclusions? | New IP(s), known-set reference, and reason |
| R2: increased connections | Did outbound TCP connection starts exceed the device's threshold? | Observed count, threshold, and reason |
| R3: abnormal volume | Did attributed captured bytes exceed the device's threshold? | Observed bytes, threshold, and reason |

Future scoring must use the same device and window size as its baseline. Unknown
devices require a separate review status, not an automatic malicious label.
Local/broadcast/multicast exclusions for R1 still need implementation. The known
destination union currently preserves those addresses as observed.

Several rules can fire in the same minute, but primary evaluation must count
that as one predicted-positive window. Alerts should remain traceable to the
capture, device, UTC window, rule, observed value, threshold and explanation.

## What we can and cannot claim

- The pipeline has inspected real traffic, extracted features and trained a
  statistical baseline for one selected Ring device. Other devices are not
  validated end to end yet.
- The existing test suite last passed 35 tests for parsing, feature calculations,
  baseline statistics and input safeguards. These are software tests, not proof
  of attack-detection performance.
- Every exported Ring minute's packet and byte totals matched TShark aggregation.
  Baseline statistics and destinations were independently checked from the CSV.
- Only active minutes appear in the feature table. Missing minutes are not
  assumed to be zero activity; capture coverage remains uncertain.
- Normal training eligibility relies on the dataset's benign-traffic description,
  not verified minute-level labels. Activity annotations and trustworthy attack
  labels have not been established for this capture.
- Validation alert review is possible without labels, but confirmed false-positive
  rates and attack recall require independent ground truth. If synthetic
  anomalies are used, document the method and keep those claims separate from
  real attacks. Do not define ground truth from the detector's own alerts.
- License/source details and the unresolved documented-27 versus downloaded-26
  original-PCAP discrepancy remain in the dataset inventory.

## Where teammates should look

| Location | Purpose |
| --- | --- |
| `README.md` | Setup and commands that currently work |
| `PROJECT_SPEC.md` | Full requirements and intended deliverables |
| `src/iot_guardian/cli.py` | Terminal command definitions and dispatch |
| `src/iot_guardian/pcap_reader.py` | Shared classic-PCAP reading and inspection |
| `src/iot_guardian/feature_extractor.py` | Per-device window calculations and CSV export |
| `src/iot_guardian/baseline.py` | Training selection, statistics, thresholds and JSON export |
| `tests/` | Synthetic fixtures and automated checks |
| `docs/dataset_inventory.md` | Dataset provenance, verified findings and open questions |
| `docs/features.md` | Exact feature meanings and limitations |
| `docs/baseline.md` | Training settings, split dates and results |
| `data/raw/` | Local original dataset and separate converted Ring copy; ignored by Git |
| `data/processed/ring_60s.csv` | Locally generated feature table; ignored by Git |
| `outputs/ring_baseline.json` | Locally generated baseline; ignored by Git |

GitHub contains source, tests and documentation. Teammates must acquire the data
and regenerate outputs using README commands; those large/local artifacts are
not included in a clone. Wireshark/TShark supports inspection and conversion;
the application itself uses Python/Scapy for its implemented processing.

## Immediate handoff

Review this status and the rule contracts before the next coding milestone.
Next implementation is the detector with tests for all three rules, unknown
devices, matching window sizes, overlap prevention and clear alert explanations.
Only after those checks should validation scoring begin. Additional application
coding remains subject to the project owner's permission.
