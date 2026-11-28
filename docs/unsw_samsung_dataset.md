# Samsung one-minute dataset

Prepared from local UNSW_IoT_Attack recordings on November 27, 2026.
Device: Samsung camera, Ethernet MAC `00:16:6c:ab:6b:88`.

## Completed result

Six recordings produced **7,298 rows from 742,576 camera-attributed packets**.
Every minute's packet and byte totals matched the original-capture reference.
All 42 annotation periods are represented. Final partitions are:

| Partition | Rows |
|---|---:|
| Normal training | 479 |
| Normal validation | 120 |
| Held-out normal test | 203 |
| Annotated attack-period test | 460 |
| Mixed recording, unknown label | 6,030 |
| Excluded capture-edge minutes | 6 |

Of the 460 attack-period minutes, 82 overlap only part of an annotated period.
Checks passed for unique windows, complete feature/label joins, disjoint and
exhaustive partitions, protocol counts summing to packet counts, and destination
counts matching their address sets. CSV SHA-256 hashes and check results are in
`outputs/unsw_samsung_dataset_checks.json`; the checking recipe is
`outputs/check_unsw_samsung_dataset.py`.

## Pipeline and files

Original multi-device PCAPNG recordings → camera-MAC-filtered classic PCAP
working copies → existing feature extractor → one row per active UTC minute →
separate time-based labels and chronological partitions.

Generated data is in `data/processed/unsw_samsung/`:

- `all_features_60s.csv`: combined feature table using the existing application schema.
- `window_labels.csv`: labels joined by capture_id, device_id, window_start_utc,
  and window_seconds. Keep labels separate from input features.
- `normal_train_60s.csv`: May 31, 00:01–08:00 UTC, 479 minutes.
- `normal_validation_60s.csv`: May 31, 08:00–10:00 UTC, 120 minutes.
- `normal_test_60s.csv`: May 31, 10:00–13:23 UTC, 203 minutes.
- `attack_test_60s.csv`: complete capture minutes overlapping an annotated attack.
- `mixed_unlabeled_60s.csv`: complete mixed-recording minutes without an annotation overlap.
- `excluded_boundary_60s.csv`: partially recorded first/last capture minutes.
- Individual `<date>_60s.csv` files: unpartitioned per-recording features.
- `captures/`: generated camera-only classic PCAP working copies.
- `manifest.json`: source paths, sizes and modification times, annotation hash,
  extraction diagnostics, comparison results, partition counts, and caveats.

Time ranges are start-inclusive and end-exclusive. These initial normal
partitions follow the previously proposed chronological split. A separate Samsung
baseline has now been trained as described below. The 120 normal validation
minutes have also been scored. Frozen held-out normal and attack tests were
subsequently completed; see `docs/unsw_samsung_final_test.md`.

## What one row means

A row summarizes all packets attributed to the camera in a minute: packet and
byte counts, packet sizes, protocols, outbound destinations and ports, and
deduplicated outbound TCP SYN starts. It does not represent one packet.
Feature definitions are in `docs/features.md`.

Example: May 31 00:01 UTC has 32 packets and 11,276 captured bytes. Its outbound
destination set includes `13.56.222.110`, `192.168.1.192`, and `239.255.255.250`.
The application later applies its destination exclusions; these are not all
external unicast destinations.

## Label interpretation

Normal status is based on the supplied Benign folder designation, not independent
certification. Mixed recordings are June 1, 2, 3, 5, and 6. Annotations come from
`annotations/annotations/00166cab6b88.csv` (42 periods).

Annotation ranges are interpreted as `[start,end)` in epoch seconds. Any positive
overlap assigns `attack_period_overlap`; this is a minute-level period label,
not a claim that every packet is malicious. `attack_overlap_seconds` and
`attack_boundary_minute` distinguish partially overlapping attack minutes.
Report those boundary minutes separately when evaluating performance.

Unannotated minutes in mixed recordings are `unknown`. They are not training
data or verified normal examples. Capture-edge minutes are excluded from all
training, validation, and test partitions even if an annotation overlaps them.
Capture start/end span alone does not prove uninterrupted recording inside it.
Absent minutes are not filled with zeros.

## Conversion, checks, and reproducibility

Original recordings are preserved. A local preparation recipe is saved as
`outputs/prepare_unsw_samsung.py`. It uses Scapy RawPcapNgReader to select Ethernet
frames whose source or destination is the camera MAC, then writes classic PCAP
with nanosecond timestamps and original captured/wire lengths. Conversion asserts
that the source timestamp is exactly representable; the application uses its
existing classic-PCAP reader and feature extractor without changes.

During the original-capture pass, the recipe independently accumulates packet
and byte totals by minute and compares every extracted row against those totals.
It also compares per-file packet/row totals with the earlier investigation,
checks for overlapping device windows across captures, verifies normal partition
counts, and checks that all 42 annotation periods appear in the label table.

The recipe refuses existing generated captures/tables; it is not an in-place
update command. The data and outputs directories are ignored by Git, so sharing
this documentation alone does not distribute the captures or tables.

## Limits and next step

This is an initial experiment from one partial normal day. A longer normal
period would be needed to assess long-term behavior. Current R2 watches outbound
SYN starts, whereas the observed SYN attacks mainly arrive at the camera. R3
may respond to volume increases; actual performance remains unmeasured.

## Initial Samsung baseline

Saved locally in `outputs/samsung_baseline.json`. Trained only from the 479 rows
in `normal_train_60s.csv`, May 31 00:01 UTC inclusive to 08:00 UTC exclusive.
Normal eligibility relies on the supplied Benign recording designation.
Validation and test data were not used to fit the baseline.

| Feature | Training mean per minute | Population standard deviation | Initial threshold |
|---|---:|---:|---:|
| Captured bytes, both directions | 15,047.0292 | 41,546.5903 | 139,686.8002 |
| Unique outbound TCP SYN starts | 0 | 0 | 3 |

Settings use the existing defaults: `max(floor, mean + 3 * population_std)`,
with floors of 1,024 bytes and 3 connections. The detector triggers only when
the observed value exceeds the threshold: at least 139,687 bytes or 4 outbound
starts in a minute. Zero observed outbound SYN starts does not mean no TCP
traffic: already-established connections can carry packets without a new SYN.

The baseline stores 9 observed outbound destination IPs, including local/group
addresses; R1 applies its external-destination exclusions during detection.
These thresholds are initial settings, not validated detection performance.

Verification confirmed the training CSV matches the preparation-stage SHA-256,
recomputed thresholds from its rows, and checked that the stored destination
set equals the training union. Results: `outputs/samsung_baseline_checks.json`.
The existing Ring baseline and application source code were not changed.

Normal validation produced one R1 alert in 120 minutes, at May 31 08:36 UTC
for new destination `27.124.125.250`. There were no R2 or R3 alerts. Settings
were unchanged. See `docs/unsw_samsung_validation_review.md`.

Packet review found a matching DNS/NTP exchange consistent with ordinary time
synchronization. Settings have now been frozen without changes; see
`docs/unsw_samsung_final_config.md`. Final evaluations are now recorded in
`docs/unsw_samsung_final_test.md`. Next: review representative flagged and missed
attack-period packets without retuning against the final outcomes.
