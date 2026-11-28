# Samsung tables with incoming SYN counts

Prepared November 28, 2026. Revised data directory:
`data/processed/unsw_samsung_r4/`.

Status: all six tables and partitions completed and verified. All 7,298 incoming
counts match the raw-header reference, and every existing feature value matches
the original extraction. New CSV hashes and row invariants passed final checks.
Original frozen data, baseline and scoring artifact hashes are unchanged.

## What changes

The same six camera-only working captures are processed using the updated
application feature extractor. Each minute gains `inbound_syn_count`: incoming
TCP packets with SYN set and ACK unset, including repeats. Existing outgoing
connection counts remain deduplicated and have their original meaning.

For example, a camera may receive 57 SYN requests while sending zero outgoing
SYN requests. The revised row records 57 in `inbound_syn_count` and 0 in
`new_connection_count`; outgoing SYN/ACK replies do not count as new starts.
This occurs in the real June 1 13:50 UTC row. The June 1 14:44 row has 1,009
incoming SYN requests and zero outgoing starts.

## Files and partitions

Individual `<date>_60s.csv` tables and `all_features_60s.csv` retain the original
rows and feature columns and add the incoming count. The original label file
is copied byte-for-byte as `window_labels.csv`. Partition selections are unchanged:

| Partition file | Rows |
|---|---:|
| normal_train_60s.csv | 479 |
| normal_validation_60s.csv | 120 |
| normal_test_60s.csv | 203 |
| attack_test_60s.csv | 460 |
| mixed_unlabeled_60s.csv | 6,030 |
| excluded_boundary_60s.csv | 6 |

The combined table contains 7,298 active minutes from 742,576 camera packets.
The names `normal_test` and `attack_test` preserve historical partition identity;
these previously examined rows are development data for the revised detector,
not a new independent final test. Unknown mixed traffic remains unknown, and
partial capture-edge rows remain excluded from training/validation/testing.

## Checks and provenance

Preparation recipe: `outputs/prepare_unsw_samsung_r4.py`.
New manifest: `data/processed/unsw_samsung_r4/manifest.json`.

Checks compare every old column's serialized value with the corresponding
original row, not just row counts. An independent raw-header pass checks incoming
IPv4 TCP SYN flags and direction by minute, plus every minute's packet and byte
totals. Every extracted incoming count must match this raw reference. The reference
excludes noninitial fragments; on these captures no additional incoming counts
were observed beyond that reference. This is not a general-purpose protocol audit.

Checks also verify original CSV hashes, exact feature/label joins, disjoint
partitions, preserved row selections, and complete partition coverage. The manifest
records working-capture hashes, application-source hashes, runtime versions,
new CSV hashes, extraction diagnostics, and incoming-count summaries by split.

Original tables, working captures, labels, baselines, frozen configuration and
scoring artifacts are preserved. No baseline training or detector scoring was
part of the table preparation step. Generated data and recipes are Git-ignored.

## Revised baseline trained

Subsequently trained November 28, 2026 using only the 479 revised normal training
rows from May 31 00:01 UTC inclusive to 08:00 UTC exclusive. Saved separately as
`outputs/samsung_r4_baseline.json`, with baseline/profile schema version 2.

For incoming SYN counts, the training rows contain 380 observed packets:

- Mean per minute: 0.7933194154488518.
- Population standard deviation: 1.0016047897043723.
- Initial threshold: `max(3, mean + 3 * std) = 3.7981337845619683`.
- R4 triggers at 4 or more incoming SYN requests in a minute, since the observed
  integer count must be strictly greater than the threshold.

The original nine destinations, outgoing connection threshold (3), byte threshold
(139686.80024636467), and training-window selection are unchanged. This is an
initial learned threshold, not yet a validated detector-performance result.

Verification independently recomputed all three numerical thresholds, checked
the training CSV hash against the new table manifest, and compared original rule
statistics, destinations and selected windows with the earlier baseline. Results
are saved in `outputs/samsung_r4_baseline_checks.json`.

Revised normal validation is now complete: one unchanged R1 DNS/NTP alert,
no R2/R3/R4 alerts in 120 minutes. The maximum incoming SYN count was 2.
See `docs/unsw_samsung_r4_validation.md`. Settings were unchanged.

Next: record the settings for a development comparison reporting R4 separately.
Fresh held-out data is needed for an independent revised final evaluation;
historical test partitions are now development data.
