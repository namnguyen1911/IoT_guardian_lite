# Samsung configuration frozen before final tests

Recorded November 28, 2026 (America/Los_Angeles).

Local record: `outputs/samsung_final_config.json`.
Integrity sidecar: `outputs/samsung_final_config.sha256`.
Record SHA-256:
`87d3edd692dd7fae682c0cf56420bb1ea4372b3df189f51838b887e6a94633af`.

This preserves the intended experiment settings. The detector does not
automatically load or enforce this record, and it is not a filesystem lock.
Before running final tests, verify its sidecar, recorded file hashes and runtime,
then use the exact recorded commands and new output paths.

## Decision

Keep the initial Samsung baseline unchanged, including its nine observed
destinations and empty destination allowlist. Do not add the validation time
server to the baseline or create an exception for it.

- Device: `00:16:6c:ab:6b:88`; active 60-second UTC windows.
- Training: 479 normal minutes, May 31 00:01–08:00 UTC.
- R1: previously unseen global-unicast outbound destination, existing exclusions.
- R2: outbound SYN count strictly greater than 3 (at least 4).
- R3: captured bytes strictly greater than 139686.80024636467 (at least 139687).

Validation scored 120 normal minutes with one R1 alert, no R2/R3 alerts.
Packet review found a DNS lookup of `pool.ntp.org` followed by a matched NTP
exchange with the new address. Preserve this likely benign novelty alert as
a measured limitation. See `docs/unsw_samsung_validation_review.md`.

## Planned final evaluation

| Group | Input | Minutes |
|---|---|---:|
| Held-out normal | normal_test_60s.csv | 203 |
| Annotated attack overlap | attack_test_60s.csv | 460 |

Both inputs are under `data/processed/unsw_samsung/`. Planned output directories
are `outputs/samsung_final_test/normal/` and `outputs/samsung_final_test/attack/`.
Exact argument lists and time bounds are recorded in the JSON.

Report flagged normal minutes and flagged attack-period minutes, with per-rule
counts. Separate the 378 fully overlapping attack minutes from 82 partial
attack-boundary minutes. Also report coverage of the 42 annotated attack periods
by flagged minutes; this is minute-level period coverage, not exact packet
detection or latency. Exclude unknown mixed traffic and partial capture edges.

Normal status relies on the dataset folder designation, and attack-period labels
do not classify every packet as malicious. The selected groups do not establish
natural attack prevalence or deployment precision. Current R2 measures outgoing
starts rather than the incoming SYN flood signal.

## Verification and status

Confirmed baseline hash matches training and validation records, and all prepared
CSV hashes match the dataset check record. Saved hashes of feature tables,
annotations, validation evidence, preparation recipes, application/test sources,
and configuration files, together with Python/Scapy versions and the Git commit.
The newly written JSON and its integrity sidecar were checked successfully.

**No final tests were run as part of creating this freeze.** They were subsequently
completed on November 28; see `docs/unsw_samsung_final_test.md` and the separate
completion record. The original frozen JSON remains a pre-run snapshot. Application code,
thresholds, destination sets, and the separate Ring experiment remain unchanged.
Retain this pre-run snapshot and write future results separately. Do not tune
using held-out results; revised settings need a fresh independent final evaluation.
