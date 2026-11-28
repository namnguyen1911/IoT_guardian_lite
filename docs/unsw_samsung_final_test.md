# Samsung final test results

Completed November 28, 2026 using the frozen Samsung configuration. No thresholds,
destination sets, allowlist entries, or application source files were changed.

## Results

| Group | Scored minutes | Flagged minutes | Flagged percentage |
|---|---:|---:|---:|
| Held-out normal | 203 | 0 | 0% |
| Annotated attack overlap | 460 | 438 | 95.22% |
| Fully overlapping attack minutes | 378 | 357 | 94.44% |
| Partial attack-boundary minutes | 82 | 81 | 98.78% |

There were 558 individual attack-period rule alerts across 438 distinct minutes:
R1 (new external destination) 438; R2 (outbound SYN starts) 1; R3 (captured bytes)
119. Rule counts overlap and must not be added to count flagged minutes.
All 42 annotated periods overlap at least one flagged minute. All 22 unflagged
attack-overlap minutes belong to ARP-spoofing periods.

| Attack family | Periods with a flagged minute / periods | Flagged minutes / minutes |
|---|---:|---:|
| ARP spoofing | 3 / 3 | 11 / 33 |
| TCP SYN to device | 9 / 9 | 99 / 99 |
| TCP SYN reflection | 9 / 9 | 99 / 99 |
| PingOfDeath | 3 / 3 | 33 / 33 |
| UDP to device | 6 / 6 | 66 / 66 |
| SNMP | 9 / 9 | 99 / 99 |
| Smurf | 3 / 3 | 33 / 33 |

## What these results mean

The frozen detector flags 95.22% of these annotated-overlap minutes. This is
period-label sensitivity on this selected sample, not 95.22% overall accuracy
or proof that the detector recognized each underlying attack mechanism.

Every flagged minute triggered R1. Consequently, R2 and R3 added no uniquely
flagged minutes beyond R1 in this sample. New destinations may reflect ordinary
service rotation as well as attack activity; traffic inside an attack period
can include normal packets. For example, new-destination evidence includes
`52.53.39.201` in 265 minutes and `149.171.36.232` in 130 minutes, but this
evaluation alone does not identify their roles. Packet review is needed before
attributing these alerts to attacks.

The zero normal-test flags apply only to the 203 selected normal minutes. The
earlier validation set had one likely benign DNS/NTP novelty alert. This single
device and short normal baseline do not establish deployment false-positive
rates, natural attack prevalence, precision, or packet-level accuracy.

The 6,030 unknown mixed minutes and 6 partial capture-edge minutes remain excluded
as specified before testing. Attack-boundary minutes are reported separately.

## Verification and artifacts

Before scoring, verified the frozen JSON sidecar, every recorded source/data/
supporting file hash, Python and Scapy versions, Git commit, baseline contents,
empty allowlist, time bounds, device/window identity, expected row counts, and
unused output paths. Both runs used the recorded argument lists. Prediction keys
match their input rows, all devices were known, and all 42 annotation periods
were represented. Baseline and frozen-record hashes remained unchanged afterward.

- Frozen pre-run record: `outputs/samsung_final_config.json` (preserved).
- Normal results: `outputs/samsung_final_test/normal/`.
- Attack results: `outputs/samsung_final_test/attack/`.
- Per-period results: `outputs/samsung_final_test/attack_period_results.csv`.
- Completion, metrics, and artifact hashes: `outputs/samsung_final_test/completion_record.json`.
- Local execution and evaluation recipe: `outputs/run_samsung_final_tests.py`.

The detector's own metadata states that it does not evaluate ground-truth labels.
The separate execution recipe joined its predictions to the prepared annotation
table to calculate the period-level results above. Generated outputs are ignored
by Git. The original freeze still records its pre-run status; completion is
recorded separately rather than rewriting that snapshot.

Packet review is now recorded in `docs/unsw_samsung_final_packet_review.md`.
All 438 flagged minutes include a new address listed in captured DNS answers for
the camera's messaging-service name; 239 have only such addresses as R1 evidence.
All 22 missed minutes contain false router ARP claims. These findings limit any
interpretation of the high flagged-minute rate as attack-specific recognition.
Some packet examples also show directly relevant volume/reflection signals.

Next: agree on improvements and a fresh held-out evaluation plan. Preserve this
run and do not tune against these results and reuse them as an independent final test.
