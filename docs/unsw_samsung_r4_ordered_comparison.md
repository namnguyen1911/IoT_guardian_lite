# Revised Samsung: normal test followed by attack comparison

Completed November 28, 2026, in the user-requested order:

1. Score the third normal partition: May 31, 10:00–13:23 UTC, 203 minutes.
2. Score the annotated-overlap attack partition: June 1–7 selection, 460 active minutes.

Both runs used `outputs/samsung_r4_baseline.json` unchanged, with all four rules
active and an empty allowlist. No threshold was adjusted after the normal run.
Separate outputs preserve the earlier attack comparison and historical final tests.

## Results

| Input | Minutes | Flagged minutes | R1 | R2 | R3 | R4 |
|---|---:|---:|---:|---:|---:|---:|
| Third normal partition | 203 | 1 | 0 | 0 | 0 | 1 |
| Annotated attack overlap | 460 | 438 | 438 | 1 | 119 | 198 |

Counts for individual rules overlap. They cannot be summed to count distinct
flagged minutes.

### Normal alert

May 31 **11:03 UTC** has **6 incoming SYN-without-ACK packets**, exceeding
the saved threshold **3.7981337845619683** (integer trigger: at least 4).
No other rule triggers in this minute.

Under the supplied Benign folder designation, this is one apparent false-positive
minute out of 203, approximately **0.49%** in this sample. Subsequent packet review
found six distinct completed local HTTP requests for `/rootDesc.xml`, each with
200 OK and an orderly close, supporting a likely benign interpretation. See
`docs/unsw_samsung_r4_normal_packet_review.md`. This is not a general measure of
deployment false-positive rates. The earlier 120-minute
normal validation sample had zero R4 alerts; that remains a separate result.

### Attack rerun

Predictions and alert rows exactly match the prior R4 development comparison:

- R4 flags 99/99 SYN-to-device minutes and 99/99 SYN-reflection minutes.
- R4 does not flag any of the other 262 attack-period minutes.
- Across all four rules, 438/460 minutes are flagged; the same 22 ARP-spoofing
  minutes remain unflagged.

See `docs/unsw_samsung_r4_development.md` for per-family and boundary breakdowns.
The original R1 messaging-service novelty limitation remains. R4's SYN signal
is measured separately rather than inferred from the combined flagged count.

## Verification and interpretation

Before scoring, verified the separate baseline against its training check hash
and both input CSVs against the revised dataset manifest. Checked expected counts,
all four active rules, no unknown devices, identical baseline hashes between
runs, prediction/alert count consistency, and exact equality of rerun attack
rows with the prior development output.

Outputs: `outputs/samsung_r4_ordered_comparison/normal/` and `attack/`.
The separate `completion_record.json` records execution order, counts, the normal
alert, baseline hash, and result artifact hashes.

Running normal before attack now follows the requested sequence. It does not
restore independence: the attack data had already been examined and motivated R4.
These are development comparisons, not a fresh final evaluation.

The 11:03 packet review is complete; the threshold remains unchanged. Next:
agree whether R4 should remain a broad review alert or use additional completion
evidence, without silently adjusting settings to eliminate this inspected result.
