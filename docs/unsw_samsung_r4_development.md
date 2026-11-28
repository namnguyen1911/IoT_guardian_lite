# Incoming SYN rule: Samsung development comparison

Completed November 28, 2026. This uses previously inspected attack data to
investigate the new rule. It is not an independent final evaluation.

Scored the 460 historical annotated-overlap minutes using
`data/processed/unsw_samsung_r4/attack_test_60s.csv` and the unchanged separate
`outputs/samsung_r4_baseline.json`. All four rules were active, with an empty
destination allowlist. R4's saved threshold is 3.7981337845619683, so at least
four incoming SYN-without-ACK packets per minute trigger it.

## R4 measured separately

| Annotation family | Minutes | R4 flagged | Periods with R4 / periods |
|---|---:|---:|---:|
| TCP SYN to device | 99 | 99 | 9 / 9 |
| TCP SYN reflection | 99 | 99 | 9 / 9 |
| ARP spoofing | 33 | 0 | 0 / 3 |
| PingOfDeath | 33 | 0 | 0 / 3 |
| UDP to device | 66 | 0 | 0 / 6 |
| SNMP | 99 | 0 | 0 / 9 |
| Smurf | 33 | 0 | 0 / 3 |

R4 flags all 198 minute rows overlapping the 18 annotated SYN periods. This
includes 162 full attack minutes and 36 partial boundary minutes. Incoming counts
in these flagged rows range from 4 to 1,193. These alerts are based on elevated
incoming SYN counts themselves, independently of the new-destination rule's
decision. Prior representative packet review observed repeated incoming SYNs
and camera SYN/ACK responses; see `docs/unsw_samsung_final_packet_review.md`.

R4 produces no alerts in the other 262 attack-overlap minutes. It targets SYN
traffic, so this does not resolve ARP, UDP, or ICMP detection. Its prior normal
validation run also produced zero R4 alerts across 120 minutes, whose maximum
incoming count was two.

## Overall flags versus explanation

| Rule | Alert minutes |
|---|---:|
| R1 | 438 |
| R2 | 1 |
| R3 | 119 |
| R4 | 198 |

Across rules, 438 distinct minutes are flagged, exactly the same set as before.
R4 adds no newly flagged minutes because its 198 alerts overlap R1's flags.
Its benefit here is a more directly relevant explanation for SYN attack-period
alerts, rather than relying only on messaging-service IP novelty. Rule counts
overlap and cannot be added to obtain distinct flagged minutes.

The 22 previously missed ARP-spoofing minutes remain missed. The known R1 service
novelty limitation remains unchanged. The revised detector therefore should not
be described as generally solving all attack detection, or as independently
validated at 100% SYN detection beyond this inspected sample.

## Verification and artifacts

Checked the baseline hash against its training record and the attack feature hash
against the revised dataset manifest. All 460 prediction keys match the features;
each was joined to its original time-based label. Every R4 decision agrees with
the incoming count exceeding the saved threshold. R1–R3 alert rows exactly match
the original experiment, and old/new overall flagged-minute sets are identical.
Original final-result artifact hashes remain unchanged.

- Rule/prediction files: `outputs/samsung_r4_development/attack/`.
- Metrics and family/boundary breakdowns: `outputs/samsung_r4_development/comparison.json`.
- All 42 period summaries: `outputs/samsung_r4_development/period_comparison.csv`.
- Verification and generated-file hashes: `outputs/samsung_r4_development/verification.json`.

No threshold, destination, allowlist, or application change was made during this
comparison. Since the rule was motivated by these previously examined attacks,
fresh held-out data is still needed for independent performance claims. Period
labels do not establish that every packet in a flagged minute is malicious.

Subsequently, the user requested third-normal-part scoring followed by an attack
rerun. That ordered comparison found one R4 alert in 203 normal minutes and
identical attack results. See `docs/unsw_samsung_r4_ordered_comparison.md`.

Next proposed task: design an ARP identity-change check for the missed router
claims. Agree on trusted mapping evidence and false-positive handling before
implementing another rule, and reserve new evaluation data before tuning.
