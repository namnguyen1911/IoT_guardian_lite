# Revised Samsung normal validation

Completed November 28, 2026. Scored the 120 normal validation minutes from May 31
08:00 UTC inclusive to 10:00 UTC exclusive, using the separate schema-2 baseline
`outputs/samsung_r4_baseline.json` and revised features in
`data/processed/unsw_samsung_r4/normal_validation_60s.csv`.

All four rules were active. Results:

| Rule | Alert minutes |
|---|---:|
| R1, new external destination | 1 |
| R2, outgoing SYN starts | 0 |
| R3, captured byte volume | 0 |
| R4, incoming SYN packets | 0 |

One of 120 minutes was flagged. The R1 alert is identical to the original
validation result: 08:36 UTC, new destination `27.124.125.250`. Previous packet
review found a DNS answer for `pool.ntp.org` followed by a matched NTP exchange,
consistent with ordinary time synchronization. See
`docs/unsw_samsung_validation_review.md`; no additional packet review was needed
to explain the unchanged evidence.

The largest incoming SYN count was 2 per minute, below the saved R4 threshold
3.7981337845619683. R4 therefore produced no apparent false-positive minutes in
this selected normal validation sample. This is not a general false-positive
guarantee and does not establish attack detection performance.

Verified that the baseline hash matches its training check record, the validation
CSV matches the revised dataset manifest, all 120 prediction rows are present,
and alert rows exactly match the earlier three-rule validation output.
No thresholds, destinations, allowlist entries, or application code were changed.

Artifacts: `outputs/samsung_r4_validation/alerts.csv`, `alerts_windows.csv`,
`alerts.metadata.json`, and `verification.json`.

The unchanged-settings development comparison is now complete; see
`docs/unsw_samsung_r4_development.md`. R4 flags all 198 minute rows in the annotated
SYN periods and none in other attack families. This comparison uses previously
inspected data, not a new independent final test. Fresh held-out data remains
necessary for independent performance claims.
