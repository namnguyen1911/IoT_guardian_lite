# Samsung normal validation results

Run November 28, 2026 using the existing detector and unchanged Samsung baseline.

Input: `data/processed/unsw_samsung/normal_validation_60s.csv`.
Baseline: `outputs/samsung_baseline.json`.
Selection: May 31, 2018, 08:00 UTC inclusive to 10:00 UTC exclusive.

## Results

- 120 known-device minutes scored; 1 flagged minute (0.83%).
- R1 (new external destination): 1 alert.
- R2 (outbound TCP connection starts): 0 alerts.
- R3 (captured byte volume): 0 alerts.
- No unknown-device minutes; no destination allowlist exceptions.

The only alert is May 31 08:36 UTC. The camera contacted `27.124.125.250`,
which was absent from the nine training destinations and passed the detector's
global-unicast destination policy. This is a new-destination observation, not
evidence on its own that the traffic was malicious.

The recording is designated normal by the dataset's Benign folder. Under that
designation, this is one apparent false-positive minute out of 120. The packet
review below identifies an NTP exchange with that destination.
These results do not measure attack detection, precision, or recall.

## Artifacts and verification

Generated files: `outputs/samsung_validation/alerts.csv`,
`alerts_windows.csv`, and `alerts.metadata.json`.

Verified the validation CSV hash against the preparation-stage check record,
the baseline hash against the training check record, and consistency between
120 prediction rows, one flagged row, and one alert.

Baseline SHA-256:
`d6a1cf2290a6872b5a6ac1a9e3b683bea883afe18becdc301c350e765979f893`.

No baseline settings, application code, or destination exceptions were changed.
Held-out normal and attack tests were not run.

## Flagged-minute packet review

Reviewed November 28, 2026 from the Samsung-only classic working copy of
May 31. Inspected all 133 camera packets from 08:35:00 UTC inclusive to
08:38:00 UTC exclusive. The flagged minute contains 65 packets, 17,890 bytes:
7 ARP, 26 TCP, and 32 UDP packets. It has zero outbound TCP SYN starts.
Minute packet/byte totals match the validation feature row.

Observed sequence on May 31, 2018, all times UTC:

1. 08:36:37.840949: camera `192.168.1.248:40018` asks its DNS server
   `192.168.1.1:53` for the IPv4 address of `pool.ntp.org` (transaction 37410).
   An IPv6 query follows, with a no-answer response.
2. 08:36:37.854964: the matching IPv4 DNS response lists
   `27.124.125.250`, `52.65.237.49`, `203.100.61.10`, and `192.189.54.33`.
3. 08:36:37.896742: camera UDP port 46919 sends a 48-byte NTP request to
   `27.124.125.250:123`.
4. 08:36:37.942332: that server replies to the camera's same UDP port with a
   48-byte NTP response, 45.59 ms after the observed request.

NTP decoding shows version 3, client mode 3 for the request, server mode 4 for
the response, and response stratum 2. The response origin timestamp equals
the request transmit timestamp, supporting a matched request/response pair.
There are only two packets involving this IP in the three-minute context.

Interpretation: this is consistent with ordinary DNS-driven time synchronization.
The alert occurred because the selected server IP was absent from training;
newness alone is not maliciousness. Packet evidence supports treating this as
a likely benign novelty alert under the dataset's normal designation. DNS/NTP
fields do not cryptographically authenticate the service or prove the entire
minute is clean; other TCP sessions were not subjected to full application review.

Evidence is saved in `outputs/samsung_validation/packet_review/`:
`packets_0835_0837.json` and `summary.json`. The JSON timestamp fraction is
nanoseconds within the displayed whole second. Baseline hash was checked again
and remained unchanged. No allowlist entry or threshold adjustment was made.

The intended configuration is now frozen in `outputs/samsung_final_config.json`;
see `docs/unsw_samsung_final_config.md`. Keeping current settings preserves the
measured limitation that DNS-selected new time-server IPs may trigger R1.
Next: verify the frozen record and run held-out normal and attack evaluations.
