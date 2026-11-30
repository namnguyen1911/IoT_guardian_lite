# R7: incoming IPv4 ICMP echo requests

Implemented November 29, 2026 after inspecting normal and annotated ICMP traffic.
This detects a high incoming echo-request count. It does not identify the specific
PingOfDeath or Smurf exploit mechanism, and it does not treat all ICMP as malicious.

## Measurement and training

`inbound_icmp_echo_request_count` counts directly decoded IPv4 ICMP type 8, code 0
packets whose Ethernet destination is the selected device. Repeats count separately.
Echo replies, outgoing requests, other ICMP messages, noninitial fragments without
a decoded ICMP header and ICMPv6 do not contribute. The existing UTC 60/300-second
active-window policy applies.

Additional context columns are `outbound_icmp_echo_reply_count` (type 0/code 0 sent
by the device) and `icmp_type_counts_json` (directional keys such as `in:8/0`).
Packet sizes and fragmentation were separately inspected in the analysis outputs;
they are not new R7 threshold inputs.

Normal-only training saves mean, population standard deviation and
`max(min_inbound_icmp_echo_threshold, mean + icmp_echo_sigma * std)`.
The default floor and sigma are 3. An observed count must exceed the threshold.
CLI options: `--icmp-echo-sigma` and `--min-inbound-icmp-echo-threshold`.

## What the investigation supports

The 479 training, 120 validation and 203 third-normal-part rows contain no incoming
echo requests. Another 4,277 complete active minutes across May 28-30 also contain
none, but include eight incoming ICMP type 3/code 3 port-unreachable messages.
Those errors are correctly outside R7's measurement.

The 66 minute rows overlapping labeled ICMP periods have 17-1,025 incoming echo
requests per minute. Their captured frames are at most 60 bytes; encoded IP lengths
are at most 33 bytes for PingOfDeath-labeled traffic and 32 for Smurf-labeled traffic.
No IP fragmentation is observed in those selected periods. Thus this evidence
supports echo-load detection, not oversized-packet or broadcast-amplification claims.
Observed incoming destinations are camera IPv4 192.168.1.248; source IP alone does
not authenticate the physical sender or establish whether it was spoofed.

Zero normal echo observations cannot establish what a reasonable rate of legitimate
diagnostic ping should be. A normal user sending more than three requests per
minute can trigger the initial rule. Threshold 3 is a fallback assumption, not a
learned guarantee of benign/malicious separation.

## Ordered development results

The separate baseline `outputs/samsung_r7_baseline.json` uses the same 479 training
minutes and an R7 threshold of 3. All older rule settings retain their numeric
values, including R6. Validation (120), third normal part (203), and attack
comparison (460) were scored in that order without tuning between runs.

R7 produces zero normal alerts and 66 attack-period alerts: 33/33 PingOfDeath-labeled
and 33/33 Smurf-labeled minutes. All 54 full and 12 partial attack-boundary minutes
have enough incoming candidate echo requests inside the exact annotation seconds
to exceed threshold by themselves. R7 produces no flags in other attack families.

The combined detector still flags 460/460 attack minutes because earlier rules
already flagged these windows. R7 provides a more directly relevant explanation.
Existing normal R1/R6 clock/address-maintenance and R4 local HTTP alerts remain.
These records were already inspected during development; no fresh independent
final performance claim is made.

## Compatibility and verification

Schema 5 adds R7 and requires existing incoming UDP/SYN count features too. R5
remains optional and requires explicitly evidenced trusted mappings. Schemas 1-4
retain their older rule sets with a warning that R7 is disabled. Missing or malformed
required counts fail rather than becoming zero.

All 113 tests pass, including direction, type/code scope, repeat counts, IPv6 and
fragment exclusions, minute boundaries, training isolation, exact thresholds,
input safeguards, legacy behavior and an extract/train/detect R7-only CLI example.
Every original table column was preserved, and all 7,298 new rows matched independent
raw incoming-request, outgoing-reply and directional-type counters.

Data: `data/processed/unsw_samsung_r7/`. Ordered results and per-flag review:
`outputs/samsung_r7_development/`. Investigation and extra normal summaries:
`outputs/samsung_icmp_design/`. Recipes: `outputs/investigate_samsung_icmp.py`,
`outputs/prepare_and_check_samsung_r7.py`, and `outputs/review_samsung_r7_results.py`.

The standalone user-requested explanation is
`docs/icmp_rule_implementation_and_results.txt` (temporary; may be deleted).
