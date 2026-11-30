# R6: incoming UDP packet count

Implemented November 29, 2026 after the flag review found no attack-related
trigger for the 66 annotated UDP-to-device minutes. This is a configurable
traffic-deviation rule, not a universal UDP attack classifier.

## Pipeline and definition

PCAP -> `inbound_udp_count` per active window -> normal training statistics ->
saved UDP threshold -> R6 scoring -> packet-evidence review.

Count every decoded outer UDP packet whose Ethernet destination is the selected
device. Repeats count separately. Outgoing UDP, TCP, and unrelated-device packets
do not count. The existing IPv4/IPv6 decoding and 60/300-second UTC window rules
apply; unsupported extensions/noninitial fragments do not invent UDP headers.
Source port 53 does not automatically identify a payload as valid DNS.

The initial threshold is
`max(min_inbound_udp_threshold, mean + udp_sigma * population_std)`.
Defaults are floor 3 and sigma multiplier 3. An observed value must be strictly
greater than the saved threshold. The normal training rows alone determine the
statistics; attack labels are not fed into the trainer.

CLI options: `--udp-sigma` and `--min-inbound-udp-threshold` on `train`.
Alerts include count, training mean/std, threshold and `rule_id=R6` evidence.

## Design investigation and limitations

The Samsung normal training selection contains five incoming IPv4 UDP packets
across 479 active minutes: mean 0.0104384, population std 0.1881001, maximum 4.
Observed destination ports are 47381, 52480, 68, and 51683. Those values support
starting with an all-port incoming count instead of inventing a service blacklist.
The standard initial formula yields threshold 3. No port or threshold was selected
to suppress validation/test alerts. One training minute itself has count 4: this
formula is not a guarantee that every normal sample falls below the threshold.

The already inspected UDP attack periods have counts above this initial threshold.
That is development evidence only: the rule was motivated by these captures.
Normal DNS, discovery, time synchronization, bursts and capture duplicates can
also trigger a low incoming-packet threshold. Per-alert packet review and fresh
independent data remain necessary. No address/service exceptions are added here.

## Compatibility

New tables add `inbound_udp_count`. Training with that column creates schema-4
baselines, requiring `inbound_syn_count` too. Schema 4 supports R1-R4 and R6;
R5 additionally requires explicit evidenced trusted ARP mappings as before.
It is possible to use R6 without installing any router mapping.

Schema-1/2/3 baselines retain their previous rules and explicitly report R6
disabled. Scoring with a schema-4 baseline requires a valid nonnegative integer
UDP count; missing, blank or malformed values are errors rather than zeroes.

Original Samsung datasets, baselines, frozen records and predictions are preserved.
The new development tables and baseline have separate paths under
`data/processed/unsw_samsung_r6/` and `outputs/samsung_r6_baseline.json`.
The preparation/execution recipe is `outputs/prepare_and_check_samsung_r6.py`.

## Verification

All 104 tests pass. New tests cover IPv4/IPv6 direction, repeats, protocol and
unrelated-device exclusions, minute boundaries and wider windows, normal-only
training isolation, strict threshold equality, invalid settings/counts, legacy
compatibility, optional R5 trust, and an extract/train/detect CLI case where only
R6 triggers without relying on novelty or volume.

The user-requested standalone results report is
`docs/udp_rule_implementation_and_results.txt` (temporary; may be deleted).
Local metrics and packet reviews are stored under `outputs/samsung_r6_development/`.
