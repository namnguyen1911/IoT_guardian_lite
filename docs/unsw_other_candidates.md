# Other UNSW device candidates

Local investigation, November 27, 2026. No application code changed.

Compared annotation MACs against Ethernet sender/receiver addresses in normal
May 31 and October 15 captures, and mixed June 1, October 22, October 23, and
October 24 captures. Names use the existing UNSW-IoTraffic MAC/file mapping.
Normal status relies on the supplied folder designation. MAC matching is an
observed identity match, not independent physical-device authentication.

| Device | MAC | Normal active minutes, May 31 / October 15 | Annotated periods with camera/device MAC traffic in June 1 or October 23 |
|---|---|---:|---:|
| Wemo motion sensor | ec:1a:59:83:28:11 | 802 / 1438 | 12 on June 1 |
| Netatmo Welcome camera | 70:ee:50:18:34:43 | 804 / 0 | 9 on June 1 |
| Wemo switch | ec:1a:59:79:f4:89 | 754 / 0 | 12 on June 1 |
| TP-Link smart plug | 50:c7:bf:00:56:39 | 254 / 437 | 11 on June 1 |
| Amazon Echo | 44:65:0d:56:cc:d3 | 804 / 1440 | 6 on October 23 |
| LiFX bulb | d0:73:d5:01:83:08 | 0 / 1440 | 12 on October 23 |
| iHome | 74:c6:3b:29:d7:1d | 803 / 1440 | 3 on October 23 |

Counts of active minutes include partial capture boundary minutes. Counts of
matching annotated periods are checked subsets, not total annotations. Matching
traffic in a period does not mean every packet in it is malicious. These devices
have sufficient observed normal rows for an initial baseline, but representative
normal behavior and precise protocol-level attack evidence still need review.

Recommended alternatives: Wemo motion sensor for substantial normal traffic and
varied attack labels; Netatmo camera for another camera; Wemo switch for a simpler
device with substantial normal coverage. TP-Link is sparser, and its annotation
CSV has three five-column rows requiring careful parsing.

Philips Hue has 1440 normal active minutes on October 15 and 30 annotated attack
periods, but none of those periods was reached in the mixed-capture data read in
this investigation. It remains a candidate requiring further verification.

Important capture issue: Scapy reported `PcapNg: Invalid Block body length (too
short)` while reading October 24, stopping after 607504 packets. October 24 results
are partial and must not be treated as a completed file validation. Its filename
also does not establish the UTC date: the annotations must be matched by epoch.
Investigate this file's completeness before using it for an experiment.

An additional MAC, f4:f5:d8:8f:0a:3c, has abundant normal traffic and matching
attack intervals, but its device identity is not established by our local mapping.

Generated details: `outputs/unsw_other_candidates.json`. This is a preliminary
candidate screen, less detailed than the Samsung protocol/time verification.
