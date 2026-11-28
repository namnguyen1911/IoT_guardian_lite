# Router ARP mapping in Samsung normal training traffic

Investigated November 28, 2026 with a local analysis script. This did not add
an application detection rule or install a trusted mapping in the baseline.

## Selection

Only the existing 479 normal training windows were counted: May 31, 2018,
00:01 UTC inclusive to 08:00 UTC exclusive. Used the preserved camera-only
classic working capture and the revised normal-training table. Router IP
`192.168.1.1` was supplied explicitly from the existing lab context; the script
did not infer that an address ending in `.1` must be a router.

The selection contains 20,847 packets and 2,257 ARP packets. These totals match
the sums of the corresponding training feature rows. Input capture/training
hashes match the revised preparation manifest and baseline provenance.

## Results

| ARP sender IP | ARP sender MAC | Claims |
|---|---|---:|
| 192.168.1.1 | 14:cc:20:51:33:ea | 623 |

No other MAC claims that sender IP in the selected traffic. All 623 claims have
Ethernet source MAC equal to the ARP sender MAC. First claim:
00:01:10.921544 UTC; last claim: 07:59:40.281546 UTC.

All 623 messages are ARP **requests** (opcode 1), rather than replies. Requests
also carry the sender's claimed IP/MAC mapping; the script checks sender fields
in both requests and replies. An ARP message merely asking about the router in
its target-IP field does not count as a claim to own the router IP.

This gives a consistent candidate expected mapping:

`192.168.1.1 → 14:cc:20:51:33:ea`

Agreement supports using this mapping for a separately configured conflict
check. It does not authenticate ownership or independently prove the training
recording is clean. The normal designation remains a dataset-level assumption.
Only ARP traffic attributed to the Samsung MAC is visible in this working copy;
this is not a census of every ARP broadcast on the network.

## Artifacts and next step

- Recipe: `outputs/review_samsung_router_training.py`.
- Detailed messages: `outputs/samsung_arp_training_review/router_claims.csv`.
- Counts, timestamps and input hashes: `outputs/samsung_arp_training_review/summary.json`.

No validation/test/attack packets were included in the counts. Existing tables,
baselines, thresholds, labels and detector results remain unchanged; the revised
baseline hash was checked again after inspection.

Next: define the ARP identity-conflict rule using this explicitly evidenced
candidate mapping. It should flag another MAC claiming the router sender IP
for review, preserve the expected mapping rather than learning from suspect
traffic, and require verification for legitimate router changes. No application
implementation is part of this investigation.
