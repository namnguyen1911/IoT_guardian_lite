# R5: conflicting ARP sender identities

Implemented November 28, 2026. This rule compares observed ARP sender claims with
explicitly configured, training-supported IP/MAC expectations. It does not infer
that an IP ending in `.1` is a router, automatically trust the first claimant,
or replace the saved mapping when suspicious traffic arrives.

## Pipeline

PCAP → per-minute ARP sender claim counts → normal training with an explicit
expected mapping → saved schema-3 baseline → conflicting-claim alerts.

The extractor adds `arp_sender_claims_json`, a list such as:

```json
[{"ip": "192.168.1.1", "mac": "14:cc:20:51:33:ea", "count": 2}]
```

Only Ethernet/IPv4 ARP requests and replies with conventional hardware/protocol
address sizes contribute. Both requests and replies carry sender claims. Target
IP references do not assert ownership and are not treated as sender claims.
Repeated claims are counted; absent claims produce `[]`. Existing per-device MAC
attribution and 60/300-second UTC windows are unchanged.

## Explicit trust and training checks

The training command accepts repeatable `--trusted-arp IP=MAC` arguments, e.g.:

```powershell
python -m iot_guardian.cli train --features data/processed/unsw_samsung_r5/normal_train_60s.csv --start 2018-05-31T00:01:00Z --end 2018-05-31T08:00:00Z --normal-source "Supplied benign capture; router training review in docs/unsw_samsung_router_training_review.md" --trusted-arp 192.168.1.1=14:cc:20:51:33:ea --out outputs/example_new_r5_baseline.json
```

The mapping is a user-supplied expectation, not an inferred identity. Each
device/window-size training profile must contain at least one matching sender
claim and no contrary claim for every configured IP. Missing or conflicting
evidence rejects training rather than silently choosing a majority. The saved
profile records mappings and training claim counts. Normal status still relies
on the supplied provenance statement; observed agreement is not authentication.

For Samsung, the previously reviewed training-only evidence is 623 claims for
`192.168.1.1 → 14:cc:20:51:33:ea`, with no competing MAC.

## Detection

R5 triggers when at least one sender claim names a configured IP with a different
MAC. Evidence lists IP, expected MAC, observed MAC, and claim count. One minute
with multiple conflicts produces one R5 alert with the summed conflicting count.
Unconfigured IPs and matching claims do not trigger R5.

A legitimate router replacement can also trigger this rule. An alert therefore
requests identity verification; it is not automatic proof of an attack. Updating
trust requires an explicit verified change, not automatic learning during scoring.
The rule does not prove ARP-cache poisoning or successful interception.

## Compatibility

Schema 3 enables R1–R5 and requires incoming SYN and ARP claim columns. Schema 1
retains R1–R3; schema 2 retains R1–R4. No trusted mapping supplied means R5 remains
disabled with an explicit warning, even if ARP features are present. Existing
baseline files and prior experimental outputs are not rewritten.

Observed claim JSON is validated for unique IPv4/MAC pairs and positive integer
counts. Missing required features, malformed evidence, absent training support,
and invalid or duplicate trusted mapping arguments fail explicitly.

## Validation

All 94 tests pass. Dedicated tests in `tests/test_arp_conflicts.py` cover request/
reply sender fields versus target references, repeated claims and UTC windows,
single-conflict alerts, immutable scoring, absent/conflicting training evidence,
malformed claim JSON, missing columns, invalid trust, legacy compatibility, MAC
case normalization, and a full extract/train/detect CLI scenario.

Implementation is in `arp.py`, `feature_extractor.py`, `baseline.py`, `detector.py`,
and `cli.py` under `src/iot_guardian/`. Real Samsung development results are
recorded separately in `docs/unsw_samsung_r5_development.md`.
