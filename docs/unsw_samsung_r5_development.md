# R5 Samsung ordered development checks

Completed November 28, 2026. Implemented R5, rebuilt separate minute tables,
trained a separate baseline, and scored in order: normal validation → third
normal part → annotated attack comparison. Settings stayed unchanged between runs.

## Training and data

New tables: `data/processed/unsw_samsung_r5/`, 7,298 rows. Each gains
`arp_sender_claims_json`; every previous feature value, row selection and label
is preserved. Per-minute ARP claims match an independent raw-header pass on the
same six working captures. The manifest records hashes and extraction diagnostics.

New schema-3 baseline: `outputs/samsung_r5_baseline.json`. Trained only on the
479 normal training minutes, with explicit mapping
`192.168.1.1 → 14:cc:20:51:33:ea`. The trainer confirms 623 supporting sender
claims and no competing MAC for that IP. R1–R4 statistics, destination sets and
training windows exactly match the previous R4 baseline. Training normality and
the router identity remain assumptions supported by the documented dataset review,
not authenticated identities.

## Ordered results

| Run | Minutes | Any rule flags | R1 | R2 | R3 | R4 | R5 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Normal validation, first | 120 | 1 | 1 | 0 | 0 | 0 | 0 |
| Third normal part, second | 203 | 1 | 0 | 0 | 0 | 1 | 0 |
| Attack comparison, third | 460 | 460 | 438 | 1 | 119 | 198 | 33 |

Rule counts overlap. R5 flags all 33 minutes overlapping the three annotated
ARP-spoofing periods and no other attack-family minutes in this selected sample.
This includes all 22 minutes missed previously, increasing combined flagged
minutes from 438 to 460. Unlike R1 service-IP novelty, R5 evidence names the
conflicting router mapping itself. It does not establish successful poisoning
of the camera's ARP cache or interception of a particular session.

R5 introduces zero flags in either selected normal sample. Existing normal
alerts remain unchanged: 08:36 DNS/NTP novelty under R1 and 11:03 six completed
local HTTP sessions under R4. These likely benign alerts were not suppressed.

## What can be claimed

All 460 selected annotated-overlap minutes now trigger some rule, with R4 covering
SYN-period minutes and R5 covering ARP-period minutes using direct signals.
This is a development result on previously inspected data, not an independent
100% attack-detection accuracy claim. Ordinary messaging-service changes still
contribute to R1's coverage of other families. No change here resolves that
limitation or independently validates detection of every UDP/ICMP attack mechanism.

Fresh held-out recordings are needed before making revised final performance
claims. A legitimate router replacement may also trigger R5; verify such changes
and update configuration explicitly rather than silently learning from scoring.

## Checks and artifacts

All 94 tests passed, including an extract → train → detect R5 CLI test. Real-data
checks verify the new feature values, immutable baseline across runs, exact
preservation of R1–R4 alert rows, correct normal-before-attack execution order,
all 22 previously missed minutes included in R5, and original historical artifact
hashes unchanged. Application hashes match the new table manifest.

- Preparation/execution recipe: `outputs/prepare_and_check_samsung_r5.py`.
- New dataset manifest: `data/processed/unsw_samsung_r5/manifest.json`.
- Ordered predictions/alerts: `outputs/samsung_r5_development/validation/`,
  `normal/`, and `attack/`.
- Run commands, baseline hash and result hashes: `outputs/samsung_r5_development/completion_record.json`.
- Cross-run assertions: `outputs/samsung_r5_development/verification.json`.

Original datasets, working captures, baselines and recorded results were preserved.
Generated outputs are ignored by Git. Rule definitions, trust configuration and
compatibility are described in `docs/arp_conflicts.md`.

Next: plan fresh held-out validation and examine remaining UDP/ICMP coverage
separately from R1 service novelty before making broader detection claims.
