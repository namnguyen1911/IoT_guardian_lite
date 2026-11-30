# Project pipeline and current status

Status checked: November 30, 2026. Start here for team onboarding.

**Current stage: offline MVP delivered with a local UI and frozen R1-R8 detector.**
The UI supports traffic selection, normal-only training, held-out analysis, charts,
alert details, labels-based evaluation, exports, and a portable recorded Wemo example.
See [README](../README.md), [demo walkthrough](demo_walkthrough.txt), and
[delivery verification](ui_delivery.txt). The stronger independent-dataset evaluation
remains a documented future validation task; the delivered product does not claim it.

## Goal

Read recorded IoT traffic, summarize each device's activity, learn normal
reference values, and produce explainable alerts. An alert requests review;
it does not prove an attack. The application works offline. Live capture and
automatic blocking are outside the current scope.

## Begin-to-end pipeline

```mermaid
flowchart TD
    A["1. Obtain data, provenance and available annotations - DONE"]
    B["2. Verify capture format, device identity and timestamps - DONE"]
    C["3. Extract one-minute features and attach separate labels - DONE"]
    D["4. Development splits DONE; fresh final-data reservation PENDING"]
    E["5. Train using normal training rows only - DONE"]
    F["6. Score normal validation and review its flags - DONE"]
    G["7. Score third normal part, then labeled attack data - DONE"]
    H["8. Validate flags: annotations and packet-pattern evidence - DONE for current sample"]
    I{"Choose next action after evidence review"}
    J["9. Agree on a targeted change; implement only with permission"]
    K["10. Freeze rules and per-device baseline/settings - DONE"]
    L["11. Frozen Wemo additional-device scoring - DONE"]
    M["12. Wemo labels and packet evidence review - DONE"]
    P["13. Independent dataset evaluation - PENDING"]
    N["14. Local UI, CLI, documentation and demo - DONE"]
    A --> B --> C --> D --> E --> F --> G --> H --> I
    I -->|Yes| J --> C
    I -->|No further development change| K --> L --> M --> N
    M --> P
    classDef completed color:#16a34a,stroke:#16a34a;
    class A,B,C,E,F,G,H,K,L,M,N completed;
```

During development, review normal validation flags before deciding on settings.
After settings are fixed for a comparison, score the third normal part **before**
the attack data. Review both flagged and missed behavior before changing rules.
If final results motivate changes, those data become development data: reserve
new untouched final data rather than claiming another independent final test on
that same recording.

## Frozen Wemo evaluation (November 30)

Freeze ![DONE](assets/done.svg): [source/settings record](detector_freeze_2026-11-30.json).
The source snapshot, tests, hyperparameters and scoring allowlist remain unchanged.
A separate device baseline learns Wemo statistics; Samsung statistics are preserved.

| Stage | Complete active minutes | Result |
|---|---:|---|
| Wemo normal training ![DONE](assets/done.svg) | 478 | May31 00:01-08:00 UTC; separate baseline |
| Validation ![DONE](assets/done.svg) | 120 | Zero flags; no tuning |
| Benign test ![DONE](assets/done.svg) | 202 | Zero flags |
| Separate benign evaluation ![DONE](assets/done.svg) | 1,437 | June9; two flagged minutes, both R2/R3/R4 |
| Primary attack evaluation ![DONE](assets/done.svg) | 259 | 250 flagged, nine missed; 24 annotation periods |
| Secondary previously screened attack comparison ![DONE](assets/done.svg) | 132 | June1; all flagged; 12 periods; kept separate |
| Packet review ![DONE](assets/done.svg) | 2,150 scored rows / 619 alerts | Raw counter checks, false positives, misses and broadcast visibility reviewed |

The primary confusion matrix is TP=250, FN=9, FP=2, TN=1,435. Observed active-minute
recall is 96.53%, normal false-positive rate 0.14%, selected-sample precision 99.21%,
and selected-sample accuracy 99.35%. These are minute-label metrics for the selected
class balance, not malicious-packet accuracy or deployment performance.

Two additional scheduled primary minutes have no selected-MAC rows, confirmed
against the original captures. Counting all no-alert scheduled minutes gives
250/261 (95.79%) alert coverage; no zero rows were invented. Eight scored misses
are SSDP-labeled and one is a low-count UDP boundary minute. Two SSDP-labeled
misses have no matched response/error pattern in the selected packets.

Packet patterns alone support a trigger in 248 flagged primary minutes. In two
others, SSDP bytes are necessary to cross R3 but insufficient alone. The two
benign flags contain UPnP subscription/notification and known-service connection
bursts. No exceptions or threshold changes were made. Original June3 traffic also
contains shared broadcast M-SEARCH requests omitted by the device-MAC filter:
33,457 of 33,517 checked requests lack that MAC. Shared requests cannot simply be
assigned exclusively to Wemo; this is a documented attribution limitation.

Artifacts: `data/processed/wemo_frozen_r8/`,
`outputs/wemo_frozen_r8_evaluation/`, authoritative `packet_review_v3/`, and
[the complete TXT report](wemo_frozen_detector_evaluation.txt).
Earlier Wemo inventory counts and Samsung use of this testbed limit independence.
A wholly separate dataset evaluation remains pending.

## Delivered UI and architecture

UI and delivery ![DONE](assets/done.svg). Launch with
`python -m iot_guardian_ui`, then open `http://127.0.0.1:8765`.
The server reads project files locally and creates a new `outputs/ui/runs/` folder
for every operation. The default view is a clearly labeled recorded Wemo evaluation.
The portable example includes derived feature tables and the exact baseline, not
raw packets. Replaying it is a reproducibility check, not another independent test.

```mermaid
flowchart LR
    UI["Local browser UI"] --> API["Loopback server and background operation"]
    API --> PREP["PCAPNG adapter or existing feature CSV"]
    PREP --> CORE["Frozen iot_guardian trainer / detector"]
    CORE --> RESULTS["Predictions, baseline and provenance"]
    RESULTS --> JOIN["Optional exact minute-label join"]
    JOIN --> VIEW["Charts, alerts, evaluation and exports"]
    REVIEW["Saved authored packet findings"] --> VIEW
```

All eight frozen detector module hashes and historical baselines/scoring artifacts
remain unchanged. Packaging metadata adds UI entry points and bundled resources;
new UI/adapters/tests are separate from frozen detector code. Label evaluation is
available in the UI adapter; the frozen CLI still has no `evaluate` subcommand.
No live capture, scanning, cloud inference or automatic blocking is added.

| UI page | Delivered behavior |
|---|---|
| Overview | Device, active-window summaries, peak-envelope traffic chart with flagged-window markers |
| Alerts | Search, rule filters, pagination, per-minute values/thresholds/evidence and CSV export |
| Minute explorer | Flagged/unflagged/unknown results, labeled misses and benign flags |
| Evaluation | Label confusion counts, recall/FPR, selected-sample precision/accuracy and unmatched coverage |
| Analyze traffic | Local file browser, PCAP/PCAPNG/CSV, baseline, UTC interval and optional labels |
| Train baseline | Explicit normal confirmation/provenance, optional trusted mappings, held-out safeguards |
| Saved baseline | Learned statistics, thresholds, known destinations and training provenance |
| Getting started | Workflow and rule explanations |

Browser checks cover desktop/mobile navigation, dialogs, file browsing, filters,
CSV downloads, real example replay, baseline training and invalid-input recovery.
Unit/integration tests and an isolated wheel replay are recorded in the delivery notes.

## Current implementation and evidence

| Stage | What happens | Current status |
|---|---|---|
| Data and identity ![DONE](assets/done.svg) | Preserve originals; verify device MAC/IP, format and annotation times | Ring investigated; Samsung identity and all 42 attack periods checked |
| Features ![DONE](assets/done.svg) | Read classic Ethernet PCAP; aggregate active UTC minute windows | Latest Samsung tables contain 7,298 rows, incoming SYN/UDP/echo counts, outgoing SNMP responses and ARP claims |
| Split and label ![DONE](assets/done.svg) | Keep normal training/validation/test selections distinct; join annotations by timestamps | Samsung development selections preserved; unknown and partial capture-edge minutes separate. Fresh final-data reservation remains pending. |
| Train ![DONE](assets/done.svg) | Learn normal statistics/destinations; verify explicitly configured ARP mapping | Separate schema-6 Samsung baseline trained from 479 normal minutes |
| Normal validation ![DONE](assets/done.svg) | Score 120 normal minutes and inspect alerts | One likely benign minute: R1 novelty plus R6 DNS/NTP/DHCP count; R5 adds no alerts |
| Third normal part ![DONE](assets/done.svg) | Score 203 normal minutes before the attack comparison | One likely benign R4 alert: six completed local HTTP sessions; R5 adds no alerts |
| Attack comparison ![DONE](assets/done.svg) | Score 460 annotated-overlap minutes with unchanged settings | All 460 flagged by some rule; R4 flags 198 SYN minutes, R5 flags 33 ARP minutes; R6 flags 66 UDP-target minutes and 39 others; R7 flags 66 ICMP-label minutes; R8 flags 97 distinct SNMP-label minutes |
| Flag validation ![DONE](assets/done.svg) | Check annotations and triggering evidence | All 783 minutes and 1060 alerts reviewed; attribution is heuristic, not independent malicious-packet truth. |
| Improvement | Change rules only for a documented gap; repeat development checks | R4/R5/R6/R7/R8 implementation ![DONE](assets/done.svg); based on earlier findings; no further rule change authorized by this page |
| Frozen additional-device evaluation ![DONE](assets/done.svg) | Freeze R1-R8, train a separate Wemo baseline, score benign stages before attack data | Completed with shared-testbed/exposure limits; see Wemo section above |
| Independent dataset evaluation | Evaluate on a separate untouched device/testbed dataset without tuning | Pending; existing Samsung/Wemo recordings are now inspected evidence |
| Delivery ![DONE](assets/done.svg) | Local UI, CLI, example, tests, package and demo instructions | Delivered; stronger independent-dataset validation remains a separate future task |

The application commands are `inspect`, `extract`, `train`, and `detect`.
There is **no application `evaluate` command** or automatic semantic flag validator.
Local analysis recipes perform joins, summaries and packet investigations.

## How the Samsung data is divided

Latest feature directory: `data/processed/unsw_samsung_r8/`.
Device MAC: `00:16:6c:ab:6b:88`; observed IP: `192.168.1.248`.
Time ranges are UTC in 2018, start-inclusive and end-exclusive.

| Purpose | Selection | Rows | Use |
|---|---|---:|---|
| Normal training | May 31, 00:01-08:00 | 479 | Fit baseline and check trusted router mapping |
| Normal validation ![DONE](assets/done.svg) | May 31, 08:00-10:00 | 120 | Review normal flags before deciding on settings |
| Third normal part ![DONE](assets/done.svg) | May 31, 10:00-13:23 | 203 | Normal development comparison; historically named normal_test |
| Attack comparison ![DONE](assets/done.svg) | Annotated periods in June 1, 2, 3, 5 and 6 recordings | 460 | Attack development comparison; historically named attack_test |
| Mixed, unknown label | Remaining complete mixed-capture minutes | 6,030 | Not assumed normal; excluded from these evaluations |
| Partial capture edges | Incomplete first/last capture minutes | 6 | Excluded from training and scoring comparisons |
| Total | Six working captures | 7,298 | 742,576 camera-attributed packets |

The 42 attack periods overlap 460 minute rows: 378 fully overlapping minutes
and 82 partial attack-boundary minutes. Boundary results must be reported
separately. An attack-period label does not make every packet in a minute malicious.

Normal eligibility relies on the dataset's Benign folder designation. Only
active minutes are emitted; absent minutes are not assumed to contain zero traffic.
The historical test partitions have already been inspected and used to motivate
rule changes. They are **not fresh independent final data**, regardless of their
filenames. Do not shuffle packets or treat converted copies as independent captures.

## Implemented rules

| Rule | Trigger and evidence | Important limit |
|---|---|---|
| R1: new external destination ![DONE](assets/done.svg) | Previously unseen global-unicast outbound IP after exclusions/allowlist | Ordinary service address changes can trigger it |
| R2: outgoing TCP starts ![DONE](assets/done.svg) | Unique outbound SYN-without-ACK tuples exceed saved threshold | Does not count incoming requests or outgoing SYN/ACK replies |
| R3: volume ![DONE](assets/done.svg) | Captured bytes in both directions exceed saved threshold | Must attribute byte increases before claiming attack-related detection |
| R4: incoming SYN ![DONE](assets/done.svg) | Incoming SYN-without-ACK packet count, including repeats, exceeds saved threshold | Successful ordinary connection bursts can also trigger it |
| R5: ARP identity conflict ![DONE](assets/done.svg) | A sender claim contradicts an explicitly saved, training-supported IP/MAC mapping | Legitimate router changes need review; no automatic trust replacement |
| R6: incoming UDP ![DONE](assets/done.svg) | Incoming UDP packet count, including repeats, exceeds saved threshold | DNS, DHCP, NTP and discovery bursts can also trigger it |
| R7: incoming IPv4 echo ![DONE](assets/done.svg) | Incoming ICMP type 8/code 0 count, including repeats, exceeds saved threshold | Normal diagnostic ping can trigger; not proof of PingOfDeath/Smurf mechanics |
| R8: outgoing SNMP responses ![DONE](assets/done.svg) | Decoded plain SNMPv1/v2c UDP response count, including local destinations, exceeds saved threshold | Legitimate management can trigger; fragments/encrypted SNMPv3 excluded |

The DONE labels above mark implementation, not completed accuracy validation.

R6 counts incoming UDP; R7 now counts incoming IPv4 ICMP echo requests. R7 is
not an all-ICMP or ICMPv6 rule and does not verify a named exploit mechanism.
R3 can provide volume coverage; an unrelated R1 flag still does not identify
the annotated attack. ARP requests and replies carry sender claims;
merely asking about an IP in the target field is not a claim to own it.

Schema 1 baselines enable R1-R3, schema 2 enables R1-R4, and schema 3 enables
R1-R5. Schema 4 enables R1-R4 and R6, plus R5 when explicitly configured.
Schema 5 adds R7 and requires the earlier incoming count columns.
Schema 6 adds R8 and requires the earlier count columns plus outgoing SNMP responses.
New columns alone do not upgrade an old baseline. R5 requires explicit
trusted mappings and supporting normal training claims. Missing required features
or conflicting training evidence cause errors rather than invented zero counts.

Current Samsung baseline: `outputs/samsung_r8_baseline.json`.

| Saved item | Value |
|---|---|
| Known outbound destination IPs | 9, including local/group addresses before R1 exclusions |
| R2 threshold | 3; integer trigger at least 4 outgoing starts |
| R3 threshold | 139686.80024636467 bytes; integer trigger at least 139687 |
| R4 threshold | 3.7981337845619683; integer trigger at least 4 incoming SYN packets |
| R6 threshold | 3; integer trigger at least 4 incoming UDP packets |
| R7 threshold | 3; integer trigger at least 4 incoming IPv4 echo requests |
| R8 threshold | 3; integer trigger at least 4 outgoing SNMP responses |
| R5 expected mapping | 192.168.1.1 to 14:cc:20:51:33:ea; 623 training sender claims |

Numerical thresholds use `max(floor, mean + 3 * population_std)`. R5 instead
flags any conflicting claim. These are configured review rules, not a complex
machine-learning model. Mappings are evidenced expectations, not authenticated
network identities.

## Explicit flag-validation stage

Keep two separate questions:

1. **Minute-label result:** does a flagged minute overlap an annotated attack?
2. **Reason for the flag:** do the triggering packets or aggregate measurements
   relate to that attack, to ordinary activity, or remain unresolved?

The first can be calculated from labels. The second requires evidence review;
a 60-second aggregate alone cannot classify every packet or establish intent.

Use this review procedure before proposing another rule:

1. Join predictions, alerts, feature rows and annotations by capture ID, device,
   canonical UTC window start and window size. Preserve all rule evidence and
   distinguish full-overlap from boundary minutes.
2. Calculate minute-level outcomes separately for the normal and attack groups,
   and report each rule separately. Count a minute once for combined predictions,
   even when several rules trigger. Keep unknown labels excluded.
3. Trace the evidence to packets: R1's particular IP/flow, R2/R4's SYN requests,
   R3's bytes, R5's ARP conflicts, R6's incoming UDP, R7's incoming IPv4 echoes, or R8's outgoing SNMP responses.
4. Inspect representative cases for each attack family/rule combination, normal
   alerts, and missed attacks. Expand the review if cases differ or are unclear;
   do not claim representative review validates every individual flag.
5. Classify the explanation as attack-related evidence, likely ordinary activity,
   or unresolved. Keep this classification separate from the minute-label result.
6. Document actual gaps and only then decide whether a new feature, rule or setting
   change is justified. Preserve old results and use fresh final data for any
   independent assessment of the revised detector.

A review table should include minute, label/attack type, triggered rules,
observed values and thresholds, relevant packet/flow evidence, interpretation,
confidence/limitations, and a link to its saved evidence. The complete table is
now saved as `outputs/samsung_r8_development/full_flag_comparison.csv`; all 1060
alerts have evidence rows in `all_rule_alert_evidence.csv` in that folder. The
latest standalone export is `docs/snmp_rule_implementation_and_results.txt`
(temporary). The earlier `docs/flag_validation_findings.txt` preserves the
five-rule snapshot. Attribution uses annotation-guided traffic-pattern checks,
not independent per-packet ground truth.

Examples already reviewed:

| Case | Packet evidence | Interpretation |
|---|---|---|
| Normal May 31 08:36, R1/R6 | Two DNS replies, matched NTP reply and matched DHCP ACK | Likely ordinary service/address maintenance; R6 count 4 exceeds 3 |
| Normal May 31 11:03, R4 | Six distinct HTTP requests for /rootDesc.xml, 200 OK responses, orderly closes | Likely ordinary local description retrieval |
| UDP attack examples, R6 | Incoming candidate UDP counts 9-677 inside exact annotation seconds exceed 3 | Supports a UDP-load explanation on this development sample |
| ICMP-label examples, R7 | Small unfragmented type 8/code 0 requests, 17-1,025 per minute | Supports echo-load detection; specific named mechanisms unproven |
| SYN attack examples, R4 | Repeated incoming SYNs and camera SYN/ACK responses | Supports an attack-related SYN-count explanation |
| ARP spoofing, R5 | Another MAC repeatedly claims the expected router IP | Supports identity-conflict detection, not proof of successful interception |
| Other attack periods, R1 | Messaging-service addresses appear in captured DNS answers | Flag may be caused by ordinary service novelty rather than the annotated attack |
| Strong SYN example, R3 | Incoming attack-like flow dominates a minute above the byte threshold | Supports volume-related coverage in that example; not all R3 flags validated |

A positive prediction in an annotated attack minute is a true positive under
that **minute-label definition**, even if packet review finds an unrelated
trigger. Report that distinction rather than silently changing the labels.
Normal flags are apparent false positives under the dataset designation, with
packet-based interpretations stated separately. Do not label data from the
alerts themselves or claim deployment precision from selected normal/attack
samples whose proportions do not represent deployment prevalence.

## Samsung development results and what remains uncertain

| Development group | Minutes | Any rule flags | R1 | R2 | R3 | R4 | R5 | R6 | R7 | R8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Normal validation ![DONE](assets/done.svg) | 120 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| Third normal part ![DONE](assets/done.svg) | 203 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| Annotated attack overlap | 460 | 460 | 438 | 1 | 119 | 198 | 33 | 105 | 66 | 97 |

R4 flags all 198 selected SYN-period minutes, and R5 flags all 33 selected
ARP-spoofing minutes, including the 22 missed before R5. The combined 460/460
result is **not independent proof of 100% attack-detection accuracy**. R1 service
novelty still contributes to apparent coverage. Before R6, the evidence heuristic
supported relevant triggering patterns in 315 attack-minute rows. R6 adds direct
incoming-UDP evidence for 66 target minutes, bringing that count to 381. This is
not a replacement accuracy metric. R7 adds direct echo-count evidence for the
66 ICMP-label minutes, bringing that heuristic count to 447. R8 now directly
flags the remaining 13 SNMP cases, bringing pattern-supported explanations to
460 under the same annotation-guided heuristic. This is not independent accuracy
or authentication of malicious packets. R1-R7 results remain unchanged.

R6 flags 105 attack-period minutes: 66 UDP targets, 33 incoming SNMP-request
minutes, and six service/discovery/recovery-like bursts in other attack periods.
All 99 target/SNMP cases have sufficient candidate UDP counts inside exact
annotation seconds. The six other R6 flags do not demonstrate their annotated
attack mechanism. R6 also flags the normal 08:36 DNS/NTP/DHCP minute and no third-
normal-part minutes. No exceptions or threshold adjustment were added.

Counting correction: SNMP has 97 distinct minute rows, not 99. Two June 3
minutes overlap adjacent periods, producing 99 SNMP minute-to-period
associations. Across 42 periods there are 462 associations but 460 unique rows.

All 124 software tests passed at the frozen detector milestone; the UI delivery
passes 134 total tests. These validate implementation
behavior and safeguards, not general real-world detection performance.

## Historical Ring experiment

Ring remains a separate preserved experiment on UNSW-IoTraffic, MAC
`88:4a:ea:31:66:9d`, with 39,107 packets and 495 active minute rows.
Its chronological split is 277 training, 101 validation and 117 test rows.
The original three-rule validation produced 7 alerts across 4 minutes; frozen
final scoring produced 8 alerts across 4 minutes. No independent attack labels
were established for that capture. See [Ring final test](final_test.md) and
[packet review](final_packet_review.md). Its frozen records describe that historical
source revision, not the revised eight-rule implementation.

The original Samsung three-rule frozen run is likewise preserved in
[Samsung final test](unsw_samsung_final_test.md). Later R4/R5 comparisons use
already inspected data and must not be presented as independent final repeats.

## Where teammates should look

| Location | Purpose |
|---|---|
| README.md | Setup and supported commands |
| PROJECT_SPEC.md | Project scope and intended deliverables |
| src/iot_guardian/cli.py | Command arguments and dispatch |
| src/iot_guardian/pcap_reader.py | Strict classic-PCAP reading and inspection |
| src/iot_guardian/feature_extractor.py | Per-device feature tables |
| src/iot_guardian/baseline.py | Normal training, thresholds and saved profiles |
| src/iot_guardian/detector.py | Baseline-supported rule scoring and alert export |
| src/iot_guardian/arp.py | ARP claim and explicit trust validation |
| tests/ | Synthetic fixtures and 124 automated checks |
| [Feature definitions](features.md) | Exact meanings and limitations |
| [Incoming SYN rule](inbound_syn.md) | R4 behavior and earlier schema migration |
| [ARP conflict rule](arp_conflicts.md) | R5 configuration and trust policy |
| [UDP rule](inbound_udp.md) | Preserved R6 settings, implementation and measured limitations |
| [ICMP echo rule](icmp_echo.md) | R7 investigation, scope, ordered results and temporary export |
| [SNMP response rule](snmp_responses.md) | R8 decoding scope, threshold, ordered results and packet review |
| [Earlier Samsung R5 run](unsw_samsung_r5_development.md) | Preserved five-rule development comparison |
| [Attack packet review](unsw_samsung_final_packet_review.md) | Earlier R1/attack attribution and missed ARP evidence |
| [Normal R4 packet review](unsw_samsung_r4_normal_packet_review.md) | Completed HTTP sessions behind the normal SYN alert |
| [Router training review](unsw_samsung_router_training_review.md) | Training-only evidence for the expected router mapping |
| data/processed/unsw_samsung_r8/manifest.json | Latest table hashes and extraction checks; local |
| outputs/samsung_r8_development/ | Latest ordered predictions, metadata and completion checks; local |

Git contains source, tests, documentation and the small packaged Wemo metadata
example. Other raw/processed data, experimental baseline JSONs, analysis recipes
and generated outputs under data/ and outputs/ are Git-ignored.
A clone does not include those artifacts: teammates need the datasets, working
captures and preparation recipes to regenerate them. Source/runtime hashes in
manifests identify the version used; do not bypass old frozen-version checks.
PCAPNG originals require compatible classic-PCAP working copies for our reader.

## Handoff

**The requested offline product and UI are implemented and verified.**
Use the README to launch it and the demo walkthrough to introduce the real Wemo
example. Changes are local; no commit, push or external publication was performed.
The server is an offline local workspace, with files preserved under its project root.

Known measured limits remain visible: nine scored Wemo misses, two benign flags,
two no-device-row coverage gaps, shared-broadcast attribution limits and the
shared-testbed nature of the evaluation. Ordinary ping/SNMP management can also
trigger R7/R8. Packet-review notes are saved authored evidence, not automatic
semantic conclusions from the detector.

A separate dataset/testbed evaluation would strengthen generalization evidence.
Any SSDP or broadcast attribution changes require a new development cycle and
new reserved evaluation data. The frozen detector and previous results stay preserved.
