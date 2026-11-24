# IoT Guardian Lite — Codex Project Specification

> **Status:** Implementation blueprint, not a claim that any code, dataset, or evaluation already exists.  
> **Target:** 10 calendar days; primarily one developer, with optional teammates.  
> **Audience:** Codex coding agent, project owner, and academic reviewers.  
> **Project type:** Offline, passive IoT network traffic fingerprinting (device-specific behavior profiling) and rule-based anomaly detection.

## 0. Instructions for Codex (read first)

1. Treat this file as the primary product and engineering specification. The six-page *Tentative Outline* is the academic source; this document adds practical design choices for a 10-day solo-led MVP. If they conflict, **flag the conflict and ask the project owner** rather than silently redefining the academic requirement.
2. **Do not build everything in one pass.** Implement one vertical slice, run tests, show actual output, and wait for owner review before large changes.
3. **Never fabricate datasets, labels, test outcomes, detection accuracy, screenshots, or research citations.** Clearly mark sample fixtures and synthetic anomalies.
4. Prefer correct, explainable, reproducible command-line processing over a polished UI. The UI is secondary.
5. Never perform unauthorized network capture or scanning. Only use public datasets under their terms and owned/authorized lab traffic.
6. Work locally; no paid API, LLM inference, cloud service, database, user accounts, or live packet capture required.
7. Before starting each milestone, inspect existing files and tests; summarize intended edits. Afterward, report files changed, commands executed, tests passed/failed, and remaining issues.
8. If a dataset does not expose reliable device identity, timing, or destination information, **stop and report the limitation**. Do not infer a MAC address that is not present.
9. If time is short, preserve the **minimum viable end-to-end pipeline** and skip optional components.

## 1. Executive summary

Build an offline Python application that consumes authorized, prerecorded IoT network traffic in PCAP format; identifies **known devices when reliable identifiers are available**; extracts behavioral statistics in time windows; learns a separate normal profile for each device; detects deviations using three transparent rules; and presents alerts and defensible evaluation metrics. A simple Streamlit dashboard is desirable after the CLI works.

**Primary research question:** Can a lightweight, passive, rule-based system detect unusual network behavior from known IoT devices using network metadata alone?

**Not claimed:** universal manufacturer/model recognition, guaranteed malicious-traffic identification, zero-shot generalization from Camera A to Camera B, real-time intrusion prevention, or validated real-world attack detection.

### Definition of success

A reviewer can run a documented command to: (a) process a real PCAP; (b) inspect extracted feature rows; (c) train a baseline on normal data; (d) score separate test data; (e) inspect alerts with explanations; and (f) compute metrics **when trustworthy ground-truth labels exist**. The app should handle missing labels honestly, reporting alerts without invented accuracy scores.

## 2. Source alignment and scope decisions

The original six-page *Tentative Outline* proposes:

- Phase 0: setup, Git repository, data source, device identity, ethics.
- Phase 1: IoT behavior and protocol research; related work and datasets.
- Phase 2: download 2–3 public PCAPs covering at least three device types; label normal/anomalous periods; separate baseline and test periods.
- Phase 3: per-device 1- and 5-minute packet/byte counts, packet-size statistics, destinations, protocols/ports, connections, inter-packet timing; export CSV and unit tests.
- Phase 4: per-device profiles, known destinations, normal rates and volumes, JSON storage, unknown-device review.
- Phase 5: unexpected destination, increased connection frequency, abnormal traffic volume; configurable thresholds; explanatory alerts.
- Phase 6: evaluate labeled malicious captures or carefully documented synthetic/lab anomalies.
- Phase 7: confusion matrix, recall, false-positive rate, threshold sensitivity, false-positive causes and limitations.
- Phase 8: optional Isolation Forest or One-Class SVM comparison **only after core evaluation**.
- Phase 9: report, architecture diagram, slides, README, demo backup, GenAI-use statement.

**10-day implementation adjustment:** The academic dataset breadth is an **aspirational target**, not a reason to sacrifice a working prototype. Prioritize one verified, usable primary dataset and at least one genuinely independent test capture/period. Add a second/third dataset and three device types if practical; explicitly disclose any shortfall in the report. No unsupported assertion of meeting a requirement.

## 3. Users and use cases

- **Student developer:** runs the CLI, inspects CSV/JSON, iterates on rules, writes the report.
- **Professor/demo audience:** loads a sample capture, sees baseline statistics and traceable alerts, reviews measured performance and limitations.
- **Research use case A:** characterize normal traffic for a specific known IoT device.
- **Research use case B:** identify departures from that device's established behavior.
- **Research use case C:** compare detection results against labeled normal/anomalous windows.

## 4. MVP functional requirements and acceptance criteria

| ID | Priority | Requirement | Acceptance check |
|---|---|---|---|
| FR-01 | P0 | Read `.pcap`; optionally `.pcapng` if library support is validated | Small real capture loads; clear error for unsupported/corrupt file |
| FR-02 | P0 | Determine device identity from observed MAC if present and meaningful | Same observed device maps consistently; missing/ambiguous IDs are flagged |
| FR-03 | P0 | Extract windowed network metadata | Deterministic expected values on hand-built fixture |
| FR-04 | P0 | Export feature table to CSV | Columns documented, timestamps and units consistent |
| FR-05 | P0 | Train separate baselines on normal windows | JSON profile contains counts, thresholds, training provenance |
| FR-06 | P0 | Flag unknown devices for review | Unknown is not automatically labeled malicious |
| FR-07 | P0 | Detect unexpected destination | Known vs novel destination fixture passes |
| FR-08 | P0 | Detect increased connection frequency | Above/below threshold fixture passes |
| FR-09 | P0 | Detect abnormal traffic volume | Above/below threshold fixture passes |
| FR-10 | P0 | Explain alerts with device, time, rule, observed value, threshold/baseline | Alerts CSV or JSON inspected |
| FR-11 | P0 | Evaluate against *independent labeled test windows* | TP/FP/TN/FN, recall and FPR computed correctly |
| FR-12 | P0 | Reproducible local commands and tests | Fresh setup can run README steps |
| FR-13 | P1 | Streamlit dashboard | Can select input, view profiles/features/alerts/metrics |
| FR-14 | P1 | Compare 1- and 5-minute windows and multiple thresholds | Results exported without test-set leakage |
| FR-15 | P2 | Additional datasets/devices and optional ML | Only after P0/P1 complete |

**P0 = required**, **P1 = high-value if time**, **P2 = stretch**.

### Explicitly out of scope

Live capture, active probing, device exploitation, automated blocking/remediation, cloud deployment, authentication, database server, real-time streaming, LLM-powered detection, broad device-model classification, and guaranteed detection of unknown attacks.

## 5. Dataset strategy and provenance

### Candidate public datasets (verify current access and license before use)

- **UNSW IoT traffic traces:** potential multi-device normal traffic; inspect exact available files, formats and metadata.
- **Aalto IoT Sentinel:** device setup captures; useful for identity research but setup-only traffic may not represent steady-state baselines.
- **Stratosphere IPS IoT-23:** benign/malicious scenarios; inspect capture structure, labels and device identifiers before selecting.
- **CIC IoT Dataset 2023:** inspect whether available release supplies raw packet captures or only features.
- **N-BaIoT:** inspect format; some releases supply precomputed features rather than raw PCAPs.

These are **candidates from the academic outline**, not verified downloads or proof of compatibility.

### Day-1 dataset gate

For each candidate, record in `docs/dataset_inventory.md`:

- Official source URL, dataset/version, authors, license/access conditions, download date and checksum where feasible.
- File formats and sizes; whether actual PCAP/PCAPNG is available.
- Capture time range and number of packets; timezone/timestamp interpretation.
- Whether observed source/destination MACs truly identify individual IoT devices (capture vantage point matters).
- Availability of IP, ports, protocol, destinations, and consistent device-to-address mapping.
- Known benign/attack labels, their granularity, and any label time ranges.
- Which recordings/periods are used for training, validation, and held-out testing.
- Known limitations such as anonymization, NAT, address reuse, setup-only behavior, or packet loss.

**Stop/go:** If no suitable per-device identity or normal baseline can be established, select a different capture or explicitly scope to a single known device/session. Do not silently attribute packets to the wrong device.

### Data split and leakage prevention

- Train baseline using **normal-only** windows from a device; do not include anomalous or unknown-status windows.
- Split by **capture session/time**, not random packets, to avoid near-duplicate leakage.
- Tune thresholds using a distinct validation period or predefined rule; reserve final test data for evaluation.
- Preserve original files unchanged; put downloads in `data/raw/` (gitignored).
- If using synthetic anomalies, record injection method, affected device/window, exact expected rule and seed; distinguish them from real attacks.
- For Camera B, require a separate trusted normal baseline unless explicitly evaluating cross-device generalization. Never claim Camera A's profile automatically applies to Camera B.

## 6. Architecture and processing flow

```text
Public/authorized PCAP(s)
          |
          v
  Reader + validation
          |
          v
Device identity mapping (observed MAC / documented fallback)
          |
          v
Windowed feature extraction ---------> features.csv
          |
          +---- normal-only train ----> baseline profiles.json
          |
          +---- held-out test --------> rule-based detector
                                           |
                                           v
                                         alerts.csv
                                           |
                            labeled test + alerts
                                           |
                                           v
                               metrics.json + tables
                                           |
                                           v
                            optional Streamlit dashboard
```

### Suggested repository

```text
iot-guardian/
├── PROJECT_SPEC.md                # copy of this document
├── README.md
├── requirements.txt
├── .gitignore
├── config/
│   └── default.yaml
├── data/
│   ├── raw/                       # downloaded captures; do not commit
│   ├── processed/                 # derived feature CSVs
│   └── labels/                    # labels + provenance
├── src/
│   └── iot_guardian/
│       ├── __init__.py
│       ├── pcap_reader.py
│       ├── identity.py
│       ├── feature_extractor.py
│       ├── baseline.py
│       ├── detector.py
│       ├── evaluator.py
│       ├── schemas.py
│       └── cli.py
├── tests/
│   ├── fixtures/                  # small authorized/synthetic test files
│   ├── test_features.py
│   ├── test_baseline.py
│   ├── test_detector.py
│   └── test_evaluator.py
├── outputs/                        # generated, gitignored except examples
├── docs/
│   ├── dataset_inventory.md
│   ├── methodology.md
│   ├── evaluation.md
│   ├── limitations.md
│   ├── genai_use.md
│   └── demo_script.md
└── app.py                          # Streamlit, only after CLI
```

Use **Python 3.11+**, `scapy`, `pandas`, `pytest`, optionally `pyyaml`, and `streamlit` only for the UI. Pin tested versions in the final requirements/lock file. Avoid unnecessary dependencies.

## 7. Data contracts and semantics

### 7.1 Identity

- Preferred key: observed IoT device MAC **only if capture location preserves endpoint MACs**.
- Maintain a documented mapping from observed identifier to a human-friendly device label; optional mapping from IP to device when justified by capture metadata.
- Router MAC, gateway MAC, broadcast/multicast MAC, missing MAC, or uncertain NAT mapping must **not** be treated as a uniquely identified camera.
- Unknown or ambiguous identity: return `unknown`/`ambiguous` with a reason; do not force a guess.
- MAC is an identifier, not a secure proof of device identity; spoofing is possible.

### 7.2 Windowing

- Default non-overlapping **60-second** windows aligned to capture timestamps; optional **300-second** windows.
- Store timestamps in UTC ISO 8601 and define `[start, end)` semantics.
- A packet exactly at a window end belongs to the next window.
- State whether features include inbound, outbound, or both. Default per-device traffic counts both directions if endpoint attribution is reliable; destination-set and outbound connection rules use **outbound only**.
- If capture gaps or absent traffic prevent reliable zero-activity windows, document this instead of assuming every missing window is zero.

### 7.3 Feature table (`features.csv`)

One row per `(capture_id, device_id, window_start, window_seconds)` with at least:

| Column | Type | Meaning |
|---|---|---|
| capture_id | string | Stable capture/session identifier |
| device_id | string | Verified observed device identifier or documented label |
| window_start_utc | string | UTC ISO timestamp |
| window_seconds | integer | 60 or 300 |
| packet_count | integer | Attributed packets in the window |
| byte_count | integer | Sum of observed packet lengths in bytes |
| packet_size_mean | float | Average observed packet length |
| packet_size_std | float | Standard deviation; define single-packet behavior |
| packet_size_max | integer | Largest packet length |
| unique_destination_ip_count | integer | Number of unique outbound destination IPs |
| destination_ips_json | JSON string | Sorted outbound destination IP set |
| protocol_counts_json | JSON string | Counts by protocol, e.g. TCP/UDP/ICMP |
| destination_ports_json | JSON string | Counts by destination port where available |
| new_connection_count | integer | Defined connection-start approximation |
| interpacket_mean_ms | float/null | Mean time between consecutive attributed packets |

**New connection semantics:** For TCP, count first observed SYN without ACK per unique 5-tuple in the window; explain that capture starting mid-flow misses earlier SYNs and retransmissions need deduplication. For UDP, either use a clearly documented first-seen flow approximation or exclude UDP from this feature; do not mislabel all UDP packets as connections. Test rule thresholds against the chosen definition.

**DNS/domain enrichment:** optional only. Domains are not reliably available for encrypted traffic; do not assume every destination IP has a domain. Prefer IP sets for MVP.

### 7.4 Baseline (`baseline.json`)

For each device and window size include:

- `schema_version`, `device_id`, `window_seconds`, `training_capture_ids`, `training_start_utc`, `training_end_utc`, `training_window_count`.
- Known outbound destination IP set.
- Mean/std and optional 95th/99th percentile of `new_connection_count` and `byte_count`.
- Chosen thresholds and calculation method, with a fallback for zero variance or tiny sample sizes.
- Optional packet-rate statistics; never substitute packet count for connection count without naming the change.

Require a minimum number of valid normal windows (configurable; proposed default 30) and warn that short baselines may miss periodic device behavior. Prefer several hours where available.

### 7.5 Alerts (`alerts.csv`)

Fields: `capture_id`, `device_id`, `window_start_utc`, `rule_id`, `severity` (optional, heuristic), `observed_value`, `baseline_value`, `threshold`, `explanation`, `evidence`, `data_source_type` (real/synthetic). A single window can trigger multiple rules. Provide a separate **window-level anomalous boolean** for evaluation to avoid double-counting multiple alerts in one window.

## 8. Detection rules (transparent, configurable)

### Rule R1 — Unexpected outbound destination

- Input: observed outbound destination IP set vs device's training-known set.
- Trigger if a new **unicast external** destination appears, subject to configured exclusions/allowlist.
- Exclude local broadcast/multicast, and document treatment of local DNS, gateways and DHCP infrastructure to reduce noise.
- Caveat: cloud/CDN changes can be legitimate; alert means *review*, not *compromised*.

### Rule R2 — Increased connection frequency

- Input: `new_connection_count` per window.
- Default proposal: threshold `mean + 3 * std` based on normal training windows, with a configurable minimum floor and zero-variance handling.
- Trigger when observed count **exceeds** threshold; report both observed count and threshold.
- No universal statistical guarantee: sparse/bursty traffic may need percentile thresholds and validation.

### Rule R3 — Abnormal traffic volume

- Input: `byte_count` per window.
- Default proposal: threshold `mean + 3 * std`, optionally a training 99th percentile and floor.
- Trigger if observed bytes exceed threshold.
- Note benign video streaming, firmware updates and scheduled cloud sync can cause spikes.

### Unknown device behavior

- If device is not in profile store, generate a separate `unknown_device_for_review` status; do not count it as one of the three malicious/anomaly rule outcomes without a labeled evaluation design.

### Threshold configuration example (illustrative)

```yaml
window_seconds: 60
min_training_windows: 30
connection_sigma: 3.0
volume_sigma: 3.0
min_connection_threshold: 3
min_volume_threshold_bytes: 1024
exclude_local_multicast_from_destinations: true
```

Threshold values are **starting assumptions**, not empirically validated constants. Expose them in config and document any tuning.

## 9. Evaluation plan

### Ground truth

Create `data/labels/test_windows.csv` with `capture_id,device_id,window_start_utc,window_seconds,is_anomaly,label_source,anomaly_type,notes`. `is_anomaly` must be based on an independent source (published dataset annotation or recorded synthetic injection), **not** on detector output.

### Window-level confusion matrix

| | Actual anomaly | Actual normal |
|---|---:|---:|
| Predicted anomaly | TP | FP |
| Predicted normal | FN | TN |

- **Recall / detection rate:** `TP / (TP + FN)`.
- **False-positive rate:** `FP / (FP + TN)`.
- **Precision:** `TP / (TP + FP)`.
- Optional F1: `2 * precision * recall / (precision + recall)`.
- Undefined denominators must produce `N/A` with explanation, not fabricated zeros.
- Match prediction and label by capture/device/window key; validate unique keys and consistent window sizes.
- Show sample counts, label provenance, threshold settings, and class balance.
- For multi-rule outputs, aggregate to one prediction per window for primary metrics; optionally report per-rule metrics separately.
- Test at least a few predefined thresholds and explain trade-offs without repeatedly optimizing on the final held-out test set.
- Discuss false alarms from cloud destination changes, firmware updates, motion-triggered camera uploads, capture gaps and device variability.

### Test scenarios

1. Normal traffic remains mostly unflagged (measure, do not assume).
2. New outbound destination triggers R1.
3. Excessive new connections trigger R2.
4. Traffic-volume spike triggers R3.
5. A known device with a distinct normal rate uses its **own** baseline.
6. An unseen device is flagged for review, not declared malicious.
7. Missing MAC or corrupted PCAP yields a useful diagnostic.
8. Two alerts in one window still count as **one** positive window for overall metrics.
9. Training/test overlap is rejected or clearly reported.
10. Synthetic test fixtures and real dataset evaluations are separately labeled.

## 10. CLI and dashboard interface

### CLI contract (proposed; implement and document actual syntax)

```bash
python -m iot_guardian.cli inspect --pcap data/raw/sample.pcap
python -m iot_guardian.cli extract --pcap data/raw/normal.pcap --out data/processed/normal.csv --window 60
python -m iot_guardian.cli train --features data/processed/normal.csv --out outputs/baseline.json
python -m iot_guardian.cli detect --features data/processed/test.csv --baseline outputs/baseline.json --out outputs/alerts.csv
python -m iot_guardian.cli evaluate --features data/processed/test.csv --alerts outputs/alerts.csv --labels data/labels/test_windows.csv --out outputs/metrics.json
pytest -q
streamlit run app.py
```

A consistent `--device-map` option may be needed if capture metadata does not uniquely map IPs to devices. CLI commands must emit helpful errors and nonzero exit status on failures.

### Dashboard (P1)

One-page Streamlit app with four simple sections:

1. **Dataset:** choose a local capture or preprocessed CSV; show capture details and device identification warnings.
2. **Profiles:** choose known device; show normal traffic rate, bytes, destination counts and training provenance.
3. **Alerts:** show time, device, rule, observed vs expected; filter by rule/device; export CSV.
4. **Evaluation:** confusion matrix, recall, false-positive rate, sample sizes, label provenance and limitations; show `Not available: no trusted labels` if applicable.

Avoid complex animations, authentication, online integrations, or heavy visual polish. The CLI must remain functional without Streamlit.

## 11. Quality, reproducibility, privacy and safety

- Test on small hand-constructed packet fixtures and at least one real public capture.
- Use streaming packet reads when possible to avoid loading huge PCAPs into RAM.
- Validate timestamps, malformed packets, empty files, missing layers, IPv4/IPv6 differences, and single-packet windows.
- Deterministic output ordering; consistent timezones; document feature definitions.
- No private packet payloads in exported reports; analyze headers/metadata only, though metadata itself can still be sensitive.
- Respect dataset licenses, attribution and privacy; do not commit raw sensitive captures.
- Do not claim that TLS encryption prevents all metadata analysis; payloads may be encrypted while packet sizes, timing and endpoint metadata remain observable.
- Explain MAC spoofing, NAT, capture vantage point, domain/IP churn, dataset bias, device drift, and synthetic-vs-real differences.
- Record package versions, run commands, source files and any seeds used.
- Include GenAI-use disclosure accurately describing Codex/ChatGPT contributions and human validation.

## 12. Day-by-day implementation and stop/go gates

| Day | Main milestone | Deliverable / gate |
|---|---|---|
| **1** | Repo, dataset inventory, inspect real PCAP and identity fields | **GO only if** usable capture and identity assumptions verified |
| **2** | Packet parsing, 60-second feature extraction, fixture tests | `features.csv` with validated values |
| **3** | Baseline per device and JSON export | Train normal profile; compare held-out normal window |
| **4** | All three rules and end-to-end CLI | **Critical gate:** PCAP → features → baseline → alerts works |
| **5** | Independent labeled testing or documented synthetic anomalies | `test_windows.csv` with trustworthy provenance |
| **6** | Evaluation, threshold comparison, false-positive review | `metrics.json` and results table; no invented values |
| **7** | Minimal Streamlit dashboard | UI reads real generated outputs; if behind, improve CLI instead |
| **8** | Integration, edge cases, packaging, reproducibility | Clean run on a fresh environment |
| **9** | Report, citations, architecture, slides, AI disclosure | Complete draft and screenshots of real results |
| **10** | Demo rehearsal, backup recording, final checks | Submission-ready artifact and known limitations |

**Fallback rules:** If dataset integration blocks Day 1, reduce to one device/session with verified metadata. If Day 4 fails, stop UI work. If trustworthy labels are unavailable, show rule detections and unit tests but do not present accuracy metrics as measured performance. If Streamlit fails, demo CLI and CSV outputs.

## 13. Team coordination when mostly solo-led

- **Project owner:** owns architecture, dataset selection, integration, manual verification, final demo.
- **Codex:** writes and tests individual modules, documents actual commands, fixes defects under owner supervision.
- **ChatGPT:** reviews research design, clarifies algorithms, critiques methodology and assists with report structure.
- **Optional teammates:** independently contribute literature review, dataset notes, test fixtures, report and slides without blocking the core pipeline.
- Original tentative role assignments: Claire (research), Sebastian (collection and features), Nam (features and evaluation), Karlos (profiles, rules and evaluation). These are **tentative**, not confirmed commitments.
- Agree on data contracts before parallel contributions; use small pull requests and preserve a stable main branch.

## 14. Required final deliverables

1. Source code and pinned dependency instructions.
2. README with setup, data acquisition/licensing, commands, demo and troubleshooting.
3. Verified sample input or reproducible instructions to obtain a public capture.
4. Real feature CSV, device baseline JSON and alerts CSV.
5. Evaluation script and real metrics JSON **if labeled test data exists**; otherwise a documented explanation of why quantitative evaluation was unavailable.
6. Automated unit tests and brief test-results summary.
7. Simple Streamlit dashboard **if completed**, otherwise a reliable CLI demo.
8. Report: introduction, problem/motivation, related work with verified citations, datasets, methodology, architecture, implementation, evaluation, limitations, future work, and GenAI-use statement.
9. Slides and 3–5 minute demonstration script; pre-recorded backup if possible.
10. Clearly documented deviations from the original tentative academic outline.

## 15. Definition of done (final review checklist)

- [ ] Real public/authorized PCAP parsed successfully.
- [ ] Device attribution is validated or its uncertainty is explicitly shown.
- [ ] Feature extraction passes hand-calculated tests.
- [ ] Normal-only baseline saved and traceable to training capture(s).
- [ ] Separate held-out test data processed.
- [ ] Three required rules generate explainable results.
- [ ] Unknown devices are flagged for review rather than presumed malicious.
- [ ] Outputs are machine-readable and reproducible.
- [ ] Evaluation counts are grounded in independent labels; no invented metrics.
- [ ] Dataset provenance, limitations, and licensing recorded.
- [ ] README works from a clean install.
- [ ] Final demo runs without internet or hardware dependencies.
- [ ] Report and slides accurately reflect what was implemented.

## 16. Known risks and mitigation

| Risk | Mitigation |
|---|---|
| Public dataset has CSV only, not PCAP | Inspect actual files on Day 1; choose raw capture alternative |
| MAC addresses represent gateway, not endpoint | Validate capture vantage point; use justified mapping or change dataset |
| Different cameras have different normal behavior | Train per-device baselines; do not assume cross-device transfer |
| Benign CDN/cloud endpoint changes trigger alerts | Document false positives; consider conservative exclusions and validation |
| Insufficient baseline duration | Warn on low sample count; choose longer capture if possible |
| Test leakage inflates accuracy | Session/time split; no training on final test |
| Synthetic anomalies overstate success | Label synthetic results separately; state limitations |
| PCAP too large or malformed | Stream processing; small sample and clear errors |
| Codex introduces extra scope | Follow P0/P1/P2; require review after each milestone |
| Dashboard consumes remaining time | Preserve CLI and evaluation as first priority |

## 17. Codex kickoff: first action only

**Do not immediately implement the whole system.** Start by:

1. Inspect the current repository and identify existing code, data and tests.
2. Create or update `README.md`, `requirements.txt`, `.gitignore`, and skeleton folders without overwriting user work.
3. Implement a minimal `inspect` command that accepts one local PCAP and prints: packet count, first/last timestamp, observed link-layer types, example source/destination MACs (if present), example IPs and protocol counts.
4. Write a small automated test for the reader and demonstrate it with a real or explicitly synthetic fixture.
5. Report whether the capture can reliably distinguish IoT devices, any uncertainties, and the exact next proposed step. **Wait for owner approval before building feature extraction.**

### Open decisions for owner

- Which specific public capture(s) pass the Day-1 validation gate?
- Can the chosen capture distinguish individual devices reliably?
- Is a real labeled attack test set available, or will results be explicitly synthetic?
- Does the professor require all three device types and 2–3 datasets despite the 10-day constraint?
- What report format, grading rubric and exact submission deadline apply?

---

**Specification provenance:** Academic phases, tools, dataset candidates, three rules, metrics and cautions originate from the provided six-page *Tentative Outline*. Product name, MVP priorities, implementation contracts, CLI, dashboard design, risk gates and 10-day schedule are proposed engineering decisions for this shortened, primarily solo-led implementation. None of the illustrative thresholds or proposed outputs are empirical findings.
