# IoT Guardian Lite

Offline IoT traffic profiling project. Current implementation: **PCAP inspection
and per-device feature extraction, baseline training and rule-based detection**.
Evaluation and UI are not yet implemented. Requirements are in [PROJECT_SPEC.md](PROJECT_SPEC.md).

The implementation includes **R4: incoming TCP SYN detection**. Fresh feature
tables include repeated incoming requests, and newly trained baselines learn their
normal level. See [rule behavior and migration](docs/inbound_syn.md). Existing
Ring/Samsung baseline files and recorded experimental results are preserved;
they describe the earlier three-rule version.

**R5: ARP identity conflicts** is also implemented, with explicit mappings backed
by normal-training evidence. See [rule behavior and configuration](docs/arp_conflicts.md).

## Team starting point: pipeline and progress

**Current position: unchanged settings frozen and final-test scoring completed.**

```text
Dataset -> inspect -> one-minute table -> reserve date splits -> train baseline
    -> detector -> validation scoring -> packet review [DONE]
    -> keep settings -> freeze settings -> final test [DONE]
    -> document results and establish label-based evaluation [NEXT]
    -> evaluate with independent labels -> final demo/documentation
```

Read [the full pipeline and current status](docs/pipeline.md) for each stage's
purpose, inputs/outputs, completion evidence, code locations and remaining work.
The current Ring table has 495 active minutes: 277 training, 101 validation,
and 117 test rows. Only training rows have been used for baseline statistics.
No detection accuracy or attack labels are available yet.

## Setup (Windows PowerShell)

Python 3.11+ is required. This milestone was tested with Python 3.15.2 on Windows.
From the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Inspect a local capture

```powershell
python -m iot_guardian.cli inspect --pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap
python -m pytest -q
```

Inspection emits JSON to the terminal: packet count, earliest/latest timestamps
in UTC, elapsed seconds, Ethernet link type, up to five sorted examples per
address field, protocol counts, and warnings. It streams packets instead of
loading the whole capture into memory. It never exports packet payloads.

Protocol counts are mutually exclusive categories: TCP, UDP, ICMP (IPv4),
OTHER_IP (including ICMPv6), ARP, OTHER_ETHERNET, or MALFORMED. These are not
application classifications such as video, TLS, or DNS. Address examples are
not a complete device map and do not certify device identity. Duration does not
establish continuous recording.

Only classic PCAP version 2.4 with Ethernet link type is supported in this
milestone, including little/big-endian and microsecond/nanosecond timestamps.
PCAPNG and other link types return an explicit error. Use Wireshark's Save As
or Export Specified Packets with classic PCAP format if conversion is needed.
The original Ring file has a `.pcap` extension but actually contains PCAPNG.
For this milestone, create a separate converted copy (preserve the original):

```powershell
& 'C:\Program Files\Wireshark\editcap.exe' -F pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap
```

This conversion requires Wireshark; running the inspector on classic PCAP does
not. The converted copy is already available in the current workspace.

Missing/unreadable files and invalid/truncated record structures return a
nonzero exit status. Valid empty captures return zero packets with a warning.
Short Ethernet headers are counted and flagged; deeper protocol corruption is
not comprehensively validated. Packet counts include packets with short headers.

The tests generate explicitly synthetic packet fixtures in temporary folders.
They are parser checks, not evidence of attack detection performance.

Validation of this milestone: 13 tests passed. The real converted Ring capture
produced 39,107 packets, 27,038 UDP, 8,095 TCP, 21 ICMP, 2,458 ARP, and 1,495
other Ethernet packets. These categories agree with TShark's protocol hierarchy
on the original file (the last category combines LLC and EAPOL). UTC bounds
match the independently inspected original capture. There were zero short
Ethernet headers or snapshot-truncated packets. No detection metrics were run.

## Extract per-device features

Supply a verified endpoint MAC, rather than a router or guessed identifier:

```powershell
python -m iot_guardian.cli extract --pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap --device-mac 88:4a:ea:31:66:9d --capture-id unsw-ring-original --window 60 --out data/processed/ring_60s.csv
```

This CSV already exists in the current workspace. The command refuses to
overwrite it; select a new output filename for another run. Use `--window 300`
for five-minute features. Keep the same `--capture-id` for converted copies of
the same recording: conversion does not create independent test data.
Use `--data-source-type synthetic` for synthetic packet fixtures.

The CSV includes bidirectional packet/byte counts and size statistics, outbound
IP destinations and port counts, protocol counts, outbound TCP connection-start
counts, and mean interpacket timing. Details and limitations are documented in
[docs/features.md](docs/features.md). No empty windows are generated.

Validation: 21 tests passed across inspection and extraction. The Ring export
contains 495 active one-minute windows, 39,107 packets, and 22,921,583 captured
bytes. Every window's packet/byte totals matched independent TShark aggregation
on the original PCAPNG file. These are parsing checks, not detection metrics.

## Train a normal baseline

The Ring training dates are March 7 through April 4, 2017 UTC (exclusive end:
April 5). Train only data whose normal eligibility has a documented justification:

```powershell
python -m iot_guardian.cli train --features data/processed/ring_60s.csv --start 2017-03-07 --end 2017-04-05 --normal-source 'UNSW-IoTraffic paper describes benign lab traffic; normal eligibility is a dataset-level assumption, not independently labeled per minute. See docs/dataset_inventory.md.' --out outputs/ring_baseline.json
```

That output already exists in this workspace; choose a new filename to rerun.
The command preserves existing files. The explicit `--normal-source` statement
is recorded as an assumption/evidence source, not converted into attack labels.

Each device/window-size profile saves known destinations, mean and population
standard deviation for bytes and TCP connection starts, thresholds, and exact
training window keys. Initial thresholds use `max(floor, mean + 3 * std)`.
Sigma multipliers, floors, and the minimum training count are CLI options.
See [docs/baseline.md](docs/baseline.md) for definitions and reproducible results.

At the baseline milestone, **35 tests passed**. The Ring baseline contains 277
training windows. The 101 validation and 117 test windows were excluded from
baseline statistics and destinations. Initial validation scoring has since been
performed as described below; the baseline and thresholds remain unchanged.

## Detect deviations in the validation period

```powershell
python -m iot_guardian.cli detect --features data/processed/ring_60s.csv --baseline outputs/ring_baseline.json --start 2017-04-05 --end 2017-04-09 --out outputs/ring_validation/alerts.csv
```

This generates alerts, per-window predictions and a provenance sidecar. Existing
outputs are preserved, so choose a new filename to rerun. R1 detects novel global
unicast destinations after exclusions, R2 checks TCP starts, and R3 checks bytes.
Unknown devices have a separate review status, not an automatic anomaly label.
Training overlap and incompatible known-device window sizes return errors.

Current full test suite: **70 tests passed**. Initial Ring validation scored 101
minutes: 7 rule alerts across 4 minutes (R1: 4; R2: 3; R3: 0). The 117 final-test
minutes remain unscored. No thresholds were tuned or accuracy metrics calculated.
See [docs/detection.md](docs/detection.md) for policies, outputs and limitations.

The [packet-level validation review](docs/validation_review.md) explains all four
new-IP alerts as observed NTP exchanges following time-pool DNS answers, and
confirms the three connection alerts count distinct port-443 starts. These are
plausible ordinary-service explanations, not independent benign/attack labels.
Follow-up tracing confirmed all 12 R2 sessions completed TCP handshakes, carried
TLS application data both ways, and had acknowledged FINs from both endpoints;
four packets had retransmission flags, and no TCP resets were observed.
Thresholds and the allowlist remain unchanged; final-test scoring has not begun.

## Final-test result

The later frozen final run scored all **117 reserved test minutes** with unchanged
settings: **8 rule alerts across 4 minutes** (R1: 3; R2: 4; R3: 1), and 113
minutes with no rule triggered. No attack-detection accuracy metrics were
calculated because independent labels are unavailable. See
[docs/final_test.md](docs/final_test.md) for frozen settings, checks, artifacts,
and limitations. Earlier validation sections describe the pre-final stage.

## Dataset source and provenance

Download instructions, citation, licensing evidence, selected device mapping,
and limitations are in [docs/dataset_inventory.md](docs/dataset_inventory.md).
Obtain UNSW-IoTraffic through its official links there and extract it into
`data/raw/`. Raw data and generated outputs are ignored by Git. Wireshark/TShark
was used for independent verification but is not needed to run this command.

No capture, scanning, online inference, or cloud service is used by the command.
