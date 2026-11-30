# IoT Guardian Lite

A local application for understanding recorded IoT network traffic. Select a
device, learn a normal baseline, and review explainable alerts in a browser UI
or through the command line.

**The offline MVP is implemented:** capture preparation, per-device features,
normal-only training, frozen R1–R8 detection, label-based UI evaluation, exports,
and a recorded Wemo example. The detector is frozen; the interface calls its
existing functions. See [project pipeline](docs/pipeline.md).

## Start the UI

From this project folder in Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
python -m iot_guardian_ui
```

If the environment is already installed:

```powershell
.\.venv\Scripts\python.exe -m iot_guardian_ui
```

Open **http://127.0.0.1:8765** and keep the terminal open while using the app.
Press Ctrl+C to stop. The UI runs locally after installation, with bundled web
assets and no external services. Python 3.11+ is required; this delivery was
checked with Python 3.15.2 on Windows.

Optional launch commands:

```powershell
python -m iot_guardian_ui --open-browser
python -m iot_guardian_ui --port 8766 --workspace E:\CPP\4910\IoT_guardian_lite
# Or from PowerShell:
.\start_ui.ps1
```

`--workspace` selects the project/data folder the file browser can access.
The server listens only on loopback. It is a local application, not a hosted
multi-user service.

![IoT Guardian local dashboard](docs/assets/ui_overview.png)

## What the UI contains

- **Overview:** device, recording context, active-window counts, traffic chart,
  and flagged windows. Dates and times are UTC; missing periods are not zero-filled.
- **Alerts:** filter by rule, search, page through results, and export CSV.
- **Minute explorer:** inspect flagged/unflagged/unknown-device windows, missed
  attack-labeled minutes and benign-labeled flags.
- **Evaluation:** supplied minute labels, confusion counts, recall, false-positive
  rate, selected-sample precision/accuracy and label coverage gaps.
- **Analyze traffic:** choose an Ethernet PCAP/PCAPNG or existing feature CSV,
  a saved baseline, optional time boundaries and optional label CSV.
- **Train baseline:** select documented normal traffic; create a separate baseline
  without modifying existing files. R5 needs an explicit, training-supported
  trusted mapping. Training overlap is rejected during detection.
- **Saved baseline:** view learned statistics, thresholds, destinations and provenance.
- **Getting started:** the workflow and explanations of all eight rules.

Large captures are processed in a background operation with progress messages.
Every operation creates a new folder under `outputs/ui/runs/`. It contains the
JSON report, CSV predictions/alerts, provenance sidecar and any newly generated
baseline or derived features. Original inputs and saved baselines are preserved.
Completed files remain on disk after closing the browser; the in-memory current
view resets to the recorded example when the page is reloaded. Download the JSON
report or retain its run folder for later review.

## Try the real recorded example

The opening view displays the **recorded Wemo motion sensor evaluation**, clearly
labeled as recorded data. Small derived feature tables, labels and the exact Wemo
baseline are packaged with the UI. Raw packets and payloads are not bundled.

To run the actual detector again:

1. Open **Analyze traffic**.
2. Click **Use example inputs** and inspect the selected files and dates.
3. Click **Run analysis**.
4. Open **Evaluation**, then inspect the nine attack-labeled misses.

To demonstrate training, open **Train baseline**, select its example inputs,
review the normal-source statement and confirmation, and train. This learns a
new Wemo baseline using the same 478 normal rows, not Samsung's learned values.

The example's selected primary results are:

| Measurement | Result |
|---|---:|
| Attack-labeled active minutes flagged | 250 / 259 |
| Attack-minute recall | 96.53% |
| Benign-labeled active minutes flagged | 2 / 1,437 |
| Benign false-positive rate | 0.14% |
| Additional annotated minutes with no device row | 2 |

These are selected **minute-label metrics** in the UNSW shared testbed. They are
not independently authenticated malicious-packet accuracy or deployment rates.
The two unscored scheduled primary minutes reduce scheduled alert coverage to
250/261 (95.79%) if counted as no-alert windows. See the detailed
[Wemo evaluation and packet investigation](docs/wemo_frozen_detector_evaluation.txt).

Saved packet-review notes appear only in the recorded example. A new run computes
predictions and label metrics; it does not invent deeper packet interpretations.

## Labels for your own evaluation

Create a CSV with these columns:

```csv
capture_id,device_id,window_start_utc,window_seconds,label
session-a,ec:1a:59:83:28:11,2018-06-02T10:00:00Z,60,attack
session-a,ec:1a:59:83:28:11,2018-06-02T10:01:00Z,60,benign
```

Use `normal`, `benign`, `attack`, or `unknown`. The existing provenance labels
`normal_by_dataset_folder` and `attack_period_overlap` are also accepted. Keys
must uniquely match capture ID, device MAC, normalized UTC start and window size.
Unknown labels and unknown-device predictions are excluded from confusion counts;
unmatched labels and unlabeled predictions are reported. Labels outside a selected
time range can also be unmatched; an unmatched label is not automatically proof
of a capture gap. Without labels, the UI reports alerts without inventing accuracy.

## CLI

The existing commands remain available:

```powershell
python -m iot_guardian.cli inspect --pcap capture_classic.pcap
python -m iot_guardian.cli extract --pcap capture_classic.pcap --device-mac ec:1a:59:83:28:11 --capture-id session-a --out features.csv
python -m iot_guardian.cli train --features normal_features.csv --start 2018-05-31T00:01:00Z --end 2018-05-31T08:00:00Z --normal-source "Describe normal-only evidence" --out baseline.json
python -m iot_guardian.cli detect --features test_features.csv --baseline baseline.json --start 2018-06-02 --end 2018-06-10 --out alerts.csv
```

The frozen CLI reader accepts classic Ethernet PCAP. The UI additionally prepares
Ethernet PCAPNG into a separate lossless-timestamp working copy before calling
that reader. Unsupported link types, read warnings, truncated records and input
changes produce errors. Capture-edge windows are excluded in the UI PCAP workflow;
imported CSV coverage must be verified by its author. Window widths are 60 or 300 seconds.

## Rules and limitations

| Rule | Signal |
|---|---|
| R1 | New external destination IP |
| R2 | Unusually many outgoing TCP starts |
| R3 | Unusual captured byte volume |
| R4 | Unusually many incoming TCP SYNs |
| R5 | ARP sender claims conflicting with a trusted IP/MAC mapping |
| R6 | Unusually many incoming UDP packets |
| R7 | Unusually many incoming IPv4 ICMP echo requests |
| R8 | Unusually many outgoing plain SNMPv1/v2c responses |

Each alert requests review. Legitimate management and connection bursts can
trigger rules. Shared broadcasts lacking a device MAC are omitted by attribution;
SSDP traffic is not SNMP. Source identities and exploit mechanisms are not
established solely by observed MAC/IP addresses or annotation names. There is
no live capture, scanning, cloud inference or automatic blocking.

## Verification and handoff

```powershell
python -m pytest -q
```

The delivery adds UI integration checks for frozen-result replay, normal training,
training-overlap rejection, label joins, original-preserving PCAPNG conversion,
workspace boundaries, real source-hash verification and background HTTP operations.
See [delivery verification](docs/ui_delivery.txt) for the measured test/browser
checks and [demo walkthrough](docs/demo_walkthrough.txt) for a short presentation.

- [Full pipeline and current status](docs/pipeline.md)
- [Frozen detector manifest](docs/detector_freeze_2026-11-30.json)
- [Wemo evaluation](docs/wemo_frozen_detector_evaluation.txt)
- [Dataset inventory](docs/dataset_inventory.md) and [project specification](PROJECT_SPEC.md)
- [R4](docs/inbound_syn.md), [R5](docs/arp_conflicts.md), [R6](docs/inbound_udp.md),
  [R7](docs/icmp_echo.md), [R8](docs/snmp_responses.md) scope and evidence

The original project specification is a design history; user-approved changes and
current implementation/evidence are recorded in the pipeline. Raw/processed datasets,
large experimental outputs and local test tools are Git-ignored. The packaged Wemo
metadata example is the small exception that makes the UI demo reproducible from a
clone or wheel. Its hashes and source attribution are in the package's
`demo/provenance.json`. Original dataset terms continue to apply; this project does
not assign a new license to the data.

### Optional browser checks for contributors

With the UI running on port 8765, install the isolated test tool and run:

```powershell
npm.cmd install --prefix outputs/ui_browser_check --no-save playwright@1.56.1
$env:PLAYWRIGHT_BROWSERS_PATH = "$PWD/outputs/ui_browser_check/browsers"
node outputs/ui_browser_check/node_modules/playwright/cli.js install chromium --only-shell
node tests/browser_smoke.cjs
```

These are development-only browser tools under the ignored outputs folder. They
are not required to install or use the application.
