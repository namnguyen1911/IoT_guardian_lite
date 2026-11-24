# Dataset inventory

This document records the data selected for IoT Guardian Lite, checks performed,
and remaining uncertainties. It does not report detector results.

## Source and local files

- Dataset: UNSW IoT Traffic Data with Packets, Flows, and Protocols (UNSW-IoTraffic).
- Authors: Savindu Wannigama, Arunan Sivanathan, and Hassan Habibi Gharakheili.
- Official overview: https://iotanalytics.unsw.edu.au/unsw-iotraffic.html
- Dataset record and README: https://doi.org/10.5061/dryad.w0vt4b94b
- Dataset paper: https://www2.ee.unsw.edu.au/~hhabibi/pubs/jrnl/25unsw-iotraffic.pdf
- Dryad publication/version date displayed: August 29, 2025.
- Download URL supplied by the owner: https://datadryad.org/downloads/file_stream/4322592
- Download completed during project setup on November 23, 2026.
- Local archive: `data/raw/UNSW-IoTraffic.zip` (14,236,261,386 bytes).
- Extraction location: `data/raw/UNSW-IoTraffic/`.
- Extracted folders: `pcaps/`, `flows/`, `protocols/`, and `scripts/`.
- Extraction completed; 529 extracted file sizes matched their ZIP entries.
  This is a size check, not a cryptographic integrity check.
- Archive checksum: not yet computed.
- Dataset licensing checked on November 23, 2026: CC0 (Creative Commons Zero)
  Public Domain Dedication, based on Dryad's official policy that all datasets
  published there use CC0. The dataset record confirms this dataset is published
  on Dryad; its rendered record did not display a separate license field.
- Licensing evidence: https://datadryad.org/help/guides/reuse
- Dryad explains that CC0 permits reuse, modification, sharing, and redistribution
  for commercial and noncommercial purposes without requesting permission.
  Attribution is not a CC0 requirement, but Dryad strongly recommends scholarly
  citation. This project will cite the dataset and its authors.
- The paper and website content have separate licensing; this finding concerns
  the deposited dataset and does not assign CC0 to unrelated material.

Recommended dataset citation from the Dryad record:

Wannigama, Savindu; Sivanathan, Arunan; Habibi Gharakheili, Hassan (2025).
UNSW IoT traffic data with packets, flows, and protocols [Dataset]. Dryad.
https://doi.org/10.5061/dryad.w0vt4b94b

The official overview describes 27 devices, but the originally extracted
`pcaps/` folder contained 26 `.pcap` files. This discrepancy remains unresolved.
A later locally converted Ring copy adds a file, not a new device.

## Selected first capture: Ring doorbell

| Item | Observed information |
| --- | --- |
| File | `data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap` |
| File size | 24,237,008 bytes |
| Packet count | 39,107 |
| Expected device MAC from filename | `88:4a:ea:31:66:9d` |
| MAC check | All 39,107 packets match `eth.addr == 88:4a:ea:31:66:9d` in Wireshark |
| First packet shown by owner's Wireshark | 2017-03-06 21:37:32 |
| Last packet shown by owner's Wireshark | 2017-04-13 06:38:50 |
| Elapsed time shown by owner's Wireshark | 37 days, 08:01:18 |
| Timezone of those displayed first/last values | Consistent with America/Los_Angeles (UTC-8 at the start, UTC-7 at the end); editor setting not directly inspected |
| Official timestamp convention | UTC, according to the dataset overview |
| Verified earliest packet UTC | `2017-03-07T05:37:32.419393Z` |
| Verified latest packet UTC | `2017-04-13T13:38:50.775409Z` |
| Verified elapsed time | 37 days, 08:01:18.356016 |

UTC bounds were verified with TShark by reading `frame.time_epoch` for all 39,107
packets, selecting the minimum and maximum numerically, and converting Unix epoch
seconds to UTC. Exact bounds are `1488865052.419393000` and
`1492090730.775409000`. Use these UTC bounds for future processing; the owner's
earlier Wireshark display values are retained only for comparison.

The MAC match supports device attribution. It is not proof against spoofing.
The paper describes a lab capture setup that supports per-device MAC/IP mapping.
An observed IP must still be checked over time rather than assumed permanent.

### Whole-capture MAC-to-IP check

TShark inspected all 39,107 packets. For packets sent by the Ring MAC, only
source IP fields were associated with the device; for packets received by that
MAC, only destination IP fields were associated with it. The inspection used
the first occurrence of each IP field; nested/tunneled IP layers were not
separately investigated.

| Matching device-side IP | Packet observations | First observed UTC | Last observed UTC |
| --- | ---: | --- | --- |
| `192.168.1.221` | 35,135 | 2017-03-07T05:37:35.215607Z | 2017-04-13T13:38:43.930851Z |
| `0.0.0.0` | 19 | 2017-03-07T05:37:32.459208Z | 2017-04-08T19:38:43.685991Z |

- Ring MAC as source: 25,711 packets; as destination: 13,396 packets.
- Packets without the expected MAC at either Ethernet endpoint: zero.
- Packets with no matching device-side IPv4/IPv6 field: 3,953. They were not
  assigned an IP through inference; non-IP traffic remains part of the capture.
- No device-side IPv6 address was observed by this check.
- No change in the device's assigned IPv4 address was observed in the recorded
  packets. This does not establish its address during unobserved periods.
- `0.0.0.0` is an unspecified address used before an address is configured,
  rather than evidence of a second assigned device address.

Continue to prefer the observed Ring MAC for identity. Do not apply this IP
mapping to other captures without checking them.

## Traffic checks already performed

Initial read-only inspection used Wireshark and its TShark command-line tool.
A project classic-PCAP inspector has since been implemented and checked below.
Per-device feature extraction and baseline training have since been implemented
and validated; see `features.md` and `baseline.md`. Three-rule detection is now
implemented; initial validation results are in `detection.md`. No evaluator is
implemented.

- Packet timestamps occupy 483 nonempty, UTC-aligned 10-minute bins.
- The longest consecutive run of nonempty 10-minute bins is two bins (20 minutes).
  This does not mean traffic was continuous throughout those 20 minutes.
- A prominent interval is `[2017-03-24 06:30:00, 2017-03-24 06:50:00)` UTC.
  It contains 22,429 packets, approximately 57% of the capture's packets.
- Within that interval, TShark reported 19,755 UDP packets, 2,601 TCP packets,
  and 19,464 packets identified as RTP, including H.264 media traffic.
  Protocol hierarchy counts overlap and must not be added together.
- The largest IPv4 exchange was between `192.168.1.221` and `52.221.139.217`:
  19,705 packets over approximately 123 seconds.
- Outbound packets from the expected device MAC used `192.168.1.221`, plus
  `0.0.0.0` during address configuration, in the inspected interval.
- TShark flagged seven TCP packets as retransmissions across its regular,
  fast, and spurious retransmission indicators in that interval.

These findings are consistent with a short media session. They do not establish
whether someone pressed the doorbell, viewed live video, or triggered another
activity, and they do not establish an attack.

Quiet periods mean no packets are present in those portions of this file.
They must not automatically be treated as verified device inactivity or as
missing recordings. The dataset paper discusses possible capture discontinuities.
The 10-minute bins were an exploratory visualization choice; they do not replace
the specification's proposed 60-second and 300-second feature windows.

## Activities and labels

The official overview describes setup, idle operation, and interactions. The
paper motivates the dataset as long-term benign device traffic. This supports
considering it as a normal-behavior data source, with that assumption disclosed;
it does not independently certify every time window as normal.

The Dryad README states: "No ground-truth annotations of events or interactions
are provided." Therefore, exact activity causes and timestamps are unavailable
from those annotations.

Documented flow labels identify protocols, such as DNS or TLS. These are not
normal-versus-attack labels. No trustworthy normal/attack window labels have
been established for the selected Ring capture.

Consequences:

- Do not label the video burst malicious merely because its volume is high.
- Do not claim measured attack recall, accuracy, or false-positive rate without
  appropriate independent labels and a documented evaluation design.
- Any future synthetic anomalies must be identified as synthetic and kept
  separate from claims about real attacks.

## Training, validation, and testing

### Inspector implementation validation

The original Ring file is PCAPNG despite its `.pcap` extension. The initial
project inspector supports classic Ethernet PCAP only, and rejects the original
with a clear unsupported-format diagnostic. Wireshark's `editcap -F pcap`
created `pcaps/RingDoorBell_884aea31669d_classic.pcap` alongside it. The original
was preserved. The converted copy is derived data, not an independent capture
or test session, and must not be used to bypass training/test separation.

The project command on that copy reported 39,107 packets and the same UTC
bounds documented above. Counts agree with TShark on the original:

| Inspector category | Packets |
| --- | ---: |
| UDP | 27,038 |
| TCP | 8,095 |
| ICMP | 21 |
| ARP | 2,458 |
| Other Ethernet (LLC and EAPOL in TShark) | 1,495 |

No short Ethernet headers or snapshot-truncated packets were reported. The
reader suite passed 13 tests using explicitly synthetic temporary fixtures.
This verifies parsing behavior, not device security or detection performance.

Commands executed from the repository root (using its virtual environment):

```powershell
python -m pip install scapy pytest
python -m pip install -e .
python -m pytest -q
& 'C:\Program Files\Wireshark\tshark.exe' -r data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap -q -z io,phs
& 'C:\Program Files\Wireshark\editcap.exe' -F pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap
python -m iot_guardian.cli inspect --pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap
```

Initial sandboxed pip attempts could not access the package index; authorized
retries succeeded. Inspection of the original file returned the expected
PCAPNG error. All 13 tests passed on their first run.

### Data split status

Feature extraction now produces `data/processed/ring_60s.csv` for the full Ring
recording under capture ID `unsw-ring-original`: 495 active UTC minute windows,
39,107 attributed packets, and 22,921,583 captured bytes. Per-window packet and
byte totals match independent TShark aggregation of the original PCAPNG.
Only active windows are represented; absent windows remain unknown coverage.
The table now has a documented chronological split: training March 7–April 4
(277 rows), validation April 5–8 (101 rows), and testing April 9–13 (117 rows),
all UTC in 2017. Dates without packets are not zero-filled. The earlier
conversation's 297/101/97 counts were an arithmetic mistake; boundaries were
preserved and exact counts verified. See `features.md` and `baseline.md`.

A baseline has been saved to `outputs/ring_baseline.json`, using only the 277
training rows and an explicit dataset-level benign-traffic assumption. Its
provenance records the source CSV hash, date selection, original capture ID, and
exact training window keys. There are 31 known destination IPs. No validation
or final test feature values were used in training calculations or tuning.

The baseline describes active windows only. Continuous capture coverage is not
established; low sample counts alone do not prove representative device behavior.
Keep validation and final test windows separate and do not tune thresholds on
the final test period. Initial validation detection produced 7 alerts across
4 of 101 minutes (R1: 4; R2: 3; R3: 0), with no unknown devices. The saved
baseline was unchanged. No final-test rows were scored and no detection metrics
were calculated. See `detection.md` for artifacts and verification.

## Remaining checks

- Investigate the documented 27-device versus local 26-PCAP discrepancy.
- Assess capture gaps and suitability for 60-second and 300-second windows.
- Review initial validation alerts and justify any configuration changes, then
  freeze thresholds before final test scoring; trustworthy attack labels remain
  unavailable for this Ring recording.
- Decide whether evaluation will use a separate labeled source or explicitly
  documented synthetic anomalies; neither has been selected yet.
