# CIC IoT 2022 download sufficiency check

Inspected November 27, 2026. Recommendation: pause additional Active downloads
for now. The existing files are sufficient to begin a focused same-camera
feasibility experiment; the complete collection is not required for the next
step. No downloads were canceled and no application code or baseline changed.

## Local inventory

Root: `data/raw/CIC_IOT_Dataset2022/`.

| Category | Genuine PCAP files present |
| --- | ---: |
| Power | 120 |
| Idle | 30 |
| Interactions | 864 |
| Scenarios | 18 |
| Attacks | 96 |
| Active files at root | 2 |
| Total | 1,130 |

Inventory is a filesystem count, not a successful full read of every capture.
The folder held about 15.81 GB of files during this check. Ignore AppleDouble
files beginning `._`: although some have `.pcap` suffixes, they are metadata,
not additional usable captures. Extracted category directories have doubled
names such as `2-Idle/2-Idle/`.

Active files currently present:

- `2021_11_02_Active.pcap`: 163,546,991 bytes.
- `2021_11_03_Active.pcap`: 2,210,920,302 bytes; inventoried, not fully validated.

## Verified matched camera: Amcrest

Normal isolated power file:
`1-Power/1-Power/Cameras/Amcrest/POWER/amcrestcamPOWER_1.pcap`.

Attack file:
`6-Attacks/6-Attacks/2-RTSP Brute Force/Hydra/Amcrest Camera/AmcrestCamBruteForce_1.pcap`.

Packet metadata confirms device MAC `9c:8e:cd:1d:ab:9f` in both. Its normal
power-on IP is `192.168.137.109`; in the inspected attack it is
`192.168.137.119`. The attacker is `192.168.137.5`, MAC `f0:18:98:0c:aa:af`.
Thus IP equality is not required, and the observed MAC association supports
matching the same camera interface across these experiments. MAC attribution
is contextual identification, not cryptographic proof against spoofing.

The Amcrest Hydra sample contains 570 IPv4 conversation packets over about
164.82 seconds plus three broadcast packets at the camera endpoint. This is an
example successfully inspected, not verification of every attack trial.

## Normal coverage already available

Both files below were read to EOF with the project's strict classic-PCAP record
reader. File size and modification time stayed unchanged during inspection.
Device packets were counted by source/destination Ethernet MAC, including non-IP
traffic. No target snapshot-truncated packets were observed.

| File | All packets | Amcrest packets | Active one-minute bins for Amcrest |
| --- | ---: | ---: | ---: |
| Root `2021_11_02_Active.pcap` | 645,951 | 11,938 | 481 |
| `2-Idle/2-Idle/2021_11_03_Idle.pcap` | 701,180 | 13,856 | 661 |

UTC capture ranges:

- November 2 Active: `2021-11-02T11:15:00.069330Z` through
  `2021-11-02T19:15:18.702708Z` (about eight hours).
- November 3 Idle: `2021-11-03T22:00:05.484974Z` through
  `2021-11-04T09:00:05.402379Z` (about eleven hours).

Counts include boundary minute bins, which can be partial; they are not a claim
of that many complete minutes of continuous target activity. Even after removing
boundary bins, these samples comfortably exceed 30 active training windows.
The remaining 29 Idle days and interaction files offer additional normal data
if needed, but were not fully read during this check.

## Documentation findings and limits

Bundled READMEs state:

- Idle files record the whole 40-device network at night without interactions.
- Interaction files contain operations such as camera photo, recording and watch.
- Power files capture each device individually on startup.
- Flood experiments target device IPs using LOIC HTTP/UDP/TCP traffic.
- RTSP experiments use Nmap/Hydra; feed endpoints were tested after success.
- Attack traffic was captured on the attacker machine for three or more minutes.

The last point matters: attacker-side captures may show only the camera's
communication with that attacker, unlike normal whole-network captures.
Matching a MAC alone does not establish comparable observation of all device
traffic. Additional Active files do not solve this capture-vantage difference.

Our outbound-only new-destination and TCP-start rules also do not automatically
detect inbound brute-force attempts. The current byte rule may detect volume
changes, but detection must be measured rather than assumed. Attack directory
membership establishes experiment context; it does not label every packet or
identify the exact attack interval within each file.

One exploratory TShark invocation used an invalid `endpoints.eth` argument and
failed before packet processing; the corrected `endpoints,eth` and `conv,ip`
commands succeeded. No artifacts from those failures were used as evidence.

## Download decision and next step

Pause further Active downloads, keep completed files, and retain partially
downloaded files if the downloader supports resuming. This is enough data for
the next focused investigation, not a claim that every device is ready for
evaluation or that all downloaded files are complete.

Next: select the Amcrest subset, verify normal/attack capture comparability and
timing/labels across repeat trials, and define normal training, normal held-out
testing and attack testing before extraction/training. Use representative
active/interaction behavior as well as idle behavior, rather than training only
on silence and declaring ordinary camera use anomalous. Keep Ring results as
a separate experiment. Download additional dates only if this gate exposes a
specific coverage or independence gap.
