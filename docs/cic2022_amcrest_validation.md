# Amcrest normal/attack pairing validation

Inspected November 27, 2026. This document records data suitability, not
detector performance. No baseline, feature CSV, labels, predictions, or metrics
were generated; application code and the frozen Ring experiment are unchanged.

## Verdict

**The files support a same-observed-camera normal/attack pairing. They do not
yet support a claim of comparable full-device observation or precise minute
ground truth.** There is enough normal data to proceed with a carefully scoped
experiment, but the capture-vantage difference and rule directionality must be
explicitly addressed before claiming performance. Additional Active downloads
are not required to resolve these issues.

## Identity verified across recordings

Device Ethernet MAC: `9c:8e:cd:1d:ab:9f`.

This MAC appears consistently in:

- All three Amcrest power-on captures.
- All nine available Amcrest LAN interaction captures (photo, recording, watch).
- The November 2 Active and November 3 Idle files inspected for normal coverage.
- All three Hydra and all three Nmap Amcrest attack captures.

Observed device IPs differ by recording:

| Recording | Device IP observed |
| --- | --- |
| September 22 power experiments | `192.168.137.109`, plus startup/default-address traffic |
| October 6 LAN watch | `192.168.137.109` |
| October 12 LAN photo/recording | `192.168.137.144` |
| November 2 Active / November 3 Idle | `192.168.137.106` |
| December 2 Hydra trials | `192.168.137.119` |
| December 9 Nmap trials | `192.168.137.233` |

Power captures additionally contain transient `0.0.0.0` and `192.168.1.108`
traffic from the same MAC; do not treat those as additional cameras. The stable
MAC and consistent device directory context support a shared camera interface.
They are not cryptographic proof against spoofing or evidence of unchanged
firmware/settings across months. Exact hardware model/firmware was not established.

Attack peer: `192.168.137.5`, MAC `f0:18:98:0c:aa:af`. Do not identify that
attacker MAC as the camera when extracting features.

## Normal coverage and meaning

The existing normal files already provide:

| File | Camera packets | Active one-minute bins | Approximate duration |
| --- | ---: | ---: | --- |
| `2021_11_02_Active.pcap` | 11,938 | 481 | 8 hours |
| `2-Idle/2-Idle/2021_11_03_Idle.pcap` | 13,856 | 661 | 11 hours |

Both were read through the strict classic-PCAP reader without framing errors
or camera snapshot-truncated packets. File size/modification time stayed stable
during their earlier complete reads. Boundary bins can be partial; these counts
are not guarantees of uninterrupted packet activity for each minute.

Normal camera traffic includes cloud endpoints such as `54.209.127.50`,
`54.205.158.199` and `54.84.228.44`, local gateway traffic, and non-IP/broadcast
packets. These are normal-file observations, not permanent service allowlists.

The three power captures last about 55–58 seconds each. The nine interaction
captures last about 5–42 seconds each. They are useful examples of startup and
normal actions but insufficient alone as long baselines. Several cross UTC
minute boundaries, so they can produce multiple partial feature bins. Their
normal status comes from experiment descriptions, not independent packet labels.

## Six complete attack files checked

Every file below passed the strict classic-PCAP record reader to EOF, with no
snapshot-truncated packets. All packets in each file have the camera MAC as an
Ethernet endpoint, including a few broadcast/multicast/non-IP packets.

Times are UTC in 2021. Start times below are first captured packets, not
certified attack-start times. Active bins include partial boundaries.

| Capture | First packet UTC | Duration seconds | Packets | Active minute bins | Inbound SYN-without-ACK packets | Outbound SYN-without-ACK packets |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Hydra `AmcrestCamBruteForce_1.pcap` | Dec 2, 12:40:30.771412 | 164.817 | 573 | 4 | 36 | 0 |
| Hydra `AmcrestCamBruteForce_2.pcap` | Dec 2, 12:44:32.221160 | 165.761 | 580 | 4 | 36 | 0 |
| Hydra `AmcrestCamBruteForce_3.pcap` | Dec 2, 12:48:08.963269 | 165.181 | 584 | 3 | 37 | 0 |
| Nmap `AmcrestCamRTSP_1.pcap` | Dec 9, 17:04:33.359301 | 194.737 | 18,000 | 4 | 1,189 | 0 |
| Nmap `AmcrestCamRTSP_2.pcap` | Dec 9, 17:08:39.929691 | 183.638 | 17,511 | 4 | 1,186 | 0 |
| Nmap `AmcrestCamRTSP_3.pcap` | Dec 9, 17:20:03.485938 | 185.400 | 17,389 | 4 | 1,187 | 0 |

SYN counts in this audit are raw packet counts, not deduplicated connection
counts; retransmissions can affect inbound totals. The zero outbound counts
are decisive for the existing outbound-only rule irrespective of deduplication.

### Observed RTSP behavior

Each Hydra trial contains 108 decoded DESCRIBE requests and 72 status-401
responses. Status 401 means an authentication challenge/rejection in this
context; challenges alone can occur in normal authentication. Their repeated
pattern plus the documented Hydra experiment supports brute-force-trial
attribution. No status 200 was observed in those RTSP fields; do not infer a
successful compromise or feed access in these Hydra files.

Each Nmap trial contains:

- 178 DESCRIBE, 2 OPTIONS, 2 SETUP, 1 PLAY and 2 GET_PARAMETER requests.
- 178 status-401 responses and 7 status-200 responses.

This is evidence of RTSP probing plus accepted protocol operations, consistent
with the README's description of testing feed access. A 200 response alone
does not prove malicious credential compromise; ordinary feed-test traffic
may coexist with the attack-tool activity. URLs, authorization headers,
credentials, media content and full payload dumps were not exported.

Observed first/last decoded RTSP requests:

| Trial | First RTSP request UTC | Last RTSP request UTC |
| --- | --- | --- |
| Hydra 1 | Dec 2, 12:40:30.776368 | Dec 2, 12:43:12.782754 |
| Hydra 2 | Dec 2, 12:44:32.226049 | Dec 2, 12:47:14.311805 |
| Hydra 3 | Dec 2, 12:48:08.968411 | Dec 2, 12:50:52.453703 |
| Nmap 1 | Dec 9, 17:05:36.243377 | Dec 9, 17:07:45.269356 |
| Nmap 2 | Dec 9, 17:09:37.597845 | Dec 9, 17:11:39.453481 |
| Nmap 3 | Dec 9, 17:20:58.622372 | Dec 9, 17:23:05.759111 |

The first decoded RTSP request is not necessarily the attack start: the Nmap
files contain preceding TCP activity. Last-request time is not necessarily
the last response or end of attack. These intervals support investigation,
not automatic labels for every packet or whole minute in each file.

## Critical capture-vantage limitation

The attack README explicitly says captures were made on the attacker machine.
The actual attack captures show camera communication almost entirely with
`192.168.137.5` (plus minor link-local/multicast traffic), whereas normal daily
captures show cloud and gateway exchanges for the same camera.

This means attack captures do not establish that the camera stopped normal
cloud communication; that communication may simply be outside attacker-side
capture visibility. Comparing these files as if both contained all camera
traffic would introduce a measurement confound. Matching MACs resolves endpoint
identity but does not resolve capture coverage.

Potentially valid experiment: compare observed camera metadata under the stated
capture conditions, with held-out normal controls and explicit visibility limits.
Stronger full-device behavioral claims require a comparable capture point or
another justified observation design. Additional normal Active days alone do
not supply missing full-network traffic during the attack.

## Consequences for the current three rules

- R1 looks for new outbound external/global destinations. The attack peer is a
  private LAN IP, which the current policy excludes. Therefore merely replying
  to this local attacker does not constitute an eligible R1 novelty alert.
- R2 counts outbound camera TCP starts, not inbound attacker starts. All six
  files have zero outbound starts, so this rule cannot signal the observed
  inbound connection attempts under its present definition. Do not rename an
  inbound count as the existing feature or claim R2 detects them.
- R3 counts observed captured bytes in both directions. It may be sensitive to
  the higher-volume Nmap experiment or not; no baseline/detector run has been
  performed to establish that. Sparse Hydra traffic need not exceed a normal
  camera's volume range. Visibility and normal video activity matter.

No rule needs to detect every attack, but this experiment must not promise all
three rule types will trigger. Adding an inbound rule or total-connection feature
would be a separately authorized change, with revised semantics and tests.

## Label and evaluation gate

No dedicated per-packet/per-window annotation files or exact tool start/stop logs
were found among the available text/CSV/JSON/log files; the six text files are
READMEs/notes. Directory names and README descriptions support experiment-level
labels. They do not prove every minute contains a malicious event or distinguish
normal authentication/media from tool actions without an explicit mapping.

Before generating metrics:

1. Select a documented observation/label target: attack-experiment classification
   or independently supported malicious behavior per minute. These are different.
2. Define uncertain/boundary windows and interval mapping without consulting
   detector outputs to create ground truth.
3. Reserve independent normal sessions for false-alarm assessment, with realistic
   active/watch behavior rather than only idle data.
4. Keep repeat attack trials separated for validation/final assessment; three
   repetitions are a small sample, not broad generalization evidence.
5. Record the capture-vantage difference and choose whether it is acceptable for
   the limited experiment or requires a better-matched attack capture source.

## Verification method and next decision

Inspection used existing Scapy packet decoders and the strict project record
reader in temporary read-only analysis commands, not a new application feature.
TShark `-T fields` extracted RTSP method/status, frame number, timestamp and
IP endpoints; it did not export authorization fields or body contents. Counts
above come from complete repeated-file reads, not filename assumptions.

Decision: same-camera identity and normal sample quantity pass. Full-device
capture comparability and fine-grained attack labels remain limited. Pause
additional Active downloads; decide the observation/evaluation scope before
training. No automatic classification accuracy, recall, or false-positive rate
is justified by this validation alone.
