# UNSW Samsung camera normal/attack verification

Inspected November 27, 2026. This is a local data investigation. Application
code, existing baselines, and the frozen Ring experiment were not changed.

## Result

The recordings support a same-observed-device normal/attack experiment for
Samsung camera MAC `00:16:6c:ab:6b:88`. Its ordinary IPv4 address is
`192.168.1.248` in every checked recording. The camera name comes from the
existing UNSW device mapping; matching MAC/IP is evidence of device identity,
not an independent hardware identity check during spoofing attacks.

All six files below were read to the end with Scapy's PCAPNG reader, selecting
Ethernet packets with the camera MAC as sender or receiver. Annotation epoch
seconds were compared directly with packet timestamps. No filename-based date
assumptions were used. This was not a full protocol or capture-integrity audit.

| File | All packets | Camera MAC packets | Active UTC minutes | Annotated camera attack periods |
|---|---:|---:|---:|---:|
| Benign/18-05-31.pcap | 2,942,043 | 34,286 | 804 | 0 |
| Benign_and_attack/18-06-01.pcap | 4,726,991 | 200,349 | 1,235 | 12 |
| Benign_and_attack/18-06-02.pcap | 5,504,769 | 233,786 | 1,440 | 21 |
| Benign_and_attack/18-06-03.pcap | 5,485,463 | 63,315 | 1,135 | 3 |
| Benign_and_attack/18-06-05.pcap | 4,437,485 | 101,086 | 1,244 | 3 |
| Benign_and_attack/18-06-06.pcap | 4,937,190 | 109,754 | 1,440 | 3 |

The 42 periods in `annotations/annotations/00166cab6b88.csv` all fall within
the inspected captures and all contain camera-MAC traffic. A period contains
both attack and ordinary traffic; these counts do not label every packet as
malicious. Absence of an annotation does not independently certify benignness.

## Packet evidence

June 1 examples, all times UTC:

| Annotation | Time range | Observed relevant packets |
|---|---|---:|
| ArpSpoof1L2D | 06:42:14–06:52:16 | 567 ARP |
| ArpSpoof10L2D | 07:09:04–07:19:04 | 2,973 ARP |
| ArpSpoof100L2D | 07:35:52–07:45:53 | 5,300 ARP |
| TcpSynDevice1L2D | 13:49:56–13:59:56 | 578 incoming SYN without ACK |
| TcpSynDevice10L2D | 14:16:44–14:26:44 | 3,974 incoming SYN without ACK |
| TcpSynDevice100L2D | 14:43:35–14:53:35 | 9,976 incoming SYN without ACK |

June 2 PingOfDeath intervals contain 1,142, 7,913, and 15,608 ICMP packets,
respectively. The timing, protocol, and increasing counts support the supplied
attack labels. This does not independently validate the precise attack mechanism
of every packet. SYN counts here are raw observations, not the application's
deduplicated outbound connection feature.

## Proposed initial experiment periods

May 31 normal capture covers 00:00:00.892619–13:23:25.760274 UTC, not a full day.
Use complete minute windows only. A concrete initial chronological split is:

- Training: May 31 00:01:00 inclusive to 08:00:00 exclusive (479 minutes).
- Validation: May 31 08:00:00 inclusive to 10:00:00 exclusive (120 minutes).
- Held-out normal test: May 31 10:00:00 inclusive to 13:23:00 exclusive (203 minutes).
- Attack evaluation: the 42 annotated intervals in the five checked June captures.

These are proposed selections, not a trained or frozen configuration. A single
partial day supports an initial experiment but does not establish a representative
long-term baseline. Normal status relies on the supplied Benign folder designation.
For minute evaluation, define interval overlap explicitly, report partial boundary
minutes separately, and avoid treating unannotated mixed-capture minutes as verified
normal. Do not tune settings using held-out attack results.

## Implications for our software

- These files are PCAPNG despite their `.pcap` suffix. Our current classic-PCAP
  reader needs converted working copies before extraction; preserve originals.
- R2 counts outbound TCP SYN requests. The observed SYN floods arrive at the
  camera, so R2 does not directly measure their main signal.
- R3 counts bytes in both directions and may respond to floods; performance has
  not yet been measured. R1 does not directly measure ARP spoofing or local attacks.
- This provides labeled attack periods for a matching device identity. It does
  not guarantee that the existing three rules detect every attack family or that
  every packet involving the device was captured.

Detailed per-file/per-interval counts are saved locally in
`outputs/unsw_samsung_packet_verification.json` (ignored generated output).
The next practical step is to prepare classic-PCAP working copies and extract
the camera's one-minute feature table, using these proposed selections.
