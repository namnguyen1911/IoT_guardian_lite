# Review of the four flagged validation minutes

Reviewed November 25, 2026 with TShark 4.6.10. This is a manual interpretation of
automatically extracted packet metadata, not independent attack labeling.

## Findings

All four R1 alerts involve a newly observed time-server address. Each flagged IP
appears in a DNS answer for `2.pool.ntp.org` shortly before the doorbell sends an
NTP client request to it on UDP port 123 and receives an NTP server response.
This is consistent with ordinary clock synchronization and changing pool
addresses. It explains destination novelty without establishing a malicious
event or proving that the service/device was trustworthy.

The three R2 alerts each represent four distinct outbound TCP SYN-without-ACK
5-tuples to destination port 443. They exceed the saved threshold of
3.0170878355055404. Matching SYN/ACK responses are present; the inspected SYNs
are not marked as retransmissions by TShark. These were not four copies of one
identical SYN tuple incorrectly counted by our extractor. TLS traffic is present
in these minutes. Some destinations are directly associated with captured DNS
answers for `es.ring.com`; others have no such same-minute mapping.

The numerical rule fired as implemented. The exchanges are compatible with
ordinary service communication, but this metadata cannot prove their purpose
or harmlessness. No R3 alert fired; all four minutes have low byte totals
relative to the saved volume threshold.

## Per-minute review

All times are UTC in 2017; windows are `[start, start + 60 seconds)`.

| Window start | Rules | Packets | Bytes | TCP starts | New destination and observed exchange |
| --- | --- | ---: | ---: | ---: | --- |
| April 5, 18:03 | R1, R2 | 183 | 44,629 | 4 | `203.213.88.59`: DNS answer for time pool; one NTP request/response pair, 180 captured bytes total |
| April 6, 16:37 | R1 | 15 | 1,270 | 1 | `129.250.35.250`: DNS answer for time pool; one NTP request/response pair, 180 bytes |
| April 7, 17:22 | R1, R2 | 135 | 25,389 | 4 | `203.7.149.150`: DNS answer for time pool; one NTP request/response pair, 180 bytes |
| April 8, 18:54 | R1, R2 | 185 | 46,197 | 4 | `150.101.217.196`: DNS answer for time pool; one NTP request/response pair, 180 bytes |

### April 5, 18:03

- DNS frame 30397 includes `203.213.88.59` in an answer for `2.pool.ntp.org`.
- Frame 30398: doorbell `192.168.1.221:57079` sends to `203.213.88.59:123`,
  decoded as NTP mode 3 (client). Frame 30399 returns mode 4 (server), stratum 2.
- Outbound TCP SYN frames: 30401, 30437, 30471 and 30517.
  The first three go to `52.205.153.193:443` from source ports 64230, 59405,
  and 50259. The fourth goes to `52.6.121.206:443` from port 54722.
- Corresponding SYN/ACK frames: 30402, 30442, 30476 and 30518.
- DNS frame 30516 associates `52.6.121.206` with `es.ring.com`.
  Same-minute DNS does not establish the name of `52.205.153.193`.
- TShark reports 164 TCP packets, 12 UDP packets (10 DNS, 2 NTP), plus seven
  Ethernet packets in other categories. TLS appears in the TCP traffic.

Interpretation: new time-server IP plus a short group of port-443 connections.
The reason for the connection sequence is not documented in activity labels.

### April 6, 16:37

- DNS frame 30871 includes `129.250.35.250` for `2.pool.ntp.org`.
- NTP frames 30872/30873 are a client/server exchange on UDP port 123; server
  stratum 2. Their timestamps are approximately 16:37:59 UTC.
- One outbound TCP SYN, frame 30874, goes from port 64545 to
  `52.5.51.114:443`. Frame 30875 is its SYN/ACK response.
- No R2 alert: one start is below 3.0170878355055404.
- TShark reports four TCP packets, six UDP packets (four DNS, two NTP), and five
  other Ethernet packets. Some activity is near the minute boundary; the review
  does not infer how much of a longer session occurs outside this window.

Interpretation: the R1 alert is explained by destination rotation during a
small time-sync exchange, not a large or widespread network contact burst.

### April 7, 17:22

- DNS frame 31392 includes `203.7.149.150` for `2.pool.ntp.org`.
- NTP frames 31393/31394: mode 3 request and mode 4 response, server stratum 2.
- SYN frames 31396, 31433 and 31468 target `52.5.51.114:443` from source ports
  61352, 59248 and 57539. Frame 31509 targets `52.201.5.235:443` from port 52577.
- Matching SYN/ACK frames: 31397, 31438, 31473 and 31515.
- DNS frame 31508 includes `52.201.5.235` in an `es.ring.com` answer.
- TShark reports 116 TCP packets, 12 UDP packets (10 DNS, 2 NTP), and seven
  other Ethernet packets. TLS appears in the TCP traffic.

Interpretation: the same general pattern as April 5: time synchronization
followed by a small set of port-443 starts. This similarity does not prove an
identical device action or justify assigning an attack/benign label.

### April 8, 18:54

- DNS frame 31915 includes `150.101.217.196` for `2.pool.ntp.org`.
- NTP frames 31916/31917: mode 3 request and mode 4 response, server stratum 1.
- SYN frames 31919, 31956 and 31990 target `52.205.153.193:443` from source
  ports 56576, 58894 and 61473. Frame 32031 targets `52.22.101.123:443` from
  port 51507.
- Matching SYN/ACK frames: 31920, 31960, 31994 and 32037.
- DNS frame 32030 associates `52.22.101.123` with `es.ring.com`.
- TShark reports 166 TCP packets, 12 UDP packets (10 DNS, 2 NTP), and seven
  other Ethernet packets. TLS appears in the TCP traffic.

Interpretation: another time-pool destination change and four distinct
port-443 starts. No payload-based determination of intent was made.

## Decision and remaining work

### Follow-up: complete TCP session tracing

The first review established SYN/SYN-ACK pairs but did not verify the complete
connection lifecycle. The follow-up traced all 12 sessions responsible for R2,
using TShark stream IDs from the original capture and restricting results to
the validation interval `[2017-04-05, 2017-04-09)` UTC.

For every session, the capture shows:

- Client SYN, server SYN/ACK and client ACK completing the TCP handshake.
- TLS ClientHello, ServerHello and subsequent handshake messages, followed by
  TLS application-data records in both directions.
- One FIN from each endpoint, with acknowledgment evidence for both FINs.
- Zero TCP RST packets.

This is evidence of established, short TLS sessions with orderly TCP teardown,
rather than a series of unanswered connection attempts. It does not prove
successful business operations, certificate validation, or harmless content.
Application content and encrypted TLS handshake/alert details were not decrypted.

| UTC minute | Stream | Client port | Server IP, port 443 | Frames | Packets | Duration (seconds) | Retransmission flags | Lost-segment flags |
| --- | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: |
| April 5, 18:03 | 69 | 64230 | 52.205.153.193 | 30401–30441 | 40 | 2.320 | 1 | 1 |
| April 5, 18:03 | 70 | 59405 | 52.205.153.193 | 30437–30475 | 34 | 2.165 | 0 | 0 |
| April 5, 18:03 | 71 | 50259 | 52.205.153.193 | 30471–30515 | 36 | 2.215 | 1 | 1 |
| April 5, 18:03 | 72 | 54722 | 52.6.121.206 | 30517–30570 | 54 | 2.378 | 0 | 0 |
| April 7, 17:22 | 77 | 61352 | 52.5.51.114 | 31396–31437 | 41 | 2.297 | 1 | 1 |
| April 7, 17:22 | 78 | 59248 | 52.5.51.114 | 31433–31472 | 35 | 2.211 | 0 | 0 |
| April 7, 17:22 | 79 | 57539 | 52.5.51.114 | 31468–31514 | 36 | 2.180 | 0 | 0 |
| April 7, 17:22 | 80 | 52577 | 52.201.5.235 | 31509–31565 | 52 | 2.370 | 0 | 0 |
| April 8, 18:54 | 81 | 56576 | 52.205.153.193 | 31919–31959 | 40 | 2.343 | 0 | 0 |
| April 8, 18:54 | 82 | 58894 | 52.205.153.193 | 31956–31995 | 35 | 2.193 | 0 | 0 |
| April 8, 18:54 | 83 | 61473 | 52.205.153.193 | 31990–32036 | 36 | 2.232 | 0 | 0 |
| April 8, 18:54 | 84 | 51507 | 52.22.101.123 | 32031–32090 | 55 | 3.363 | 1 | 0 |

Frame ranges show first/last frames belonging to each stream, not every frame
between those numbers. Streams are interleaved in the source capture.

Retransmission/ordering detail:

- Streams 69, 71 and 77 have a late server FIN marked as retransmission and a
  preceding server ACK marked as a lost-segment indication (frames 30439/30440,
  30513/30514 and 31435/31436). These are TCP analyzer interpretations of sequence
  order, not proof of physical packet loss or attack traffic. The capture contains
  acknowledgment evidence for both endpoints' FINs despite these flags.
- Stream 84 has one data packet marked as a retransmission, frame 32045 (1,460
  TCP payload bytes). It subsequently carries application data and closes with
  FINs acknowledged on both sides.
- These four flags are not additional outbound connection-start attempts.
  No inspected initiating SYN was marked as a retransmission.
- All streams contain TLS record type 21 near teardown in both directions.
  These are encrypted alert records; TShark did not expose plaintext alert level
  or description in the exported fields. Do not claim confirmed `close_notify`
  or confirmed absence of TLS/application errors from those encrypted records.

Actual TCP example, stream 69:

1. Frames 30401/30402/30403 show SYN, SYN/ACK and ACK.
2. Frame 30404 is ClientHello, followed by server handshake messages at 30406–30408.
3. The sequence includes change-cipher/handshake records, then application-data
   records in both directions. Their presence supports TLS session establishment;
   cryptographic verification of Finished messages was not performed.
4. Client FIN is frame 30436; server FIN is frame 30440. Other packets in the
   stream acknowledge the FIN sequence numbers. No reset is present.

The same basic lifecycle occurs in all 12 connections. Three short TLS sessions
to one endpoint followed by another session to a second endpoint repeat across
the three R2 minutes. This strengthens the ordinary service-communication
explanation but cannot establish the device action that initiated them.

New local evidence:

- `outputs/ring_validation/review_tcp_sessions_complete.csv`: per-packet TCP/TLS
  header metadata for the 12 selected streams within validation dates.
- `outputs/ring_validation/review_tcp_session_summary.csv`: stream endpoints,
  timing, handshake checks, FIN/ACK checks and analyzer flag counts. Its
  `ClientApplicationRecords`/`ServerApplicationRecords` columns count packets
  containing an application-data record type, not a reassembled TLS-record total.

An initial TShark command used an unsupported set expression and failed, leaving
an empty preliminary `review_tcp_sessions.csv`. That file is not evidence; use
the `_complete.csv` export. The successful extraction used explicit OR-ed
`tcp.stream == N` filters. No application code was added or changed.

For a reproducible single-stream view, use the original file and this filter:

```text
frame.time_epoch >= 1491350400 && frame.time_epoch < 1491696000 && tcp.stream == 69
```

The same validation bounds were applied to streams 70, 71, 72, 77, 78, 79, 80,
81, 82, 83 and 84. The baseline, thresholds and final-test scoring remain unchanged.

### Configuration decision remains pending

No baseline, destination allowlist, threshold or application code was changed.
Keep the current run as the documented initial result. A new IP from a rotating
time service is a useful known cause of possible destination false alarms;
four port-443 starts show that the current connection threshold can flag modest
service activity. Neither observation alone establishes a measured false-positive
rate because trustworthy minute-level labels are unavailable.

Do not blanket-allow all UDP/123 traffic or raise the connection threshold just
to remove these alerts. Any future service-aware exemption would need explicit
scope, evidence, implementation/tests and review. Captured DNS replies are
supporting evidence, not authentication of a server. Likewise, port 443 and TLS
do not prove an endpoint or session is safe.

The next decision is whether to keep these conservative initial settings or
authorize a justified validation configuration comparison. The review alone
does not freeze the final configuration. Record that decision before final-test
scoring. The 117 final-test windows remain unscored. No ground-truth labels,
confusion matrix, recall, precision or false-positive rate were produced.

## Evidence files and reproducibility

Source: `data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap`, the original
PCAPNG file despite its extension. Frame numbers in this review refer to that
file, not a filtered export.

Source SHA-256:
`5f745c1915530fe62119a5a74f555ba9a3c0cc7d833027d965b4c78accc24852`

Generated local metadata-only evidence (ignored by Git):

- `outputs/ring_validation/review_ntp_and_starts.csv`: IPs, ports, SYN sequence
  numbers, retransmission flags, NTP modes/strata, frame numbers and epoch times.
- `outputs/ring_validation/review_dns.csv`: DNS names and IPv4 answer addresses,
  frame numbers, IP endpoints and epoch times.
- `outputs/ring_validation/review_tcp_flags.csv`: SYN/ACK/reset flags and ports.

No packet bodies, credentials or full payload dumps were exported. Only packets
within the four flagged windows were selected for review; no new live traffic,
active probes, external IP lookups or final-test scoring were used.

The four epoch intervals used in TShark display filters were:

```text
1491415380 <= frame.time_epoch < 1491415440
1491496620 <= frame.time_epoch < 1491496680
1491585720 <= frame.time_epoch < 1491585780
1491677640 <= frame.time_epoch < 1491677700
```

For example, reproduce the April 5 protocol and conversation summary:

```powershell
& 'C:\Program Files\Wireshark\tshark.exe' -r data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap -q -z 'io,phs,frame.time_epoch >= 1491415380 && frame.time_epoch < 1491415440' -z 'conv,ip,frame.time_epoch >= 1491415380 && frame.time_epoch < 1491415440'
```

Equivalent commands were run for all four intervals. Additional `-T fields`
extractions used the union of these intervals, limited to DNS, NTP, outbound
SYN-without-ACK, or TCP SYN/reset packets as appropriate. Results were checked
against the existing feature CSV counts. SHA-256 checks confirmed the baseline
and feature CSV still match their fingerprints in the initial run metadata.
No software tests were rerun for this documentation/evidence-only task.
