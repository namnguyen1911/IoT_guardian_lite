# Packet investigation of the four final-test alerts

Reviewed November 26, 2026 using TShark on the original Ring PCAPNG file
`data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d.pcap`.
This post-test explanation did not change settings, labels, or scoring results.
All dates/times below are UTC in 2017.

## Main findings

The first three minutes contain short TCP/TLS exchanges, time synchronization,
DNS, and local-link traffic. Their four TCP starts are real distinct sessions,
not duplicate SYNs inflating the count. The fourth minute includes a roughly
30-second SIP/RTP media session with H.264 video, explaining the volume increase.
These findings support plausible service/media activity; they do not prove
legitimate intent or establish ground-truth attack/benign labels.

| Minute | Rules | Packets | Bytes | Packet-level explanation |
| --- | --- | ---: | ---: | --- |
| April 10, 16:51 | R1, R2 | 178 | 44,109 | New time-pool IP `129.250.35.250`; four established TLS sessions |
| April 11, 14:34 | R1, R2 | 182 | 44,455 | Same new-to-training time-pool IP; four established TLS sessions |
| April 12, 19:29 | R2 | 181 | 44,287 | Known time-pool IP `203.135.184.123`; four established TLS sessions |
| April 13, 05:06 | R1, R2, R3 | 4,659 | 2,992,675 | New time-pool IP `203.122.222.149`, new media IP `52.76.156.94`, one HTTP and three TLS starts, substantial RTP/video traffic |

## Destination evidence

- April 10: DNS frame 32898 answers `2.pool.ntp.org` with `129.250.35.250` among
  the addresses. Frames 32899/32901 are an NTP client request and server response.
- April 11: DNS frame 33346 contains the same address for `2.pool.ntp.org`.
  Frames 33347/33349 are the NTP request/response pair.
- April 12: DNS frames 33916/33917 return `203.135.184.123` among the pool
  answers. NTP frames 33918/33919 follow. This IP is already in the training
  known set, explaining why similar activity did not trigger R1 that day.
- April 13: DNS frames 38788/38789 include `203.122.222.149` for the time pool,
  followed by NTP request/response frames 38790/38791.
- Each NTP pair is two captured 90-byte packets, 180 bytes total, with client
  mode 3 and server mode 4. Captured DNS supports a time-service interpretation;
  it does not authenticate the server or verify correct time.
- `52.76.156.94` is directly associated with SIP signaling and RTP/RTCP in the
  April 13 minute. A same-minute DNS name for that IP was not established.
  Do not invent ownership or a hostname from its address alone.

`129.250.35.250` was investigated during validation, but remained absent from
the original training set. No automatic learning occurred, so R1 correctly
continued to flag it under the frozen novelty policy.

## TCP session lifecycle investigation

All 16 initiating SYNs behind the four R2 alerts were traced within the final
test dates. Every session shows SYN, SYN/ACK and the client's ACK, two endpoint
FINs with acknowledgment evidence, and no TCP RST. Of these sessions, 15 use
port 443 and carry TLS application-data record types in both directions.
The remaining session uses port 80 and contains HTTP POST and status 200;
request contents and credentials were not exported.

| Minute | TShark streams | Destinations | Duration range, seconds |
| --- | --- | --- | --- |
| April 10, 16:51 | 89–92 | Three sessions to `52.73.28.8:443`; one to `52.0.140.23:443` | 2.208–2.372 |
| April 11, 14:34 | 93–96 | Three to `52.5.51.114:443`; one to `52.22.101.123:443` | 2.191–2.410 |
| April 12, 19:29 | 97–100 | Three to `52.205.153.193:443`; one to `52.201.5.235:443` | 2.189–2.621 |
| April 13, 05:06 | 101–104 | One to `52.5.51.114:80`; three to `52.5.51.114:443` | 0.884–2.300 |

DNS responses for `es.ring.com` include the fourth port-443 destinations on
April 10, 11 and 12 (frames 33012, 33461/33466 and 34034 respectively). This
does not authenticate those endpoints or assign that domain to every server.

TShark marks five packets across these TCP sessions as retransmissions and six
as lost-segment indications. None of the 16 initiating SYNs is duplicated into
extra connection counts; distinct source ports/5-tuples establish the four
starts per minute. Some flags occur around teardown and sequence ordering.
They are analyzer observations, not proof of physical loss, attack, or persistent
connection failure. All sessions still have the handshake/data/FIN evidence
described above.

TLS record presence does not establish decrypted operations, successful
certificate validation, application success, or safety. HTTP status 200 is a
protocol-level response, not proof that an intended business operation succeeded.
Full-session counts can include adjacent minutes within the test period;
do not sum them as if they were the original one-minute totals.

## April 13 media/volume alert in detail

The frozen threshold is 1,769,637.844871858 captured bytes per active minute.
The observed 2,992,675 bytes exceed it. TShark reports:

- 4,526 UDP packets; 4,453 identified as RTP, including 2,063 identified as
  carrying H.264. These categories overlap and must not be added together.
- 54 RTCP packets and seven SIP packets.
- 118 TCP packets, including TLS and the HTTP exchange.
- Eight DNS packets, two NTP packets, and six ICMP packets.

SIP sequence with `52.76.156.94`:

1. Frame 34254, approximately 05:06:20.385: doorbell sends INVITE.
2. Frames 34255/34256/34257: server responses 100, 183 and 200.
3. Frame 34258: doorbell sends ACK.
4. RTP/H.264 and RTCP traffic follows in the same minute.
5. Frame 38770, approximately 05:06:50.401: remote endpoint sends BYE.
6. Frame 38771: doorbell returns status 200.

TShark's IP conversation summary attributes 4,522 packets over approximately
30.05 seconds to this endpoint pair, overwhelmingly dominating the minute.
Of the direct UDP exchanges counted from exported outer-address fields, 4,516
packets total 2,963,424 captured bytes (3,273 doorbell outbound; 1,243 inbound).
The additional six packets are ICMP messages containing quoted inner IP headers;
TShark's conversation accounting includes them, so simple string matching on
multi-occurrence IP fields can otherwise produce a six-packet discrepancy.

Those six ICMP messages are destination-unreachable/port-unreachable (type 3,
code 3), frames 38774–38779, from the media endpoint to the doorbell immediately
after BYE/200, around 05:06:50.426–50.438. This is consistent with late datagrams
reaching a closed port after session termination, but the precise cause was not
independently established. Therefore do not describe the entire minute as having
no network error indications even though its TCP sessions had no resets.

The combination of SIP setup, media packets and teardown supports a short
media-session explanation for the volume alert and novel media endpoint. It
does not identify whether a user pressed the bell, opened live video, or caused
an automatic upload. No event annotations establish the triggering activity.
No video or audio was reconstructed or viewed.

## Evidence, checks and decisions

New local evidence, ignored by Git:

- `outputs/ring_final_test/packet_review.csv`: fields from the four exact windows,
  including frame/time/length, addresses/ports, DNS, NTP, SIP and TCP identifiers.
- `outputs/ring_final_test/tcp_session_review.csv`: TCP/TLS header fields for the
  16 sessions, bounded to final-test dates.
- `outputs/ring_final_test/tcp_session_summary.csv`: handshake, FIN acknowledgment,
  reset, timing and analyzer-flag counts. `ClientApp`/`ServerApp` count packets
  containing TLS application-data types, not a reassembled TLS-record count.
- `outputs/ring_final_test/media_teardown_icmp.csv`: the six ICMP outer-header
  observations, with inner quoted IP fields deliberately excluded.

Protocol/conversation summaries were obtained with `tshark -q -z io,phs,FILTER
-z conv,ip,FILTER`. Epoch filter starts for the four 60-second windows are
1491843060, 1491921240, 1492025340 and 1492059960. Use inclusive start and
exclusive `start + 60`. TCP follow-up used streams 89–104 and epoch bounds
1491696000 inclusive through 1492128000 exclusive. Frame numbers refer to the
original capture. No external lookups, active probes or new live capture occurred.

Checks confirmed the frozen configuration, baseline and original final-score
artifacts still match the recorded SHA-256 hashes. No application code,
thresholds, destination sets, allowlists or scoring outputs were changed.
No software tests were rerun for this metadata/documentation-only task.

The result remains eight alerts across four minutes, not confirmed attacks or
measured false positives. No independent labels or accuracy metrics were
created. This investigation is post-test explanation, not threshold tuning.
Any future rule changes based on these findings require a new independent
held-out evaluation rather than calling this same test period untouched again.
