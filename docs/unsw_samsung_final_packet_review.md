# Samsung final-test packet review

Reviewed November 28, 2026. This investigates the frozen test outcomes without
changing the detector, baseline, allowlist, labels, or original predictions.

## Main finding

The high flagged-minute rate does not establish equally strong attack recognition.
Every flagged attack-period minute also contains a new destination that appears
in captured DNS answers for `xmpp.samsungsmartcam.com`. This provides a plausible
ordinary-service explanation for a substantial part of R1's coverage.
In contrast, all 22 missed ARP-spoofing minutes contain observable false router
claims which none of the current rules directly checks.

There is also real attack-related signal: a sampled stronger SYN flood exceeds
the byte threshold, and sampled reflection/SNMP traffic produces outbound replies
to external addresses absent from the baseline. These observations must be
distinguished from coincident messaging-service traffic.

## Scope and method

Read all six Samsung-only classic working captures, encompassing 742,576 packets
and 7,298 active minutes. Recomputed packet and captured-byte counts match every
feature row. Detailed flow/ARP examples were retained for 12 selected minutes,
covering each of the seven annotation families, three missed ARP examples, a
stronger SYN example, and the sole R2 alert. All 22 missed minutes were separately
checked for false router claims. Captured DNS responses and first-observed
external destinations provide context outside scored attack periods.

The lightweight review parses Ethernet, ordinary IPv4 and initial transport
headers; it does not perform TCP stream reconstruction, decrypt TLS, reconstruct
fragments, or independently validate every dataset attack name. UDP/IP source
addresses can be spoofed and do not establish physical sender identity.

## R1: ordinary service addresses contribute to every flagged minute

Captured DNS answers name `xmpp.samsungsmartcam.com` and list addresses including
`52.53.39.201`, `52.9.80.169`, and later `52.8.185.25`.

- June 1 03:22:29 UTC: a DNS answer already lists `52.53.39.201`.
- June 1 04:14:12 UTC: the camera first sends observed traffic to that address
  on TCP port 5222 in this file; a same-second DNS answer lists it first.
- The first annotated Samsung attack begins at 06:42:14 UTC, over two hours later.
- Representative scored minutes contain short TCP exchanges with these addresses
  on port 5222 and payload prefixes consistent with TLS application-data records.
  For example, June 1 13:50 has four outbound and two inbound TCP packets on the
  existing `192.168.1.248:50535 ↔ 52.9.80.169:5222` flow.

Across all 438 R1 alert minutes, a retrospective comparison with captured DNS
answers gives:

| Novel destination evidence | Minutes |
|---|---:|
| Only addresses listed for xmpp.samsungsmartcam.com | 239 |
| Those addresses plus other new external destinations | 199 |
| No address listed for that name | 0 |

This grouping uses DNS answers anywhere in the inspected recordings, including
later answers. It is an attribution aid, not a prospective allowlist or proof
that an address was authenticated, harmless, or unrelated to the attack. Some
reconnections may themselves be consequences of an attack. Nonetheless, 438/460
flagged minutes cannot be interpreted as 438 minutes of independently confirmed
attack-specific detection. Encrypted application contents remain unknown.

## Why ARP spoofing was missed

In the normal May 31 recording, all 1,067 observed ARP sender claims for router
IP `192.168.1.1` use MAC `14:cc:20:51:33:ea`.

During missed attack minutes, Ethernet sender `2c:27:d7:3b:e1:05` sends ARP
replies to the camera claiming that router IP belongs to its different MAC.
The ARP target-IP field is the camera's `192.168.1.248`; the target-hardware
field in these repeated packets is `14:cc:20:51:33:ea`, while Ethernet delivery
is to camera MAC `00:16:6c:ab:6b:88`. This unusual field combination is retained
in the evidence rather than normalized away.

| Missed minute, June 1 UTC | False router claims | All captured bytes | Outbound SYN starts |
|---|---:|---:|---:|
| 06:45 | 54 | 18,693 | 0 |
| 07:13 | 297 | 34,264 | 0 |
| 07:40 | 535 | 43,042 | 0 |

All 22 missed minutes contain these false claims: 6,704 packets in total.
Their total bytes range from 14,136 to 62,113, below the frozen 139,686.8002-byte
threshold, and every minute has zero outbound SYN starts. Their outbound
destinations do not trigger R1. ARP packets carry no IP-layer destination for
R1 to compare, and R2 is a TCP-start rule. Thus the current feature/rule design
has a clear blind spot for this identity-mapping manipulation.

For contrast, 06:43 is flagged by R1 and contains 55 false router claims, but its
novel external destination is `52.53.39.201` on the messaging-service flow. This
is not evidence that R1 recognized the forged router mapping. Packet observations
establish forged claims, not whether the camera installed them in its ARP cache
or whether an attacker successfully intercepted a particular application session.

## SYN attacks: direction matters, volume can help

June 1 13:50 UTC, within the low-rate TcpSynDevice period:

- 57 inbound SYN-without-ACK packets observed in the minute.
- The dominant attack-like flow is `192.168.1.205:5222 → camera:49152`:
  114 inbound TCP packets, including resets, and 57 reverse SYN/ACK replies.
- Zero outbound SYN starts and only 21,914 bytes: R2/R3 do not trigger.
- R1 triggers on the coincident `52.9.80.169:5222` messaging-service destination.

June 1 14:44 UTC, within the stronger TcpSynDevice period:

- 1,009 inbound SYN-without-ACK packets, zero outbound starts.
- 195,561 bytes, which exceeds the volume threshold: both R1 and R3 trigger.
- The dominant flow again uses attacker-side `192.168.1.205:5222` and camera
  port 49152. The reverse flow contains 1,007 SYN/ACK packets.

These are raw inbound packet counts, not unique successful connection counts.
Camera SYN/ACK replies are deliberately excluded from R2. An incoming-request
feature would measure the attack signal more directly than the current outbound
start count, but no such change was made during this review.

## Other representative attack families

| Minute UTC | Annotation family | Packet observations | Existing alert interpretation |
|---|---|---|---|
| June 1 18:12 | TCP SYN reflection | 57 inbound SYN packets; outgoing TCP traffic includes external 149.171.36.232 | R1 includes a potential reflection destination and the messaging-service address; R2/R3 remain below threshold |
| June 2 10:27 | PingOfDeath | 57 ICMP echo requests from 192.168.1.205 and 57 replies; total 17,514 bytes | R1 flags the messaging-service address; this sample does not independently prove malformed/oversized-packet mechanics |
| June 2 12:43 | UDP to device | 57 inbound UDP packets from 149.171.36.239:53 to camera port 1900, four-byte payload examples; total 13,977 bytes | R1 flags the messaging-service address; no direct inbound-UDP rule exists |
| June 2 15:58 | SNMP | 58 UDP requests from 149.171.36.232:5000 to camera:161; 58 replies in reverse; sample request/reply payloads 36/321 bytes | R1 includes 149.171.36.232 as well as messaging service; outbound replies provide a plausible attack-related novelty signal |
| June 2 17:51 | Smurf | 57 echo requests from 192.168.1.175 and 57 replies; total 17,522 bytes | R1 flags the messaging-service address; local ICMP exchange alone is not directly checked |

Labels are supplied by the dataset. These observations support the presence of
the corresponding traffic patterns but do not fully establish source identity,
reflection victim status, broadcast amplification, or exploit success.

## The sole R2 alert

June 1 07:19 UTC has seven distinct outgoing TCP SYN starts. Five go to router
`192.168.1.1:5000` using different camera source ports; one goes to
`52.8.182.50:5222`; one to `52.193.75.111:443`.
Captured DNS answers name the latter two in `xmpp.samsungsmartcam.com` and
`media.samsungsmartcam.com`, respectively. The same minute includes DNS/NTP and
TLS-like traffic. It overlaps only the final four seconds of the annotated ARP
period ending 07:19:04, so it is a partial attack-boundary minute.

This looks consistent with connection setup/recovery activity, not evidence of
the camera launching a SYN flood. A causal relationship to the ARP attack remains
unproven. Port 5000 alone is insufficient to identify the router service.

## Evidence, integrity, and next work

Local generated evidence is under `outputs/samsung_final_test/packet_review/`:

- `representative_minutes.json`: 12 minute summaries, flows, ARP fields, and examples.
- `all_minute_packet_counters.json`: all-minute packet/byte and direction counters.
- `dns_responses.json` and `first_external_destinations.json`: service/timing context.
- `attribution_summary.json`: R1 destination categories and missed-ARP counts.
- `review_checks.json`: integrity results and evidence hashes.

The principal review recipe is `outputs/review_samsung_final_packets.py`.
Supplementary checks compare missed router claims and classify R1 destinations.
Frozen input/source hashes, the baseline, and original final-result artifact
hashes were rechecked and remain unchanged. No final test was retrained or tuned.

Recommended next task: agree on a revised detector design that measures inbound
attack traffic and ARP identity changes, and handles DNS-driven service novelty
more carefully. Keep this run as evidence of the original detector's behavior.
Any revised rules need a fresh held-out evaluation; reusing these inspected final
outcomes would be development evaluation rather than an independent final test.
