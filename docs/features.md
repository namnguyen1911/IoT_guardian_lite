# Feature extraction definitions

## Scope and identity

The `extract` command reads classic Ethernet PCAP through the same strict record
reader as `inspect`. It requires one owner-verified endpoint MAC. Packets match
when that MAC is the Ethernet sender or receiver; a packet is counted once even
if both endpoints match. MAC input is normalized to lowercase; malformed,
all-zero, multicast, and broadcast identifiers are rejected. A gateway's unicast
MAC cannot be automatically distinguished from an endpoint; capture context must
justify the supplied identifier.

Packets belonging to other MACs are excluded. Short/unparseable Ethernet headers
cannot establish identity and are skipped with diagnostic counts in the terminal
summary. No matching packets is an error. No device identity is inferred from IP.

## Windowing

- Rows are keyed by `(capture_id, device_id, window_start_utc, window_seconds)`.
- Windows have width 60 seconds (default) or 300 seconds, aligned to Unix epoch
  UTC boundaries: `floor(timestamp / width) * width`.
- Each interval is `[start, end)`: a packet exactly at the end starts a new row.
- Only windows with at least one attributed packet are emitted. Missing windows
  are not filled with zeros because capture coverage is not independently known.
- The first/last window may have incomplete coverage. The width is not evidence
  that recording was continuous or complete for that window.
- Timestamps are processed as integer nanoseconds. Input may be out of order;
  output is sorted by window start. UTC timestamps use ISO 8601 with `Z`.

## CSV columns

| Column | Definition |
| --- | --- |
| `capture_id` | Explicit original capture/session ID. Use the same ID for original and converted copies. |
| `device_id` | Owner-verified endpoint MAC, normalized to lowercase. |
| `window_start_utc` | Inclusive UTC window boundary. |
| `window_seconds` | Bin width, 60 or 300 seconds. |
| `packet_count` | Attributed Ethernet packets, inbound and outbound, including non-IP packets. |
| `byte_count` | Sum of captured packet byte lengths, including observed Ethernet headers. Excludes PCAP file/record headers; does not estimate bytes absent due to snapshot truncation. |
| `packet_size_mean` | Mean captured byte length, both directions. |
| `packet_size_std` | Population standard deviation (`ddof=0`), computed with Welford's algorithm; zero for one packet. |
| `packet_size_max` | Maximum captured packet length in bytes. |
| `unique_destination_ip_count` | Size of the outbound destination-IP set. |
| `destination_ips_json` | Sorted JSON list of outbound IPv4/IPv6 destinations. Includes local and group destinations; later detection must apply its own exclusions. |
| `protocol_counts_json` | JSON object of mutually exclusive categories: TCP, UDP, ICMP, OTHER_IP, ARP, OTHER_ETHERNET. Both directions. |
| `destination_ports_json` | JSON object mapping destination-port strings to outbound TCP/UDP packet counts. TCP and UDP counts sharing a port number are combined. |
| `new_connection_count` | Unique outbound TCP SYN-without-ACK 5-tuples per window. UDP excluded. |
| `inbound_syn_count` | Every inbound TCP SYN-without-ACK packet whose Ethernet destination is the selected device. Repeats count separately; SYN/ACK, ACK-only packets and UDP are excluded. |
| `arp_sender_claims_json` | Sorted list of `{ip, mac, count}` ARP sender claims from conventional Ethernet/IPv4 requests and replies. Repeats count separately; target-IP references do not imply ownership. |
| `inbound_udp_count` | Every decoded outer UDP packet addressed to the selected device's Ethernet MAC, including repeats. Outgoing UDP and unrelated-device packets are excluded. |
| `inbound_icmp_echo_request_count` | Incoming IPv4 ICMP type 8/code 0 packets, including repeats. Other ICMP types/codes, outgoing requests and ICMPv6 are excluded. |
| `outbound_icmp_echo_reply_count` | Outgoing IPv4 ICMP type 0/code 0 echo-reply packets. Context only; not R7's trigger. |
| `icmp_type_counts_json` | Directional IPv4 ICMP type/code counts such as `in:8/0` or `out:0/0`, for context and review. |
| `interpacket_mean_ms` | Mean gap between chronological attributed packets within this window, in milliseconds. CSV blank (null) for one packet. |
| `data_source_type` | Explicit real/synthetic marker, supplied by the caller; default real. Not a normal/attack label. |

Interpacket mean equals `(latest_time - earliest_time) / (packet_count - 1)`;
this is the mean of sorted consecutive gaps, without storing all packet times.
No gap is computed across window boundaries. Duplicate timestamps yield zero
gaps. Set/list keys are emitted deterministically; addresses are sorted as text.

Connection 5-tuples are `(source IP, destination IP, TCP, source port,
destination port)`. Repeated SYNs with the same tuple within a window count once.
The same tuple in another window counts again; retransmissions spanning a window
boundary can therefore count twice. Tuple reuse within a window can undercount
distinct connections. Capture starting mid-flow misses earlier starts. SYN/ACK,
ordinary TCP packets, and UDP packets do not count as connection starts.

Protocol and port extraction examines the chosen outer IPv4/IPv6 layer's direct
transport payload. IPv6 extension headers, fragments without decoded transport,
or other unrecognized IP payloads fall into OTHER_IP; they do not invent ports
or TCP starts. ICMP here means IPv4 ICMP, not ICMPv6. Deep malformed-protocol
validation is not implemented. Destination IPs are still recorded when present.

## Outputs, memory, and errors

Packet reads are incremental. Memory retains one aggregate per active window,
including distinct destinations and SYN tuples; it can grow with the number of
windows and distinct values, rather than retaining every packet or payload.
The returned row collection also grows with active windows.

The CSV is opened only after successful extraction, so corrupt input does not
produce a partial extraction table. Parent output directories are created as
needed. Existing output files are preserved with an error. Disk/write failures
can still leave a partial CSV; such an error must not be treated as a successful
export. Terminal output reports row and packet counts, skipped records, snapshot
truncation, and caveats. No payload contents are exported.

## Validation performed

Synthetic tests cover hand-calculated counts, bytes, mean/population standard
deviation, destinations and ports by direction, TCP SYN deduplication, SYN/ACK
exclusion, UTC boundaries, missing windows, 300-second aggregation, out-of-order
input, single-packet timing, IPv6, ARP, invalid/group MACs, unmatched/short
headers, corrupt capture failure, CSV round trips, existing output preservation,
and deterministic output.

The full suite passed 21 tests. Real export command:

```powershell
python -m iot_guardian.cli extract --pcap data/raw/UNSW-IoTraffic/pcaps/RingDoorBell_884aea31669d_classic.pcap --device-mac 88:4a:ea:31:66:9d --capture-id unsw-ring-original --window 60 --out data/processed/ring_60s.csv
python -m pytest -q
```

Result: 495 active windows; 39,107 packets; 22,921,583 captured bytes; no
unmatched or unparseable Ethernet packets and no snapshot-truncated packets.
Independent TShark extraction of `frame.time_epoch` and `frame.len` from the
original PCAPNG was grouped into UTC minutes. All 495 per-window packet and byte
totals matched the CSV. Other feature values were checked against synthetic
fixtures, not independently validated across the entire real capture.

Largest byte-volume window: `2017-03-24T06:46:00Z`, with 9,541 packets,
7,219,702 bytes, one unique outbound TCP start, and two outbound destination IPs.
No baseline, attack labels, or anomaly decisions were generated.

R8 adds `outbound_snmp_response_count`: complete decoded plain SNMPv1/v2c UDP responses sent by the device, including local destinations and nonstandard ports. Requests and traps are excluded. See [SNMP response scope](snmp_responses.md).
