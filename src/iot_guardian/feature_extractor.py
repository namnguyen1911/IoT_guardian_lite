"""Per-device active-window metadata; no payload export or anomaly decisions."""

from collections import Counter
import csv
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import re

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from .snmp import is_snmp_response

from .pcap_reader import CaptureError, _utc, iter_capture_records


COLUMNS = [
    "capture_id", "device_id", "window_start_utc", "window_seconds",
    "packet_count", "byte_count", "packet_size_mean", "packet_size_std",
    "packet_size_max", "unique_destination_ip_count", "destination_ips_json",
    "protocol_counts_json", "destination_ports_json", "new_connection_count",
    "interpacket_mean_ms", "data_source_type", "inbound_syn_count", "arp_sender_claims_json", "inbound_udp_count",
    "inbound_icmp_echo_request_count", "outbound_icmp_echo_reply_count", "icmp_type_counts_json", "outbound_snmp_response_count",
]


def normalize_device_mac(value):
    value = value.lower()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value):
        raise CaptureError("Device MAC must use six colon-separated hex pairs.")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise CaptureError("Device MAC must be a nonzero unicast endpoint address.")
    return value


@dataclass
class Window:
    count: int = 0
    size_sum: int = 0
    size_mean: float = 0.0
    size_m2: float = 0.0
    size_max: int = 0
    first_ns: int | None = None
    last_ns: int | None = None
    destinations: set = field(default_factory=set)
    protocols: Counter = field(default_factory=Counter)
    ports: Counter = field(default_factory=Counter)
    connections: set = field(default_factory=set)
    inbound_syn_count: int = 0
    outbound_snmp_response_count: int = 0
    inbound_udp_count: int = 0
    inbound_icmp_echo_request_count: int = 0
    outbound_icmp_echo_reply_count: int = 0
    icmp_types: Counter = field(default_factory=Counter)
    arp_claims: Counter = field(default_factory=Counter)

    def add(self, timestamp, size):
        self.count += 1
        self.size_sum += size
        delta = size - self.size_mean
        self.size_mean += delta / self.count
        self.size_m2 += delta * (size - self.size_mean)
        self.size_max = max(self.size_max, size)
        self.first_ns = timestamp if self.first_ns is None else min(self.first_ns, timestamp)
        self.last_ns = timestamp if self.last_ns is None else max(self.last_ns, timestamp)

    def row(self, capture_id, device_id, start, seconds, source_type):
        return {
            "capture_id": capture_id, "device_id": device_id,
            "window_start_utc": _utc(start), "window_seconds": seconds,
            "packet_count": self.count, "byte_count": self.size_sum,
            "packet_size_mean": self.size_mean,
            "packet_size_std": math.sqrt(max(0.0, self.size_m2 / self.count)),
            "packet_size_max": self.size_max,
            "unique_destination_ip_count": len(self.destinations),
            "destination_ips_json": json.dumps(sorted(self.destinations)),
            "protocol_counts_json": json.dumps(dict(sorted(self.protocols.items())), sort_keys=True),
            "destination_ports_json": json.dumps(dict(sorted(self.ports.items())), sort_keys=True),
            "new_connection_count": len(self.connections),
            "inbound_syn_count": self.inbound_syn_count,
            "inbound_udp_count": self.inbound_udp_count,
            "outbound_snmp_response_count": self.outbound_snmp_response_count,
            "inbound_icmp_echo_request_count": self.inbound_icmp_echo_request_count,
            "outbound_icmp_echo_reply_count": self.outbound_icmp_echo_reply_count,
            "icmp_type_counts_json": json.dumps(dict(sorted(self.icmp_types.items())), sort_keys=True),
            "arp_sender_claims_json": json.dumps([
                {"ip": ip, "mac": mac, "count": count}
                for (ip, mac), count in sorted(self.arp_claims.items())
            ], sort_keys=True),
            "interpacket_mean_ms": None if self.count < 2 else (self.last_ns - self.first_ns) / (self.count - 1) / 1_000_000,
            "data_source_type": source_type,
        }


def extract_features(path, *, device_mac, capture_id, window_seconds=60, data_source_type="real"):
    """Return rows and diagnostics for an explicitly verified single device.

    Reads packets incrementally, retaining window aggregates and distinct sets.
    Missing windows are omitted; timestamps may arrive out of order.
    """
    device_mac = normalize_device_mac(device_mac)
    if window_seconds not in (60, 300):
        raise CaptureError("Window size must be 60 or 300 seconds.")
    if not capture_id or not capture_id.strip():
        raise CaptureError("A nonempty capture/session ID is required.")
    if data_source_type not in ("real", "synthetic"):
        raise CaptureError("Data source type must be real or synthetic.")
    width = window_seconds * 1_000_000_000
    windows = {}
    seen = matched = unparseable = truncated = 0
    for timestamp, raw, original in iter_capture_records(path):
        seen += 1
        if len(raw) < 14:
            unparseable += 1
            continue
        try:
            packet = Ether(raw)
        except Exception:
            unparseable += 1
            continue
        outbound = packet.src == device_mac
        inbound = packet.dst == device_mac
        if not (outbound or inbound):
            continue
        matched += 1
        truncated += len(raw) < original
        start = timestamp // width * width
        window = windows.setdefault(start, Window())
        window.add(timestamp, len(raw))
        network = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if network is None:
            protocol = "ARP" if ARP in packet else "OTHER_ETHERNET"
            transport = None
        else:
            # Use this IP layer's transport, rather than an inner tunneled packet.
            transport = network.payload
            if isinstance(transport, TCP):
                protocol = "TCP"
            elif isinstance(transport, UDP):
                protocol = "UDP"
            elif isinstance(transport, ICMP):
                protocol = "ICMP"
            else:
                protocol = "OTHER_IP"
            if outbound:
                window.destinations.add(network.dst)
        window.protocols[protocol] += 1
        if protocol == "ICMP":
            if inbound:
                window.icmp_types[f"in:{transport.type}/{transport.code}"] += 1
                if (transport.type, transport.code) == (8, 0):
                    window.inbound_icmp_echo_request_count += 1
            if outbound:
                window.icmp_types[f"out:{transport.type}/{transport.code}"] += 1
                if (transport.type, transport.code) == (0, 0):
                    window.outbound_icmp_echo_reply_count += 1
        if outbound and protocol == "UDP" and is_snmp_response(network, transport):
            window.outbound_snmp_response_count += 1
        if inbound and protocol == "UDP":
            window.inbound_udp_count += 1
        if protocol == "ARP":
            arp = packet[ARP]
            if (arp.hwtype, arp.ptype, arp.hwlen, arp.plen) == (1, 0x0800, 6, 4) and arp.op in (1, 2):
                window.arp_claims[(arp.psrc, arp.hwsrc.lower())] += 1
        if inbound and protocol == "TCP" and int(transport.flags) & 0x02 and not int(transport.flags) & 0x10:
            window.inbound_syn_count += 1
        if outbound and protocol in ("TCP", "UDP"):
            window.ports[str(transport.dport)] += 1
            if protocol == "TCP" and int(transport.flags) & 0x02 and not int(transport.flags) & 0x10:
                window.connections.add((network.src, network.dst, "TCP", int(transport.sport), int(transport.dport)))
    if not matched:
        raise CaptureError("No packets match the selected device MAC; no features were written.")
    rows = [windows[start].row(capture_id, device_mac, start, window_seconds, data_source_type) for start in sorted(windows)]
    summary = {
        "capture_id": capture_id, "device_id": device_mac,
        "window_seconds": window_seconds, "window_count": len(rows),
        "input_packet_count": seen, "attributed_packet_count": matched,
        "unmatched_packet_count": seen - matched - unparseable,
        "unparseable_ethernet_packet_count": unparseable,
        "attributed_snapshot_truncated_packet_count": truncated,
        "data_source_type": data_source_type,
        "warnings": [
            "Only active UTC-aligned windows are exported; absent windows are not assumed to be zero.",
            "Device MAC is owner-supplied; this command does not verify device ownership or resolve ambiguous identity.",
            "Connection counts include outbound TCP SYN without ACK, deduplicated by 5-tuple per window; UDP is excluded.",
            "Inbound SYN counts include every incoming TCP SYN without ACK, including repeated requests.",
            "First and last windows may be partial; window_seconds is the bin width, not verified recording coverage.",
        ],
    }
    return rows, summary


def export_features(path, rows):
    """Create a CSV after extraction succeeds; refuse to overwrite existing work."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=COLUMNS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    except OSError as exc:
        raise CaptureError(f"Cannot write features '{path}': {exc.strerror or exc}") from exc
