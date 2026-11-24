"""Strict, streaming classic-PCAP inspection; never exports payloads."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import struct

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether


class CaptureError(ValueError):
    """An input capture cannot be inspected reliably."""


MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def _utc(timestamp_ns):
    if timestamp_ns is None:
        return None
    seconds, nanos = divmod(timestamp_ns, 1_000_000_000)
    value = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return value.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def _sample(values, value):
    """Keep the five lexically smallest distinct examples, bounded in memory."""
    if value:
        values.add(str(value))
        if len(values) > 5:
            values.remove(max(values))


def iter_capture_records(path):
    """Yield (timestamp_ns, captured_bytes, original_length) with strict framing."""
    path = Path(path)
    try:
        with path.open("rb") as capture:
            header = capture.read(24)
            if header[:4] == b"\x0a\x0d\x0d\x0a":
                raise CaptureError("PCAPNG is not supported yet; export as classic PCAP in Wireshark.")
            if len(header) != 24 or header[:4] not in MAGIC:
                raise CaptureError("Not a valid classic PCAP: missing or invalid global header.")
            endian, resolution = MAGIC[header[:4]]
            major, minor, _, _, snaplen, network = struct.unpack(endian + "HHiIII", header[4:])
            if (major, minor) != (2, 4) or snaplen == 0:
                raise CaptureError("Unsupported PCAP version or invalid snapshot length.")
            if network & 0xFFFF != 1:
                raise CaptureError(f"Unsupported link-layer type {network & 0xFFFF}; this milestone supports Ethernet (1).")
            file_size = path.stat().st_size
            count = 0
            while True:
                record = capture.read(16)
                if not record:
                    break
                count += 1
                if len(record) != 16:
                    raise CaptureError(f"Truncated packet header at packet {count}.")
                seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
                if fraction >= resolution or captured > snaplen or captured > original:
                    raise CaptureError(f"Invalid timestamp or packet lengths at packet {count}.")
                if captured > file_size - capture.tell():
                    raise CaptureError(f"Truncated packet data at packet {count}.")
                raw = capture.read(captured)
                if len(raw) != captured:
                    raise CaptureError(f"Truncated packet data at packet {count}.")
                timestamp = seconds * 1_000_000_000 + fraction * (1_000_000_000 // resolution)
                yield timestamp, raw, original
    except OSError as exc:
        raise CaptureError(f"Cannot read capture '{path}': {exc.strerror or exc}") from exc


def inspect_capture(path):
    """Inspect classic Ethernet PCAP with bounded memory and UTC timestamps.

    Protocol counts are mutually exclusive transport categories, not deep
    application protocol identification. MAC examples do not establish identity.
    """
    path = Path(path)
    count = 0
    first = last = None
    missing_mac = non_ip = malformed = truncated = 0
    protocols = Counter()
    samples = {key: set() for key in ("source_macs", "destination_macs", "source_ips", "destination_ips")}
    for timestamp, raw, original in iter_capture_records(path):
        first = timestamp if first is None else min(first, timestamp)
        last = timestamp if last is None else max(last, timestamp)
        count += 1
        truncated += len(raw) < original
        if len(raw) < 14:
            missing_mac += 1
            malformed += 1
            protocols["MALFORMED"] += 1
            continue
        try:
            packet = Ether(raw)
        except Exception:
            malformed += 1
            protocols["MALFORMED"] += 1
            continue
        _sample(samples["source_macs"], packet.src)
        _sample(samples["destination_macs"], packet.dst)
        if IP in packet or IPv6 in packet:
            network_packet = packet[IP] if IP in packet else packet[IPv6]
            _sample(samples["source_ips"], network_packet.src)
            _sample(samples["destination_ips"], network_packet.dst)
            if TCP in packet:
                protocol = "TCP"
            elif UDP in packet:
                protocol = "UDP"
            elif ICMP in packet:
                protocol = "ICMP"
            else:
                protocol = "OTHER_IP"
        else:
            non_ip += 1
            protocol = "ARP" if ARP in packet else "OTHER_ETHERNET"
        protocols[protocol] += 1

    warnings = [
        "Observed MAC addresses are examples, not verified IoT device identities; confirm capture context and device mapping.",
        "The first/last timestamp span does not establish continuous recording or zero activity between packets.",
    ]
    if not count:
        warnings.append("Capture contains no packets.")
    if missing_mac:
        warnings.append(f"{missing_mac} packets lack a complete Ethernet header; endpoint identity is unavailable for them.")
    if truncated:
        warnings.append(f"{truncated} packets were captured shorter than their original length.")
    return {
        "capture_path": str(path),
        "format": "pcap",
        "packet_count": count,
        "first_timestamp_utc": _utc(first),
        "last_timestamp_utc": _utc(last),
        "duration_seconds": None if first is None else (last - first) / 1_000_000_000,
        "link_layer_types": [{"id": 1, "name": "Ethernet"}],
        "examples": {key: sorted(values) for key, values in samples.items()},
        "protocol_counts": dict(sorted(protocols.items())),
        "packets_without_mac": missing_mac,
        "non_ip_packets": non_ip,
        "malformed_ethernet_packets": malformed,
        "truncated_packets": truncated,
        "warnings": warnings,
    }
