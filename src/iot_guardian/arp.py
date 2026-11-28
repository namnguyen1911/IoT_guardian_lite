"""Explicit trusted ARP mappings and validated per-window sender claims."""

import ipaddress
import json
import re

from .pcap_reader import CaptureError


def _mac(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise CaptureError("ARP MAC must contain six colon-separated hexadecimal bytes.")
    return value.lower()


def trusted_mappings(mapping):
    """Validate explicitly supplied IPv4/unicast-MAC expectations."""
    if not isinstance(mapping, dict):
        raise CaptureError("Trusted ARP mappings must be an IP-to-MAC object.")
    result = {}
    for address, hardware in mapping.items():
        if not isinstance(address, str):
            raise CaptureError("Trusted ARP IP must be an IPv4 address string.")
        try:
            ip = ipaddress.IPv4Address(address)
        except (ValueError, TypeError) as exc:
            raise CaptureError("Trusted ARP IP must be an IPv4 address.") from exc
        mac = _mac(hardware)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved or str(ip) == "255.255.255.255":
            raise CaptureError("Trusted ARP IP must identify an IPv4 host.")
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise CaptureError("Trusted ARP MAC must be a nonzero unicast address.")
        result[str(ip)] = mac
    return result


def parse_trusted_arguments(values):
    result = {}
    for value in values:
        if value.count("=") != 1:
            raise CaptureError("Use --trusted-arp IP=MAC.")
        address, mac = value.split("=")
        normalized = trusted_mappings({address: mac})
        address, mac = next(iter(normalized.items()))
        if address in result:
            raise CaptureError("Duplicate trusted ARP IP; provide one explicit mapping per IP.")
        result[address] = mac
    return result


def sender_claims(value):
    """Decode [{ip, mac, count}]; observed spoofed MACs may be zero/group MACs."""
    try:
        entries = json.loads(value)
        if not isinstance(entries, list):
            raise ValueError("expected list")
        result = {}
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"ip", "mac", "count"}:
                raise ValueError("expected ip/mac/count")
            if not isinstance(entry["ip"], str):
                raise ValueError("expected IPv4 string")
            ip = str(ipaddress.IPv4Address(entry["ip"]))
            mac = _mac(entry["mac"])
            count = entry["count"]
            if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
                raise ValueError("count must be positive integer")
            if (ip, mac) in result:
                raise ValueError("duplicate sender claim")
            result[ip, mac] = count
        return result
    except (ValueError, TypeError, KeyError) as exc:
        raise CaptureError("Invalid arp_sender_claims_json; expected unique IPv4/MAC claims with positive integer counts.") from exc
