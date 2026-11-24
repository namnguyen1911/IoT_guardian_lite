"""Explicitly synthetic, local packet fixtures; not research evaluations."""

import json
import struct

import pytest
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP

from iot_guardian.cli import main
from iot_guardian.pcap_reader import CaptureError, inspect_capture


def write_fixture(path, records=(), endian="<", nanos=False, linktype=1):
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    content = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for seconds, fraction, payload in records:
        content += struct.pack(endian + "IIII", seconds, fraction, len(payload), len(payload)) + payload
    path.write_bytes(content)
    return path


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("nanos", [False, True])
def test_metadata_and_out_of_order_times(tmp_path, endian, nanos):
    ethernet = Ether(src="88:4a:ea:31:66:9d", dst="00:11:22:33:44:55")
    packets = [
        (2, 0, bytes(ethernet / IP(src="192.168.1.221", dst="8.8.8.8") / UDP(sport=1000, dport=53))),
        (1, 123456789 if nanos else 123456, bytes(ethernet / IPv6(src="::1", dst="::2") / TCP(sport=1000, dport=443))),
        (3, 0, bytes(ethernet / ARP())),
    ]
    result = inspect_capture(write_fixture(tmp_path / "synthetic.pcap", packets, endian, nanos))
    assert result["packet_count"] == 3
    assert result["first_timestamp_utc"] == ("1970-01-01T00:00:01.123456789Z" if nanos else "1970-01-01T00:00:01.123456000Z")
    assert result["last_timestamp_utc"] == "1970-01-01T00:00:03.000000000Z"
    assert result["protocol_counts"] == {"ARP": 1, "TCP": 1, "UDP": 1}
    assert result["examples"]["source_macs"] == ["88:4a:ea:31:66:9d"]
    assert result["examples"]["source_ips"] == ["192.168.1.221", "::1"]
    assert result["non_ip_packets"] == 1


def test_empty_valid_capture(tmp_path):
    result = inspect_capture(write_fixture(tmp_path / "empty.pcap"))
    assert result["packet_count"] == 0
    assert result["first_timestamp_utc"] is None
    assert "Capture contains no packets." in result["warnings"]


@pytest.mark.parametrize("content", [b"", b"garbage", b"\x0a\x0d\x0d\x0a"])
def test_invalid_format(tmp_path, content):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(content)
    with pytest.raises(CaptureError):
        inspect_capture(path)


@pytest.mark.parametrize("tail", [b"x", struct.pack("<IIII", 1, 0, 20, 20) + b"short", struct.pack("<IIII", 1, 1000000, 0, 0)])
def test_corrupt_record_is_not_silent_eof(tmp_path, tail):
    path = write_fixture(tmp_path / "corrupt.pcap")
    path.write_bytes(path.read_bytes() + tail)
    with pytest.raises(CaptureError):
        inspect_capture(path)


def test_missing_mac_and_unsupported_linktype(tmp_path):
    result = inspect_capture(write_fixture(tmp_path / "short.pcap", [(1, 0, b"short")]))
    assert result["packets_without_mac"] == 1
    assert result["protocol_counts"] == {"MALFORMED": 1}
    with pytest.raises(CaptureError, match="link-layer type"):
        inspect_capture(write_fixture(tmp_path / "raw.pcap", linktype=101))


def test_cli_success_and_missing_file(tmp_path, capsys):
    path = write_fixture(tmp_path / "empty.pcap")
    assert main(["inspect", "--pcap", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["packet_count"] == 0
    assert main(["inspect", "--pcap", str(tmp_path / "missing.pcap")]) == 1
    assert "Cannot read capture" in capsys.readouterr().err
