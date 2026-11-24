"""Hand-calculated synthetic feature tests; not labeled real attack data."""

import csv
import json
import math

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from iot_guardian.cli import main
from iot_guardian.feature_extractor import extract_features, export_features
from iot_guardian.pcap_reader import CaptureError
from test_reader import write_fixture


MAC = "88:4a:ea:31:66:9d"
PEER = "00:11:22:33:44:55"


def extract(path, **kwargs):
    return extract_features(path, device_mac=MAC, capture_id="synthetic-session", data_source_type="synthetic", **kwargs)


def test_hand_calculated_features_boundaries_direction_and_dedup(tmp_path):
    syn = bytes(Ether(src=MAC, dst=PEER) / IP(src="192.168.1.221", dst="8.8.8.8") / TCP(sport=1000, dport=443, flags="S"))
    incoming = bytes(Ether(src=PEER, dst=MAC) / IP(src="9.9.9.9", dst="192.168.1.221") / TCP(sport=443, dport=1000, flags="A"))
    udp = bytes(Ether(src=MAC, dst=PEER) / IP(src="192.168.1.221", dst="1.1.1.1") / UDP(sport=1000, dport=53))
    synack = bytes(Ether(src=MAC, dst=PEER) / IP(src="192.168.1.221", dst="8.8.8.8") / TCP(sport=1000, dport=443, flags="SA"))
    unrelated = bytes(Ether(src=PEER, dst="00:11:22:33:44:66") / ARP())
    assert [len(syn), len(incoming), len(udp)] == [54, 54, 42]
    path = write_fixture(tmp_path / "fixture.pcap", [
        (30, 0, udp), (0, 0, syn), (10, 0, syn), (20, 0, incoming),
        (60, 0, synack), (180, 0, udp), (1, 0, unrelated),
    ])
    rows, summary = extract(path)
    assert [r["window_start_utc"] for r in rows] == [
        "1970-01-01T00:00:00.000000000Z", "1970-01-01T00:01:00.000000000Z", "1970-01-01T00:03:00.000000000Z",
    ]
    first = rows[0]
    assert first["packet_count"] == 4
    assert first["byte_count"] == 204
    assert first["packet_size_mean"] == 51
    assert first["packet_size_std"] == pytest.approx(math.sqrt(27))
    assert first["packet_size_max"] == 54
    assert first["interpacket_mean_ms"] == 10000
    assert json.loads(first["destination_ips_json"]) == ["1.1.1.1", "8.8.8.8"]
    assert first["unique_destination_ip_count"] == 2
    assert json.loads(first["destination_ports_json"]) == {"443": 2, "53": 1}
    assert json.loads(first["protocol_counts_json"]) == {"TCP": 3, "UDP": 1}
    assert first["new_connection_count"] == 1
    assert rows[1]["new_connection_count"] == 0
    assert rows[1]["packet_size_std"] == 0
    assert rows[1]["interpacket_mean_ms"] is None
    assert summary["attributed_packet_count"] == 6
    assert summary["unmatched_packet_count"] == 1
    assert all(r["data_source_type"] == "synthetic" for r in rows)
    # Different window size must be calculated from packets, with its own dedup.
    larger, _ = extract(path, window_seconds=300)
    assert len(larger) == 1
    assert larger[0]["packet_count"] == 6
    assert larger[0]["new_connection_count"] == 1
    out = tmp_path / "features.csv"
    export_features(out, rows)
    with out.open(newline="", encoding="utf-8") as stream:
        saved = list(csv.DictReader(stream))
    assert saved[1]["interpacket_mean_ms"] == ""
    assert json.loads(saved[0]["destination_ips_json"]) == ["1.1.1.1", "8.8.8.8"]
    with pytest.raises(CaptureError, match="Cannot write"):
        export_features(out, rows)


def test_ipv6_non_ip_missing_identity_and_tcp_window_reset(tmp_path):
    tcp = bytes(Ether(src=MAC, dst=PEER) / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=1000, dport=443, flags="S"))
    arp = bytes(Ether(src=MAC, dst=PEER) / ARP())
    path = write_fixture(tmp_path / "ipv6.pcap", [(0, 0, tcp), (60, 0, tcp), (61, 0, arp), (62, 0, b"short")])
    rows, summary = extract(path)
    assert [r["new_connection_count"] for r in rows] == [1, 1]
    assert json.loads(rows[0]["destination_ips_json"]) == ["2001:db8::2"]
    assert json.loads(rows[1]["protocol_counts_json"]) == {"ARP": 1, "TCP": 1}
    assert summary["unparseable_ethernet_packet_count"] == 1
    assert sum(r["packet_count"] for r in rows) == 3


@pytest.mark.parametrize("mac", ["bad", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "00:00:00:00:00:00"])
def test_reject_invalid_or_group_identity(tmp_path, mac):
    with pytest.raises(CaptureError, match="MAC"):
        extract_features(tmp_path / "unused", device_mac=mac, capture_id="fixture")


def test_no_matching_identity_and_corrupt_input_do_not_write_csv(tmp_path, capsys):
    path = write_fixture(tmp_path / "empty.pcap")
    output = tmp_path / "features.csv"
    argv = ["extract", "--pcap", str(path), "--device-mac", MAC, "--capture-id", "fixture", "--out", str(output)]
    assert main(argv) == 1
    assert "No packets match" in capsys.readouterr().err
    assert not output.exists()
    packet = bytes(Ether(src=MAC, dst=PEER) / ARP())
    write_fixture(path, [(0, 0, packet)])
    path.write_bytes(path.read_bytes() + b"broken")
    assert main(argv) == 1
    assert "Truncated packet header" in capsys.readouterr().err
    assert not output.exists()


def test_cli_export_is_deterministic(tmp_path, capsys):
    packet = bytes(Ether(src=MAC, dst=PEER) / ARP())
    path = write_fixture(tmp_path / "single.pcap", [(1, 0, packet)])
    outputs = [tmp_path / "one.csv", tmp_path / "two.csv"]
    for output in outputs:
        assert main(["extract", "--pcap", str(path), "--device-mac", MAC.upper(), "--capture-id", "fixture", "--data-source-type", "synthetic", "--out", str(output)]) == 0
        assert json.loads(capsys.readouterr().out)["window_count"] == 1
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
