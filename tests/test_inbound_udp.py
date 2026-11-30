"""Incoming UDP counts, training isolation, compatibility and R6 CLI coverage."""

import json

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from iot_guardian.baseline import export_baseline
from iot_guardian.cli import main
from iot_guardian.detector import detect_features
from iot_guardian.feature_extractor import extract_features
from iot_guardian.pcap_reader import CaptureError
from test_baseline import MAC, row, train, write_features
from test_reader import write_fixture


PEER = "00:11:22:33:44:55"
EXTRA = ("inbound_syn_count", "inbound_udp_count")


@pytest.mark.parametrize("network", [IP, IPv6])
def test_incoming_udp_repeats_ports_direction_and_boundaries(tmp_path, network):
    incoming = bytes(Ether(src=PEER, dst=MAC) / network() / UDP(sport=53, dport=1900))
    outgoing = bytes(Ether(src=MAC, dst=PEER) / network() / UDP(sport=1900, dport=53))
    unrelated = bytes(Ether(src=PEER, dst="00:11:22:33:44:66") / network() / UDP())
    tcp = bytes(Ether(src=PEER, dst=MAC) / network() / TCP(flags="S"))
    path = write_fixture(tmp_path / "udp.pcap", [(0, 0, incoming), (1, 0, incoming),
                         (2, 0, outgoing), (3, 0, unrelated), (4, 0, tcp), (60, 0, incoming)])
    rows, _ = extract_features(path, device_mac=MAC, capture_id="fixture")
    assert [r["inbound_udp_count"] for r in rows] == [2, 1]
    assert [r["inbound_syn_count"] for r in rows] == [1, 0]
    wider, _ = extract_features(path, device_mac=MAC, capture_id="fixture", window_seconds=300)
    assert wider[0]["inbound_udp_count"] == 3


def feature(time, count):
    return {**row(time), "inbound_syn_count": "0", "inbound_udp_count": str(count)}


def make_baseline(tmp_path):
    source = write_features(tmp_path / "training.csv", [feature("2017-01-01T00:00:00Z", 0),
                            feature("2017-01-01T00:01:00Z", 2), feature("2017-01-02T00:00:00Z", 999)], extra=EXTRA)
    baseline = train(source)
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    return source, path, baseline


def test_r6_hand_calculated_threshold_and_immutable_scoring(tmp_path):
    _, path, baseline = make_baseline(tmp_path)
    assert baseline["schema_version"] == 4
    assert baseline["profiles"][0]["statistics"]["inbound_udp_count"] == {"mean": 1, "std": 1, "threshold": 4}
    before = path.read_bytes()
    source = write_features(tmp_path / "scoring.csv", [feature("2017-01-02T00:00:00Z", 4),
                            feature("2017-01-02T00:01:00Z", 5)], extra=EXTRA)
    alerts, windows, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert [r["rule_id"] for r in alerts] == ["R6"]
    assert [r["is_anomaly"] for r in windows] == [False, True]
    assert summary["active_rules"] == ["R1", "R2", "R3", "R4", "R6"]
    assert json.loads(alerts[0]["evidence"])["feature"] == "inbound_udp_count"
    assert path.read_bytes() == before


@pytest.mark.parametrize("value", ["", "-1", "nan", "1.5"])
def test_invalid_incoming_udp_rejected_training_and_scoring(tmp_path, value):
    _, path, _ = make_baseline(tmp_path)
    source = write_features(tmp_path / "bad.csv", [feature("2017-01-01T00:00:00Z", value),
                            feature("2017-01-01T00:01:00Z", 0)], extra=EXTRA)
    with pytest.raises(CaptureError, match="inbound_udp_count"):
        train(source)
    write_features(source, [feature("2017-01-02T00:00:00Z", value)], extra=EXTRA)
    with pytest.raises(CaptureError, match="inbound_udp_count"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_missing_column_statistics_and_invalid_settings(tmp_path):
    source, path, baseline = make_baseline(tmp_path)
    legacy = write_features(tmp_path / "legacy.csv", [row("2017-01-02T00:00:00Z")])
    with pytest.raises(CaptureError, match="re-extract"):
        detect_features(legacy, path, start="2017-01-02", end="2017-01-03")
    for settings in ({"udp_sigma": -1}, {"min_inbound_udp_threshold": float("nan")}):
        with pytest.raises(CaptureError, match="finite and nonnegative"):
            train(source, **settings)
    assert train(source, udp_sigma=2, min_inbound_udp_threshold=7)["profiles"][0]["statistics"]["inbound_udp_count"]["threshold"] == 7
    del baseline["profiles"][0]["statistics"]["inbound_udp_count"]
    path.write_text(json.dumps(baseline))
    with pytest.raises(CaptureError, match="Malformed baseline"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_legacy_baseline_explicitly_disables_r6(tmp_path):
    old = write_features(tmp_path / "old.csv", [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")])
    baseline = train(old)
    assert any("R6 is disabled" in w for w in baseline["warnings"])
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    source = write_features(tmp_path / "scoring.csv", [feature("2017-01-02T00:00:00Z", 100)], extra=EXTRA)
    alerts, _, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert alerts == [] and "R6" not in summary["active_rules"]


def test_cli_udp_only_alarm_with_zero_variance_floor(tmp_path, capsys):
    ack = bytes(Ether(src=PEER, dst=MAC) / IP() / TCP(flags="A"))
    udp = bytes(Ether(src=PEER, dst=MAC) / IP() / UDP())
    capture = write_fixture(tmp_path / "cli.pcap", [(0, 0, ack), (60, 0, ack)]
                            + [(86400 + i, 0, udp) for i in range(4)])
    features = tmp_path / "features.csv"
    assert main(["extract", "--pcap", str(capture), "--device-mac", MAC, "--capture-id", "fixture", "--out", str(features)]) == 0
    capsys.readouterr()
    baseline = tmp_path / "baseline.json"
    assert main(["train", "--features", str(features), "--start", "1970-01-01", "--end", "1970-01-02",
                 "--normal-source", "synthetic fixture", "--min-training-windows", "2", "--udp-sigma", "3",
                 "--min-inbound-udp-threshold", "3", "--out", str(baseline)]) == 0
    capsys.readouterr()
    assert main(["detect", "--features", str(features), "--baseline", str(baseline), "--start", "1970-01-02",
                 "--end", "1970-01-03", "--out", str(tmp_path / "alerts.csv")]) == 0
    assert json.loads(capsys.readouterr().out)["rule_alert_counts"] == {"R1": 0, "R2": 0, "R3": 0, "R4": 0, "R6": 1, "R7": 0, "R8": 0}
