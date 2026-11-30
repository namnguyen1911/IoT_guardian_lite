"""Incoming flood signal, training isolation, schema compatibility, and R4."""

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


@pytest.mark.parametrize("network", [IP, IPv6])
def test_incoming_repeats_direction_ack_exclusion_and_windows(tmp_path, network):
    incoming = Ether(src=PEER, dst=MAC) / network() / TCP(flags="S")
    outgoing = Ether(src=MAC, dst=PEER) / network() / TCP(flags="S")
    packets = [incoming, incoming, incoming, outgoing, outgoing,
               Ether(src=PEER, dst=MAC) / network() / TCP(flags="SA"),
               Ether(src=MAC, dst=PEER) / network() / TCP(flags="SA"),
               Ether(src=PEER, dst=MAC) / network() / TCP(flags="A"),
               Ether(src=PEER, dst=MAC) / network() / UDP(),
               Ether(src=PEER, dst="00:11:22:33:44:66") / network() / TCP(flags="S")]
    path = write_fixture(tmp_path / "incoming.pcap",
                         [(i, 0, bytes(p)) for i, p in enumerate(packets)]
                         + [(60, 0, bytes(incoming))])
    rows, _ = extract_features(path, device_mac=MAC, capture_id="fixture")
    assert [r["inbound_syn_count"] for r in rows] == [3, 1]
    assert [r["new_connection_count"] for r in rows] == [1, 0]
    larger, _ = extract_features(path, device_mac=MAC, capture_id="fixture", window_seconds=300)
    assert larger[0]["inbound_syn_count"] == 4


def inbound_row(timestamp, count):
    return {**row(timestamp), "inbound_syn_count": str(count)}


def test_r4_training_selection_and_strict_threshold(tmp_path):
    source = write_features(tmp_path / "training.csv", [
        inbound_row("2017-01-01T00:00:00Z", 0),
        inbound_row("2017-01-01T00:01:00Z", 2),
        inbound_row("2017-01-02T00:00:00Z", 999),
    ], extra=("inbound_syn_count",))
    baseline = train(source)
    assert baseline["schema_version"] == 2
    assert baseline["profiles"][0]["statistics"]["inbound_syn_count"] == {
        "mean": 1, "std": 1, "threshold": 4,
    }
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    original = path.read_bytes()
    scoring = write_features(tmp_path / "scoring.csv", [
        inbound_row("2017-01-02T00:00:00Z", 4),
        inbound_row("2017-01-02T00:01:00Z", 5),
    ], extra=("inbound_syn_count",))
    alerts, windows, summary = detect_features(scoring, path, start="2017-01-02", end="2017-01-03")
    assert [a["rule_id"] for a in alerts] == ["R4"]
    assert alerts[0]["observed_value"] == 5
    assert json.loads(alerts[0]["evidence"])["feature"] == "inbound_syn_count"
    assert [w["is_anomaly"] for w in windows] == [False, True]
    assert summary["rule_alert_counts"] == {"R1": 0, "R2": 0, "R3": 0, "R4": 1}
    assert path.read_bytes() == original
    legacy_scoring = write_features(tmp_path / "legacy.csv", [row("2017-01-02T00:00:00Z")])
    with pytest.raises(CaptureError, match="requires inbound_syn_count"):
        detect_features(legacy_scoring, path, start="2017-01-02", end="2017-01-03")


@pytest.mark.parametrize("value", ["", "-1", "1.5", "nan"])
def test_invalid_inbound_counts_rejected_during_training_and_scoring(tmp_path, value):
    rows = [inbound_row("2017-01-01T00:00:00Z", 0), inbound_row("2017-01-01T00:01:00Z", 0)]
    source = write_features(tmp_path / "features.csv", rows, extra=("inbound_syn_count",))
    baseline = train(source)
    assert baseline["profiles"][0]["statistics"]["inbound_syn_count"]["threshold"] == 3
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    rows[0]["inbound_syn_count"] = value
    with pytest.raises(CaptureError, match="inbound_syn_count"):
        train(write_features(source, rows, extra=("inbound_syn_count",)))
    bad = inbound_row("2017-01-02T00:00:00Z", value)
    scoring = write_features(tmp_path / "bad.csv", [bad], extra=("inbound_syn_count",))
    with pytest.raises(CaptureError, match="inbound_syn_count"):
        detect_features(scoring, path, start="2017-01-02", end="2017-01-03")


def test_legacy_baseline_explicitly_disables_r4(tmp_path):
    source = write_features(tmp_path / "legacy_train.csv", [
        row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z"),
    ])
    baseline = train(source)
    assert baseline["schema_version"] == 1
    assert any("R4 is not trained" in w for w in baseline["warnings"])
    path = tmp_path / "legacy.json"
    export_baseline(path, baseline)
    scoring = write_features(tmp_path / "new.csv", [inbound_row("2017-01-02T00:00:00Z", 100)], extra=("inbound_syn_count",))
    alerts, _, summary = detect_features(scoring, path, start="2017-01-02", end="2017-01-03")
    assert alerts == []
    assert summary["active_rules"] == ["R1", "R2", "R3"]
    assert any("R4 inbound SYN detection is disabled" in w for w in summary["warnings"])


def test_r4_statistics_required_and_sigma_settings_validated(tmp_path):
    source = write_features(tmp_path / "train.csv", [
        inbound_row("2017-01-01T00:00:00Z", 0), inbound_row("2017-01-01T00:01:00Z", 2),
    ], extra=("inbound_syn_count",))
    baseline = train(source, inbound_syn_sigma=2, min_inbound_syn_threshold=6)
    assert baseline["profiles"][0]["statistics"]["inbound_syn_count"]["threshold"] == 6
    for settings in ({"inbound_syn_sigma": -1}, {"min_inbound_syn_threshold": float("nan")}):
        with pytest.raises(CaptureError, match="finite and nonnegative"):
            train(source, **settings)
    del baseline["profiles"][0]["statistics"]["inbound_syn_count"]
    path = tmp_path / "bad.json"
    export_baseline(path, baseline)
    with pytest.raises(CaptureError, match="Malformed baseline"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_cli_extract_train_detect_incoming_flood(tmp_path, capsys):
    syn = bytes(Ether(src=PEER, dst=MAC) / IP() / TCP(flags="S"))
    ack = bytes(Ether(src=PEER, dst=MAC) / IP() / TCP(flags="A"))
    capture = write_fixture(tmp_path / "cli.pcap", [(0, 0, ack), (60, 0, syn), (61, 0, syn)]
                            + [(86400 + i, 0, syn) for i in range(5)])
    features = tmp_path / "features.csv"
    assert main(["extract", "--pcap", str(capture), "--device-mac", MAC,
                 "--capture-id", "synthetic", "--data-source-type", "synthetic", "--out", str(features)]) == 0
    capsys.readouterr()
    baseline = tmp_path / "baseline.json"
    assert main(["train", "--features", str(features), "--start", "1970-01-01", "--end", "1970-01-02",
                 "--normal-source", "synthetic normal training", "--min-training-windows", "2",
                 "--inbound-syn-sigma", "3", "--min-inbound-syn-threshold", "3", "--out", str(baseline)]) == 0
    capsys.readouterr()
    assert main(["detect", "--features", str(features), "--baseline", str(baseline),
                 "--start", "1970-01-02", "--end", "1970-01-03", "--out", str(tmp_path / "alerts.csv")]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["rule_alert_counts"] == {"R1": 0, "R2": 0, "R3": 0, "R4": 1, "R6": 0, "R7": 0, "R8": 0}
