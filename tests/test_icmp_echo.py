"""IPv4 echo-request signal, protocol scope, normal-only training, and R7."""

import json

import pytest
from scapy.layers.inet import IP, ICMP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iot_guardian.baseline import export_baseline
from iot_guardian.cli import main
from iot_guardian.detector import detect_features
from iot_guardian.feature_extractor import extract_features
from iot_guardian.pcap_reader import CaptureError
from test_baseline import MAC, row, train, write_features
from test_reader import write_fixture


PEER = "00:11:22:33:44:55"
EXTRA = ("inbound_syn_count", "inbound_udp_count", "inbound_icmp_echo_request_count")


def test_echo_direction_types_fragments_ipv6_and_window_boundaries(tmp_path):
    def packet(type, code=0, outgoing=False):
        return Ether(src=MAC if outgoing else PEER, dst=PEER if outgoing else MAC) / IP() / ICMP(type=type, code=code)
    request = packet(8)
    packets = [request, request, packet(0), packet(0, outgoing=True), packet(8, outgoing=True),
               packet(3), packet(5, code=1), packet(8, code=1),
               Ether(src=PEER, dst=MAC) / IPv6() / ICMPv6EchoRequest(),
               Ether(src=PEER, dst=MAC) / IP() / UDP(),
               Ether(src=PEER, dst=MAC) / IP(proto=1, frag=1) / Raw(bytes(ICMP(type=8))),
               Ether(src=PEER, dst="00:11:22:33:44:66") / IP() / ICMP(type=8)]
    path = write_fixture(tmp_path / "icmp.pcap", [(i, 0, bytes(p)) for i,p in enumerate(packets)] + [(60, 0, bytes(request))])
    rows, _ = extract_features(path, device_mac=MAC, capture_id="fixture")
    assert [r["inbound_icmp_echo_request_count"] for r in rows] == [2, 1]
    assert rows[0]["outbound_icmp_echo_reply_count"] == 1
    types = json.loads(rows[0]["icmp_type_counts_json"])
    assert types == {"in:8/0": 2, "in:0/0": 1, "out:0/0": 1, "out:8/0": 1,
                     "in:3/0": 1, "in:5/1": 1, "in:8/1": 1}
    wider, _ = extract_features(path, device_mac=MAC, capture_id="fixture", window_seconds=300)
    assert wider[0]["inbound_icmp_echo_request_count"] == 3


def feature(time, count):
    return {**row(time), "inbound_syn_count": "0", "inbound_udp_count": "0",
            "inbound_icmp_echo_request_count": str(count)}


def make_baseline(tmp_path):
    source = write_features(tmp_path / "training.csv", [feature("2017-01-01T00:00:00Z", 0),
        feature("2017-01-01T00:01:00Z", 2), feature("2017-01-02T00:00:00Z", 999)], extra=EXTRA)
    baseline = train(source)
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    return source, path, baseline


def test_r7_statistics_split_isolation_strict_threshold_and_immutable_scoring(tmp_path):
    _, path, baseline = make_baseline(tmp_path)
    assert baseline["schema_version"] == 5
    assert baseline["profiles"][0]["statistics"]["inbound_icmp_echo_request_count"] == {"mean": 1, "std": 1, "threshold": 4}
    before = path.read_bytes()
    source = write_features(tmp_path / "score.csv", [feature("2017-01-02T00:00:00Z", 4),
                           feature("2017-01-02T00:01:00Z", 5)], extra=EXTRA)
    alerts, windows, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert [a["rule_id"] for a in alerts] == ["R7"]
    assert [w["is_anomaly"] for w in windows] == [False, True]
    assert summary["active_rules"] == ["R1", "R2", "R3", "R4", "R6", "R7"]
    assert "specific exploit" in json.loads(alerts[0]["evidence"])["scope"]
    assert path.read_bytes() == before


@pytest.mark.parametrize("value", ["", "-1", "nan", "1.5"])
def test_invalid_echo_counts_rejected(tmp_path, value):
    _, baseline, _ = make_baseline(tmp_path)
    source = write_features(tmp_path / "bad.csv", [feature("2017-01-01T00:00:00Z", value),
                            feature("2017-01-01T00:01:00Z", 0)], extra=EXTRA)
    with pytest.raises(CaptureError, match="inbound_icmp_echo_request_count"):
        train(source)
    write_features(source, [feature("2017-01-02T00:00:00Z", value)], extra=EXTRA)
    with pytest.raises(CaptureError, match="inbound_icmp_echo_request_count"):
        detect_features(source, baseline, start="2017-01-02", end="2017-01-03")


def test_missing_stats_columns_and_bad_settings(tmp_path):
    source, path, baseline = make_baseline(tmp_path)
    old = write_features(tmp_path / "old.csv", [row("2017-01-02T00:00:00Z")])
    with pytest.raises(CaptureError, match="re-extract"):
        detect_features(old, path, start="2017-01-02", end="2017-01-03")
    for settings in ({"icmp_echo_sigma": -1}, {"min_inbound_icmp_echo_threshold": float("inf")}):
        with pytest.raises(CaptureError, match="finite and nonnegative"):
            train(source, **settings)
    assert train(source, icmp_echo_sigma=1, min_inbound_icmp_echo_threshold=7)["profiles"][0]["statistics"]["inbound_icmp_echo_request_count"]["threshold"] == 7
    del baseline["profiles"][0]["statistics"]["inbound_icmp_echo_request_count"]
    path.write_text(json.dumps(baseline))
    with pytest.raises(CaptureError, match="Malformed baseline"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_old_baseline_does_not_silently_enable_echo_rule(tmp_path):
    source = write_features(tmp_path / "old.csv", [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")])
    baseline = train(source)
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    source = write_features(tmp_path / "score.csv", [feature("2017-01-02T00:00:00Z", 999)], extra=EXTRA)
    alerts, _, summary = detect_features(source, path, start="2017-01-02", end="2017-01-03")
    assert alerts == [] and "R7" not in summary["active_rules"]
    assert any("R7 incoming" in w for w in summary["warnings"])


def test_cli_echo_only_alarm_with_zero_variance_floor(tmp_path, capsys):
    normal = bytes(Ether(src=PEER, dst=MAC) / IP() / ICMP(type=3))
    echo = bytes(Ether(src=PEER, dst=MAC) / IP() / ICMP(type=8))
    capture = write_fixture(tmp_path / "cli.pcap", [(0, 0, normal), (60, 0, normal)]
                            + [(86400+i, 0, echo) for i in range(4)])
    features = tmp_path / "features.csv"
    assert main(["extract", "--pcap", str(capture), "--device-mac", MAC, "--capture-id", "fixture",
                 "--data-source-type", "synthetic", "--out", str(features)]) == 0
    capsys.readouterr()
    baseline = tmp_path / "baseline.json"
    assert main(["train", "--features", str(features), "--start", "1970-01-01", "--end", "1970-01-02",
                 "--normal-source", "synthetic fixture", "--min-training-windows", "2", "--icmp-echo-sigma", "3",
                 "--min-inbound-icmp-echo-threshold", "3", "--out", str(baseline)]) == 0
    capsys.readouterr()
    assert main(["detect", "--features", str(features), "--baseline", str(baseline), "--start", "1970-01-02",
                 "--end", "1970-01-03", "--out", str(tmp_path / "alerts.csv")]) == 0
    assert json.loads(capsys.readouterr().out)["rule_alert_counts"] == {"R1": 0, "R2": 0, "R3": 0, "R4": 0, "R6": 0, "R7": 1, "R8": 0}
