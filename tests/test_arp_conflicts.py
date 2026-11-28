"""ARP sender evidence, explicit trust, compatibility and immutable R5 scoring."""

import json

import pytest
from scapy.layers.l2 import Ether, ARP

from iot_guardian.arp import parse_trusted_arguments, sender_claims
from iot_guardian.baseline import export_baseline
from iot_guardian.cli import main
from iot_guardian.detector import detect_features
from iot_guardian.feature_extractor import extract_features
from iot_guardian.pcap_reader import CaptureError
from test_baseline import MAC, row, train, write_features
from test_reader import write_fixture


IP = "192.168.1.1"
ROUTER = "14:cc:20:51:33:ea"
OTHER = "2c:27:d7:3b:e1:05"
EXTRA = ("inbound_syn_count", "arp_sender_claims_json")


def feature(time, mac=ROUTER, ip=IP, count=1):
    return {**row(time), "inbound_syn_count": "0",
            "arp_sender_claims_json": json.dumps([{"ip": ip, "mac": mac, "count": count}])}


def make_baseline(tmp_path):
    source = write_features(tmp_path / "training.csv", [
        feature("2017-01-01T00:00:00Z"), feature("2017-01-01T00:01:00Z"),
    ], extra=EXTRA)
    baseline = train(source, trusted_arp_mappings={IP: ROUTER})
    path = tmp_path / "baseline.json"
    export_baseline(path, baseline)
    return path, baseline


def test_arp_extraction_sender_fields_requests_replies_and_windows(tmp_path):
    def packet(op, src, sender_ip):
        return bytes(Ether(src=src, dst=MAC) / ARP(op=op, hwsrc=src, psrc=sender_ip,
                                                 hwdst=MAC, pdst=IP))
    request = packet(1, ROUTER, IP)
    reply = packet(2, OTHER, IP)
    target_only = packet(1, OTHER, "192.168.1.5")
    unsupported = packet(3, OTHER, IP)
    path = write_fixture(tmp_path / "arp.pcap", [
        (0, 0, request), (1, 0, reply), (2, 0, reply), (3, 0, target_only),
        (4, 0, unsupported), (60, 0, reply),
    ])
    rows, _ = extract_features(path, device_mac=MAC, capture_id="synthetic")
    assert sender_claims(rows[0]["arp_sender_claims_json"]) == {
        (IP, ROUTER): 1, (IP, OTHER): 2, ("192.168.1.5", OTHER): 1,
    }
    assert sender_claims(rows[1]["arp_sender_claims_json"]) == {(IP, OTHER): 1}
    larger, _ = extract_features(path, device_mac=MAC, capture_id="synthetic", window_seconds=300)
    assert sender_claims(larger[0]["arp_sender_claims_json"])[IP, OTHER] == 3


def test_r5_one_conflict_triggers_and_does_not_learn_it(tmp_path):
    path, baseline = make_baseline(tmp_path)
    assert baseline["schema_version"] == 3
    assert baseline["profiles"][0]["training_arp_claim_counts"] == {IP: 2}
    original = path.read_bytes()
    scoring = write_features(tmp_path / "scoring.csv", [
        feature("2017-01-02T00:00:00Z", OTHER),
        feature("2017-01-02T00:01:00Z", OTHER, count=3),
        feature("2017-01-02T00:02:00Z"),
        feature("2017-01-02T00:03:00Z", OTHER, ip="192.168.1.5"),
    ], extra=EXTRA)
    alerts, windows, summary = detect_features(scoring, path, start="2017-01-02", end="2017-01-03")
    assert [a["rule_id"] for a in alerts] == ["R5", "R5"]
    assert [a["observed_value"] for a in alerts] == [1, 3]
    assert json.loads(alerts[0]["evidence"])["conflicts"] == [
        {"ip": IP, "expected_mac": ROUTER, "observed_mac": OTHER, "count": 1}]
    assert [w["is_anomaly"] for w in windows] == [True, True, False, False]
    assert summary["active_rules"] == ["R1", "R2", "R3", "R4", "R5"]
    assert path.read_bytes() == original


@pytest.mark.parametrize("mac,ip,error", [(OTHER, IP, "Conflicting training"),
                                         (ROUTER, "192.168.1.5", "No training ARP")])
def test_missing_or_conflicting_training_evidence_rejected(tmp_path, mac, ip, error):
    source = write_features(tmp_path / "training.csv", [
        feature("2017-01-01T00:00:00Z", mac, ip), feature("2017-01-01T00:01:00Z", mac, ip),
    ], extra=EXTRA)
    with pytest.raises(CaptureError, match=error):
        train(source, trusted_arp_mappings={IP: ROUTER})


@pytest.mark.parametrize("value", ["", "{}", '[{"ip":"bad","mac":"bad","count":1}]',
                                   '[{"ip":"192.168.1.1","mac":"14:cc:20:51:33:ea","count":true}]',
                                   '[{"ip":"192.168.1.1","mac":"14:cc:20:51:33:ea","count":0}]'])
def test_malformed_claims_fail_scoring(tmp_path, value):
    path, _ = make_baseline(tmp_path)
    r = feature("2017-01-02T00:00:00Z")
    r["arp_sender_claims_json"] = value
    source = write_features(tmp_path / "bad.csv", [r], extra=EXTRA)
    with pytest.raises(CaptureError, match="ARP|arp_sender_claims_json"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")


def test_missing_claim_column_and_invalid_trust_rejected(tmp_path):
    path, _ = make_baseline(tmp_path)
    source = write_features(tmp_path / "legacy.csv", [row("2017-01-02T00:00:00Z")])
    with pytest.raises(CaptureError, match="re-extract"):
        detect_features(source, path, start="2017-01-02", end="2017-01-03")
    with pytest.raises(CaptureError, match="R5 training requires"):
        train(source, trusted_arp_mappings={IP: ROUTER})
    for argument in ["bad", "::1=" + ROUTER, IP + "=ff:ff:ff:ff:ff:ff"]:
        with pytest.raises(CaptureError):
            parse_trusted_arguments([argument])
    with pytest.raises(CaptureError, match="Duplicate"):
        parse_trusted_arguments([IP + "=" + ROUTER, IP + "=" + OTHER])


def test_empty_claims_no_alert_and_old_baseline_stays_r5_disabled(tmp_path):
    path, _ = make_baseline(tmp_path)
    r = feature("2017-01-02T00:00:00Z")
    r["arp_sender_claims_json"] = "[]"
    source = write_features(tmp_path / "empty.csv", [r], extra=EXTRA)
    assert detect_features(source, path, start="2017-01-02", end="2017-01-03")[0] == []
    old = train(write_features(tmp_path / "old.csv", [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")]))
    oldpath = tmp_path / "old.json"
    export_baseline(oldpath, old)
    source = write_features(source, [feature("2017-01-02T00:00:00Z", OTHER)], extra=EXTRA)
    alerts, _, summary = detect_features(source, oldpath, start="2017-01-02", end="2017-01-03")
    assert alerts == [] and "R5" not in summary["active_rules"]


def test_schema3_requires_trusted_evidence(tmp_path):
    path, baseline = make_baseline(tmp_path)
    baseline["profiles"][0]["training_arp_claim_counts"] = {IP: 0}
    path.write_text(json.dumps(baseline))
    with pytest.raises(CaptureError, match="evidence counts"):
        detect_features(tmp_path / "training.csv", path, start="2017-01-02", end="2017-01-03")


def test_trusted_mac_case_normalized_when_loading_baseline(tmp_path):
    path, baseline = make_baseline(tmp_path)
    baseline["profiles"][0]["trusted_arp_mappings"] = {IP: ROUTER.upper()}
    path.write_text(json.dumps(baseline))
    source = write_features(tmp_path / "score.csv", [feature("2017-01-02T00:00:00Z")], extra=EXTRA)
    assert detect_features(source, path, start="2017-01-02", end="2017-01-03")[0] == []


def test_cli_r5_extract_train_detect(tmp_path, capsys):
    def arp(mac):
        return bytes(Ether(src=mac, dst=MAC) / ARP(op=2, hwsrc=mac, psrc=IP, pdst="192.168.1.2"))
    capture = write_fixture(tmp_path / "cli.pcap", [(0, 0, arp(ROUTER)), (60, 0, arp(ROUTER)), (86400, 0, arp(OTHER))])
    features = tmp_path / "features.csv"
    assert main(["extract", "--pcap", str(capture), "--device-mac", MAC, "--capture-id", "fixture", "--out", str(features)]) == 0
    capsys.readouterr()
    baseline = tmp_path / "baseline.json"
    assert main(["train", "--features", str(features), "--start", "1970-01-01", "--end", "1970-01-02",
                 "--normal-source", "synthetic fixture", "--min-training-windows", "2",
                 "--trusted-arp", IP + "=" + ROUTER, "--out", str(baseline)]) == 0
    capsys.readouterr()
    assert main(["detect", "--features", str(features), "--baseline", str(baseline), "--start", "1970-01-02",
                 "--end", "1970-01-03", "--out", str(tmp_path / "alerts.csv")]) == 0
    assert json.loads(capsys.readouterr().out)["rule_alert_counts"]["R5"] == 1
