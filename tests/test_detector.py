"""Synthetic rule checks; these fixtures are not real attack annotations."""

import csv
import json

import pytest

from iot_guardian.baseline import export_baseline
from iot_guardian.cli import main
from iot_guardian.detector import detect_features, export_detection
from iot_guardian.pcap_reader import CaptureError
from test_baseline import MAC, row, train, write_features


def setup_baseline(tmp_path):
    path = write_features(tmp_path / "training.csv", [
        row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z"),
    ])
    baseline = train(path)
    baseline_path = tmp_path / "baseline.json"
    export_baseline(baseline_path, baseline)
    return baseline_path, baseline


def score(tmp_path, rows, baseline_path, **kwargs):
    path = write_features(tmp_path / "scoring.csv", rows)
    return detect_features(path, baseline_path, start="2017-01-02", end="2017-01-03", **kwargs)


def test_all_rules_explanations_and_single_window_prediction(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    original = baseline_path.read_bytes()
    alerts, windows, summary = score(tmp_path, [row("2017-01-02T00:00:00Z", 4, 1025, "1.1.1.1")], baseline_path)
    assert [a["rule_id"] for a in alerts] == ["R1", "R2", "R3"]
    assert len(windows) == 1 and windows[0]["is_anomaly"] is True
    assert summary["flagged_window_count"] == 1
    assert summary["alert_count"] == 3
    assert all(a["explanation"] and a["evidence"] and a["data_source_type"] == "synthetic" for a in alerts)
    assert json.loads(alerts[0]["evidence"])["new_destination_ips"] == ["1.1.1.1"]
    assert alerts[1]["observed_value"] == 4
    assert alerts[1]["threshold"] == 3
    assert alerts[2]["baseline_value"] == 100
    assert baseline_path.read_bytes() == original


@pytest.mark.parametrize("connections,byte_count,rules", [
    (2, 1000, []), (3, 1024, []), (4, 1024, ["R2"]),
    (3, 1025, ["R3"]), (4, 1025, ["R2", "R3"]),
])
def test_numeric_threshold_boundaries(tmp_path, connections, byte_count, rules):
    baseline_path, _ = setup_baseline(tmp_path)
    alerts, windows, _ = score(tmp_path, [row("2017-01-02T00:00:00Z", connections, byte_count)], baseline_path)
    assert [a["rule_id"] for a in alerts] == rules
    assert windows[0]["is_anomaly"] == bool(rules)


@pytest.mark.parametrize("destination", [
    "8.8.8.8", "192.168.1.1", "255.255.255.255", "224.0.0.1",
    "127.0.0.1", "0.0.0.0", "169.254.1.1", "ff02::1", "fe80::1", "::1", "fd00::1",
])
def test_known_and_nonexternal_destinations_do_not_trigger_r1(tmp_path, destination):
    baseline_path, _ = setup_baseline(tmp_path)
    alerts, _, _ = score(tmp_path, [row("2017-01-02T00:00:00Z", destination=destination)], baseline_path)
    assert alerts == []


def test_ipv6_new_global_and_configurable_allowlist(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    rows = [row("2017-01-02T00:00:00Z", destination="2606:4700:4700::1111")]
    alerts, _, _ = score(tmp_path, rows, baseline_path)
    assert [a["rule_id"] for a in alerts] == ["R1"]
    alerts, _, summary = score(tmp_path, rows, baseline_path, allow_destinations=["2606:4700::/32"])
    assert alerts == []
    assert summary["allow_destinations"] == ["2606:4700::/32"]
    with pytest.raises(CaptureError, match="Allowlisted"):
        score(tmp_path, rows, baseline_path, allow_destinations=["invalid"])


def test_exact_allowlist_and_mixed_provenance(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    rows = [row("2017-01-02T00:00:00Z", destination="1.1.1.1")]
    alerts, _, _ = score(tmp_path, rows, baseline_path, allow_destinations=["1.1.1.1"])
    assert alerts == []
    rows.append(row("2017-01-02T00:01:00Z"))
    rows[1]["data_source_type"] = "real"
    with pytest.raises(CaptureError, match="sources are mixed"):
        score(tmp_path, rows, baseline_path)


def test_unknown_device_is_review_status_not_positive(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    alerts, windows, summary = score(tmp_path, [row("2017-01-02T00:00:00Z", 9999, 9999999, "1.1.1.1", device="00:11:22:33:44:66")], baseline_path)
    assert alerts == []
    assert windows[0]["status"] == "unknown_device_for_review"
    assert windows[0]["is_anomaly"] is None
    assert summary["unknown_device_window_count"] == 1
    assert summary["scored_known_window_count"] == 0
    assert summary["flagged_window_count"] == 0


def test_different_device_uses_own_profile(tmp_path):
    baseline_path, baseline = setup_baseline(tmp_path)
    other = json.loads(json.dumps(baseline["profiles"][0]))
    other["device_id"] = "00:11:22:33:44:66"
    other["statistics"]["new_connection_count"]["threshold"] = 10
    baseline["profiles"].append(other)
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    alerts, windows, _ = score(tmp_path, [row("2017-01-02T00:00:00Z", 4), row("2017-01-02T00:00:00Z", 4, device=other["device_id"])], baseline_path)
    assert len(alerts) == 1 and alerts[0]["device_id"] == MAC
    assert sum(w["is_anomaly"] for w in windows) == 1


def test_training_overlap_rejected_even_renamed_capture(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    item = row("2017-01-01T00:00:00Z")
    item["capture_id"] = "renamed-copy"
    path = write_features(tmp_path / "overlap.csv", [item])
    with pytest.raises(CaptureError, match="overlaps"):
        detect_features(path, baseline_path, start="2017-01-01", end="2017-01-02")


def test_wrong_window_size_and_duplicate_rows_fail(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    with pytest.raises(CaptureError, match="matching 300-second"):
        score(tmp_path, [row("2017-01-02T00:00:00Z", width=300)], baseline_path)
    items = [row("2017-01-02T00:00:00Z"), row("2017-01-02T00:00:00Z")]
    with pytest.raises(CaptureError, match="duplicate"):
        score(tmp_path, items, baseline_path)
    items[1]["capture_id"] = "another-copy"
    with pytest.raises(CaptureError, match="Overlapping scoring"):
        score(tmp_path, items, baseline_path)


@pytest.mark.parametrize("field,value", [
    ("byte_count", "-1"), ("new_connection_count", "NaN"),
    ("destination_ips_json", "not-json"), ("destination_ips_json", '["bad-ip"]'),
    ("data_source_type", "unknown"), ("window_start_utc", "2017-01-02T00:00:01Z"),
])
def test_invalid_scored_data(tmp_path, field, value):
    baseline_path, _ = setup_baseline(tmp_path)
    item = row("2017-01-02T00:00:00Z")
    item[field] = value
    with pytest.raises(CaptureError):
        score(tmp_path, [item], baseline_path)


def test_selection_excludes_final_test_and_boundaries(tmp_path):
    baseline_path, _ = setup_baseline(tmp_path)
    rows = [row("2017-01-02T00:00:00Z"), row("2017-01-03T00:00:00Z", 999, 9999999, "1.1.1.1")]
    alerts, windows, _ = score(tmp_path, rows, baseline_path)
    assert alerts == [] and len(windows) == 1
    path = tmp_path / "scoring.csv"
    with pytest.raises(CaptureError, match="cuts through"):
        detect_features(path, baseline_path, start="2017-01-02T00:00:30Z", end="2017-01-03")
    with pytest.raises(CaptureError, match="No complete"):
        detect_features(path, baseline_path, start="2018-01-01", end="2018-01-02")


@pytest.mark.parametrize("mutation", ["nan", "missing", "duplicate", "version"])
def test_invalid_baselines(tmp_path, mutation):
    baseline_path, baseline = setup_baseline(tmp_path)
    if mutation == "nan":
        baseline["profiles"][0]["statistics"]["byte_count"]["threshold"] = float("nan")
    elif mutation == "missing":
        del baseline["profiles"][0]["training_windows"]
    elif mutation == "duplicate":
        baseline["profiles"].append(baseline["profiles"][0])
    else:
        baseline["schema_version"] = 99
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    with pytest.raises(CaptureError):
        score(tmp_path, [row("2017-01-02T00:00:00Z")], baseline_path)


def test_cli_outputs_prediction_nulls_and_no_overwrite(tmp_path, capsys):
    baseline_path, _ = setup_baseline(tmp_path)
    path = write_features(tmp_path / "scoring.csv", [row("2017-01-02T00:00:00Z", device="00:11:22:33:44:66")])
    output = tmp_path / "alerts.csv"
    argv = ["detect", "--features", str(path), "--baseline", str(baseline_path), "--start", "2017-01-02", "--end", "2017-01-03", "--out", str(output)]
    assert main(argv) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["unknown_device_window_count"] == 1
    with (tmp_path / "alerts_windows.csv").open(newline="", encoding="utf-8") as stream:
        assert list(csv.DictReader(stream))[0]["is_anomaly"] == ""
    original = output.read_bytes()
    assert main(argv) == 1
    assert "already exists" in capsys.readouterr().err
    assert output.read_bytes() == original
    alerts, windows, summary = score(tmp_path, [row("2017-01-02T00:00:00Z")], baseline_path)
    with pytest.raises(CaptureError, match="distinct"):
        export_detection(tmp_path / "same.csv", tmp_path / "same.csv", alerts, windows, summary)
