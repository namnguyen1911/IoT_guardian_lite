"""Synthetic baseline calculations, normal eligibility, and split isolation."""

import csv
import json

import pytest

from iot_guardian.baseline import REQUIRED_COLUMNS, export_baseline, train_baseline
from iot_guardian.cli import main
from iot_guardian.pcap_reader import CaptureError


MAC = "88:4a:ea:31:66:9d"


def row(time, connections=0, byte_count=100, destination="8.8.8.8", device=MAC, width=60):
    return {
        "capture_id": "synthetic-session", "device_id": device,
        "window_start_utc": time, "window_seconds": str(width),
        "byte_count": str(byte_count), "new_connection_count": str(connections),
        "destination_ips_json": json.dumps([destination]), "data_source_type": "synthetic",
    }


def write_features(path, rows, extra=()):
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=sorted(REQUIRED_COLUMNS) + list(extra))
        writer.writeheader()
        writer.writerows(rows)
    return path


def train(path, **kwargs):
    settings = {
        "start": "2017-01-01", "end": "2017-01-02",
        "normal_source": "Explicitly synthetic normal fixture", "min_training_windows": 2,
    }
    settings.update(kwargs)
    return train_baseline(path, **settings)


def test_hand_calculated_baseline_excludes_validation_and_test(tmp_path):
    path = write_features(tmp_path / "features.csv", [
        row("2017-01-01T00:00:00.000000000Z", 0, 100),
        row("2017-01-01T00:01:00Z", 2, 300, "1.1.1.1"),
        row("2017-01-02T00:00:00Z", 999999, 999999999, "9.9.9.9"),
        row("2017-01-03T00:00:00Z", 999999, 999999999, "4.4.4.4"),
    ])
    baseline = train(path, min_volume_threshold_bytes=0)
    profile = baseline["profiles"][0]
    assert profile["statistics"]["new_connection_count"] == {"mean": 1, "std": 1.0, "threshold": 4.0}
    assert profile["statistics"]["byte_count"] == {"mean": 200, "std": 100.0, "threshold": 500.0}
    assert profile["known_destination_ips"] == ["1.1.1.1", "8.8.8.8"]
    assert profile["training_window_count"] == 2
    assert profile["training_end_utc"] == "2017-01-01T00:02:00Z"
    assert len(profile["training_windows"]) == 2
    assert baseline["training_provenance"]["excluded_window_count"] == 2
    assert len(baseline["training_provenance"]["features_sha256"]) == 64
    out = tmp_path / "baseline.json"
    export_baseline(out, baseline)
    assert json.loads(out.read_text())["profiles"] == baseline["profiles"]
    with pytest.raises(CaptureError, match="Cannot write baseline"):
        export_baseline(out, baseline)


def test_separate_devices_sizes_and_zero_variance_floors(tmp_path):
    other = "00:11:22:33:44:66"
    rows = [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")]
    rows += [row("2017-01-01T00:00:00Z", 8, 5000, device=other), row("2017-01-01T00:01:00Z", 8, 5000, device=other)]
    rows += [row("2017-01-01T00:00:00Z", width=300), row("2017-01-01T00:05:00Z", width=300)]
    profiles = train(write_features(tmp_path / "features.csv", rows))["profiles"]
    assert len(profiles) == 3
    indexed = {(p["device_id"], p["window_seconds"]): p for p in profiles}
    assert indexed[MAC, 60]["statistics"]["new_connection_count"]["threshold"] == 3
    assert indexed[MAC, 60]["statistics"]["byte_count"]["threshold"] == 1024
    assert indexed[other, 60]["statistics"]["byte_count"]["threshold"] == 5000
    assert all(p["statistics"]["byte_count"]["std"] == 0 for p in profiles)


@pytest.mark.parametrize("field,value", [
    ("byte_count", "-1"), ("new_connection_count", "nan"),
    ("destination_ips_json", '{"bad": 1}'), ("destination_ips_json", '["not-an-ip"]'),
    ("data_source_type", "unknown"), ("window_seconds", "120"),
    ("window_start_utc", "2017-01-01T00:00:01Z"),
    ("window_start_utc", "2017-01-01T00:00:00.000000001Z"),
])
def test_invalid_selected_rows_fail(tmp_path, field, value):
    rows = [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")]
    rows[0][field] = value
    with pytest.raises(CaptureError):
        train(write_features(tmp_path / "bad.csv", rows))


def test_duplicate_and_overlapping_sessions_rejected(tmp_path):
    rows = [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:00:00+00:00")]
    path = write_features(tmp_path / "duplicate.csv", rows)
    with pytest.raises(CaptureError, match="duplicate"):
        train(path)
    rows[1]["capture_id"] = "converted-copy-given-a-wrong-session-id"
    with pytest.raises(CaptureError, match="Overlapping"):
        train(write_features(path, rows))


def test_normal_provenance_mixed_sources_and_explicit_attack_labels(tmp_path):
    rows = [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")]
    path = write_features(tmp_path / "features.csv", rows)
    with pytest.raises(CaptureError, match="provenance"):
        train(path, normal_source="")
    rows[1]["data_source_type"] = "real"
    with pytest.raises(CaptureError, match="must not be mixed"):
        train(write_features(path, rows))
    for item in rows:
        item["data_source_type"] = "synthetic"
        item["is_anomaly"] = "false"
    rows[1]["is_anomaly"] = "true"
    with pytest.raises(CaptureError, match="anomalous"):
        train(write_features(path, rows, extra=("is_anomaly",)))


def test_minimum_boundary_and_config_errors(tmp_path):
    rows = [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")]
    path = write_features(tmp_path / "features.csv", rows)
    with pytest.raises(CaptureError, match="at least 30"):
        train(path, min_training_windows=30)
    with pytest.raises(CaptureError, match="cuts through"):
        train(path, start="2017-01-01T00:00:30Z")
    with pytest.raises(CaptureError, match="No complete"):
        train(path, start="2018-01-01", end="2018-01-02")
    for kwargs in ({"connection_sigma": float("nan")}, {"volume_sigma": -1}, {"min_training_windows": 1}, {"end": "2016-01-01"}):
        with pytest.raises(CaptureError):
            train(path, **kwargs)


def test_cli_baseline_and_failure_without_output(tmp_path, capsys):
    path = write_features(tmp_path / "features.csv", [row("2017-01-01T00:00:00Z"), row("2017-01-01T00:01:00Z")])
    output = tmp_path / "baseline.json"
    argv = ["train", "--features", str(path), "--start", "2017-01-01", "--end", "2017-01-02", "--normal-source", "Synthetic fixture", "--out", str(output)]
    assert main(argv) == 1
    assert "at least 30" in capsys.readouterr().err
    assert not output.exists()
    assert main(argv + ["--min-training-windows", "2"]) == 0
    assert json.loads(capsys.readouterr().out)["profiles"][0]["training_window_count"] == 2
