"""UI integration: real frozen replay, safe joins, conversion and local HTTP."""

import csv
from importlib.resources import files
import json
from pathlib import Path
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from scapy.layers.inet import IP, ICMP
from scapy.layers.l2 import Ether
from scapy.utils import PcapNgWriter

from iot_guardian.pcap_reader import CaptureError
from iot_guardian_ui.server import Application, make_server
from iot_guardian_ui.service import execute, evaluate_labels, resolve_input


def copy_demo(root):
    for name in ("evaluation_features.csv", "labels.csv", "baseline.json", "normal_training.csv"):
        (root / name).write_bytes(files("iot_guardian_ui").joinpath("demo/" + name).read_bytes())


def write_labels(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def label(**values):
    return {"capture_id": "sample", "device_id": "ec:1a:59:83:28:11",
            "window_start_utc": "2018-06-02T00:00:00Z", "window_seconds": "60",
            "label": "attack", **values}


def test_real_wemo_analysis_reproduces_frozen_results_without_changing_baseline(tmp_path):
    copy_demo(tmp_path)
    out = tmp_path / "new"; out.mkdir()
    baseline = (tmp_path / "baseline.json").read_bytes()
    messages = []
    result = execute(tmp_path, out, {"kind": "analyze", "input": "evaluation_features.csv",
                                   "baseline": "baseline.json", "labels": "labels.csv"}, messages.append)
    assert len(result["windows"]) == 1696 and len(result["alerts"]) == 419
    assert {k: result["metrics"][k] for k in ("TP", "FN", "FP", "TN")} == {"TP": 250, "FN": 9, "FP": 2, "TN": 1435}
    assert result["metrics"]["labels_without_predictions"] == 2
    assert result["summary"]["active_rules"] == [f"R{i}" for i in range(1, 9)]
    assert (tmp_path / "baseline.json").read_bytes() == baseline
    assert (out / "report.json").exists() and (out / "metrics.json").exists()
    assert not any("review" in w for w in result["windows"]), "Do not invent saved packet findings for new runs"
    assert messages


def test_ui_normal_training_requires_confirmation_and_preserves_heldout_guard(tmp_path):
    copy_demo(tmp_path)
    options = {"kind": "train", "input": "normal_training.csv", "normal_source": "UNSW supplied benign selection",
               "trusted_arp": "192.168.1.1=14:cc:20:51:33:ea", "normal_confirmed": False}
    out = tmp_path / "train"; out.mkdir()
    with pytest.raises(CaptureError, match="Confirm"):
        execute(tmp_path, out, options, lambda _: None)
    options["normal_confirmed"] = True
    result = execute(tmp_path, out, options, lambda _: None)
    assert result["baseline"]["profiles"][0]["training_window_count"] == 478
    assert result["baseline"]["schema_version"] == 6
    detect_out = tmp_path / "bad-score"; detect_out.mkdir()
    with pytest.raises(CaptureError, match="overlaps"):
        execute(tmp_path, detect_out, {"kind": "analyze", "input": "normal_training.csv", "baseline": "train/baseline.json"}, lambda _: None)


def test_labels_normalize_timezones_and_never_count_unknown_devices_as_normal(tmp_path):
    path = tmp_path / "labels.csv"
    write_labels(path, [label(window_start_utc="2018-06-02T01:00:00+01:00"),
                        label(window_start_utc="2018-06-02T00:01:00Z", label="benign"),
                        label(window_start_utc="2018-06-02T00:02:00Z", label="unknown")])
    windows = [{**label(), "is_anomaly": True},
               {**label(window_start_utc="2018-06-02T00:01:00Z"), "is_anomaly": None}]
    metrics = evaluate_labels(windows, path)
    assert metrics["TP"] == 1 and metrics["TN"] == 0
    assert metrics["excluded_unknown_or_unscored"] == 1
    assert metrics["labels_without_predictions"] == 1
    assert metrics["normal_false_positive_rate"] is None


@pytest.mark.parametrize("rows,match", [([label(), label()], "duplicate"),
    ([label(label="probably fine")], "Unsupported label"), ([label(label="")], "Unsupported label")])
def test_invalid_or_ambiguous_labels_rejected(tmp_path, rows, match):
    path = tmp_path / "labels.csv"; write_labels(path, rows)
    with pytest.raises(CaptureError, match=match):
        evaluate_labels([], path)


def test_pcapng_conversion_preserves_original_and_excludes_partial_edges(tmp_path):
    mac = "ec:1a:59:83:28:11"
    path = tmp_path / "capture.pcapng"
    with PcapNgWriter(str(path)) as writer:
        for stamp in (1, 60, 120, 180):
            packet = Ether(src=mac, dst="00:11:22:33:44:55") / IP() / ICMP(type=0)
            packet.time = stamp
            writer.write(packet)
    before = path.read_bytes()
    out = tmp_path / "out"; out.mkdir()
    # Only windows at seconds 60 and 120 are complete between first=1,last=180.
    from iot_guardian_ui.service import prepare_capture
    _, rows, info = prepare_capture(path, {"device_mac": mac, "capture_id": "original"}, out, lambda _: None)
    assert len(rows) == 2 and info["excluded_capture_edge_windows"] == 2
    assert info["converted"] and info["original_input_records"] == 4
    assert path.read_bytes() == before
    assert {r["capture_id"] for r in rows} == {"original"}


def test_workspace_escape_and_wrong_extension_rejected(tmp_path):
    outside = tmp_path.parent / "outside-guardian.json"; outside.write_text("{}")
    with pytest.raises(CaptureError, match="inside"):
        resolve_input(tmp_path, str(outside), {".json"})
    with pytest.raises(CaptureError, match="inside"):
        Application(tmp_path).browse("..")
    (tmp_path / "private.txt").write_text("not an input")
    with pytest.raises(CaptureError, match="existing"):
        resolve_input(tmp_path, "private.txt", {".csv"})


def test_frozen_badge_checks_real_source_hashes_and_detects_a_mismatch(tmp_path, monkeypatch):
    reference = json.loads(files("iot_guardian_ui").joinpath("demo/provenance.json").read_text())
    assert len(reference["detector_source_sha256"]) == 8
    app = Application(tmp_path)
    assert app.config()["engine_unchanged"] is True
    monkeypatch.setattr("iot_guardian_ui.server.digest", lambda _: "0" * 64)
    assert app.config()["engine_unchanged"] is False


def test_http_background_job_and_download_with_request_protection(tmp_path):
    server = make_server(tmp_path, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(base + "/") as response:
            assert b"IoT Guardian" in response.read()
            assert "frame-ancestors" in response.headers["Content-Security-Policy"]
        config = json.load(urlopen(base + "/api/config"))
        assert config["engine_unchanged"] is True
        options = {"kind": "analyze", "input": config["demo_features"],
                   "baseline": config["demo_baseline"], "labels": config["demo_labels"]}
        with pytest.raises(HTTPError) as rejected:
            urlopen(Request(base + "/api/jobs", data=json.dumps(options).encode(), method="POST"))
        assert rejected.value.code == 403
        request = Request(base + "/api/jobs", data=json.dumps(options).encode(),
                          headers={"X-Guardian-Token": config["token"], "Origin": base}, method="POST")
        job = json.load(urlopen(request))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = json.load(urlopen(base + "/api/jobs/" + job["id"]))
            if status["status"] != "running":
                break
            time.sleep(.05)
        assert status["status"] == "complete", status
        assert status["result"]["metrics"]["TP"] == 250
        assert "alerts.csv" in status["downloads"]
        with urlopen(base + "/api/jobs/" + job["id"] + "/download/alerts.csv") as response:
            assert response.read().startswith(b"capture_id,")
        with pytest.raises(HTTPError):
            urlopen(base + "/api/jobs/" + job["id"] + "/download/unknown.json")
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=3)
