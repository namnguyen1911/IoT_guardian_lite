"""UI orchestration, provenance and label evaluation; detector rules stay frozen."""

from collections import Counter
import csv
from datetime import timedelta
import hashlib
import json
import logging
from pathlib import Path
import struct

from scapy.utils import RawPcapNgReader

from iot_guardian.arp import parse_trusted_arguments
from iot_guardian.baseline import export_baseline, train_baseline, utc_boundary, _iso
from iot_guardian.detector import detect_features, export_detection
from iot_guardian.feature_extractor import extract_features, export_features, normalize_device_mac
from iot_guardian.pcap_reader import CaptureError, iter_capture_records


RULES = {
    "R1": ("New external destination", "An external IP was not seen during normal training."),
    "R2": ("Outgoing TCP starts", "More outgoing connection starts than the saved baseline allows."),
    "R3": ("Traffic volume", "More captured bytes than the saved baseline allows."),
    "R4": ("Incoming TCP SYNs", "More incoming connection requests than the saved baseline allows."),
    "R5": ("ARP identity conflict", "An ARP sender claim conflicts with an explicitly trusted mapping."),
    "R6": ("Incoming UDP packets", "More incoming UDP packets than the saved baseline allows."),
    "R7": ("Incoming echo requests", "More incoming IPv4 ICMP echo requests than the baseline allows."),
    "R8": ("Outgoing SNMP responses", "More decoded outgoing SNMP responses than the baseline allows."),
}


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def resolve_input(workspace, value, extensions):
    if not isinstance(value, str) or not value.strip():
        raise CaptureError("Choose an input file first.")
    path = Path(value.strip().strip('"'))
    path = (path if path.is_absolute() else workspace / path).resolve()
    if not path.is_relative_to(workspace):
        raise CaptureError("Choose a file inside the project folder. Use --workspace to select a different folder.")
    if not path.is_file() or path.suffix.lower() not in extensions:
        raise CaptureError("Choose an existing " + ", ".join(sorted(extensions)) + " file.")
    return path


def load_features(path):
    try:
        with Path(path).open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            fields = reader.fieldnames
            if not fields or len(set(fields)) != len(fields):
                raise CaptureError("The feature CSV needs unique column names.")
            rows = list(reader)
        if not rows or any(None in r or any(v is None for v in r.values()) for r in rows):
            raise CaptureError("The feature CSV is empty or has incomplete rows.")
        for r in rows:
            utc_boundary(r["window_start_utc"])
            int(r["window_seconds"])
        return rows
    except (OSError, UnicodeError, csv.Error, KeyError, ValueError) as exc:
        raise CaptureError(f"Cannot read feature CSV: {exc}") from exc


def row_key(row):
    timestamp = utc_boundary(row["window_start_utc"])
    width = int(row["window_seconds"])
    if not row["capture_id"].strip() or width not in (60, 300) or int(timestamp.timestamp()) % width:
        raise CaptureError("Minute keys need a nonempty capture ID and aligned 60- or 300-second windows.")
    return (row["capture_id"], normalize_device_mac(row["device_id"]), _iso(timestamp), width)


def evaluate_labels(windows, label_path):
    """Exact, normalized joins only; unknown labels/devices never become negatives."""
    accepted = {"normal": False, "benign": False, "normal_by_dataset_folder": False,
                "attack": True, "attack_period_overlap": True, "unknown": None}
    labels = {}
    try:
        with label_path.open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            required = {"capture_id", "device_id", "window_start_utc", "window_seconds", "label"}
            if not reader.fieldnames or not required.issubset(reader.fieldnames):
                raise CaptureError("Labels need capture_id, device_id, window_start_utc, window_seconds and label columns.")
            if len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise CaptureError("The label CSV contains duplicate columns.")
            for row in reader:
                if None in row or any(v is None for v in row.values()):
                    raise CaptureError("The label CSV contains an incomplete row.")
                key = row_key(row)
                if key in labels:
                    raise CaptureError("The label CSV contains duplicate minute keys.")
                label = row["label"].strip().lower()
                if label not in accepted:
                    raise CaptureError(f"Unsupported label '{label}'. Use normal, benign, attack or unknown.")
                labels[key] = (accepted[label], row)
    except (OSError, UnicodeError, csv.Error, KeyError, TypeError, ValueError) as exc:
        raise CaptureError(f"Cannot read labels: {exc}") from exc
    if not labels:
        raise CaptureError("The label CSV is empty.")
    counts = Counter(TP=0, FN=0, FP=0, TN=0)
    matched = set()
    for w in windows:
        key = row_key(w)
        if key not in labels:
            w["label"] = "unknown"
            continue
        matched.add(key)
        truth, row = labels[key]
        w["label"] = "unknown" if truth is None else "attack" if truth else "benign"
        w["annotation_boundary"] = row.get("attack_boundary", row.get("attack_boundary_minute", ""))
        if truth is None or w["is_anomaly"] is None:
            continue
        counts[("TP" if w["is_anomaly"] else "FN") if truth else ("FP" if w["is_anomaly"] else "TN")] += 1
    tp, fn, fp, tn = (counts[n] for n in ("TP", "FN", "FP", "TN"))
    ratio = lambda a, b: a / b if b else None
    return {**dict(counts), "attack_recall": ratio(tp, tp + fn),
            "normal_false_positive_rate": ratio(fp, fp + tn),
            "precision_selected_sample": ratio(tp, tp + fp),
            "accuracy_selected_sample": ratio(tp + tn, tp + fn + fp + tn),
            "F1_selected_sample": ratio(2 * tp, 2 * tp + fp + fn),
            "evaluated_minutes": tp + fn + fp + tn,
            "predictions_without_labels": len(windows) - len(matched),
            "labels_without_predictions": len(set(labels) - matched),
            "excluded_unknown_or_unscored": len(matched) - tp - fn - fp - tn,
            "definition": "Supplied minute labels, joined by capture/device/time/window. Not malicious-packet accuracy. Precision and accuracy depend on sample class balance."}


def prepare_capture(path, options, out, progress):
    mac = normalize_device_mac(options.get("device_mac", ""))
    capture_id = options.get("capture_id", "").strip()
    if not capture_id:
        raise CaptureError("Enter the original recording/session ID. Reuse it for converted copies.")
    progress("Checking capture format and timestamps")
    with path.open("rb") as f:
        magic = f.read(4)
    first = last = None
    original_records = 0
    working = path
    stat = path.stat()
    if magic == b"\x0a\x0d\x0d\x0a":
        working = out / "converted_device.pcap"
        selected = bytes.fromhex(mac.replace(":", ""))
        warnings = []

        class WarningCollector(logging.Handler):
            def emit(self, record):
                if record.levelno >= logging.WARNING:
                    warnings.append(record.getMessage())

        collector = WarningCollector()
        logger = logging.getLogger("scapy.runtime")
        logger.addHandler(collector)
        try:
            with RawPcapNgReader(str(path)) as reader, working.open("xb") as f:
                f.write(struct.pack("<IHHIIII", 0xa1b23c4d, 2, 4, 0, 0, 0xffffffff, 1))
                for raw, meta in reader:
                    original_records += 1
                    if meta.linktype != 1:
                        raise CaptureError("This recording includes a non-Ethernet link type; conversion cannot safely continue.")
                    ns, remainder = divmod(((meta.tshigh << 32) + meta.tslow) * 10**9, meta.tsresol)
                    if remainder:
                        raise CaptureError("Capture timestamp precision cannot be preserved.")
                    first = ns if first is None else min(first, ns)
                    last = ns if last is None else max(last, ns)
                    if len(raw) >= 14 and selected in (raw[:6], raw[6:12]):
                        sec, frac = divmod(ns, 10**9)
                        f.write(struct.pack("<IIII", sec, frac, len(raw), meta.wirelen))
                        f.write(raw)
                    if original_records % 1_000_000 == 0:
                        progress(f"Reading capture · {original_records:,} packets checked")
                if reader.f.tell() != stat.st_size or warnings:
                    raise CaptureError("The PCAPNG reader stopped early or reported warnings; no analysis was accepted.")
        finally:
            logger.removeHandler(collector)
    else:
        for ns, _, _ in iter_capture_records(path):
            original_records += 1
            first = ns if first is None else min(first, ns)
            last = ns if last is None else max(last, ns)
    if path.stat().st_size != stat.st_size or path.stat().st_mtime_ns != stat.st_mtime_ns:
        raise CaptureError("The input capture changed while it was being read.")
    progress("Creating device activity windows · large captures can take several minutes")
    rows, extraction = extract_features(working, device_mac=mac, capture_id=capture_id,
                                        window_seconds=int(options.get("window_seconds", 60)))
    complete = [r for r in rows if int(utc_boundary(r["window_start_utc"]).timestamp()) * 10**9 >= first
                and (int(utc_boundary(r["window_start_utc"]).timestamp()) + r["window_seconds"]) * 10**9 <= last]
    excluded = len(rows) - len(complete)
    if not complete:
        raise CaptureError("No complete active windows remain after excluding capture edges. Use a longer recording.")
    extraction.update({"original_input_records": original_records, "excluded_capture_edge_windows": excluded,
                       "original_path": str(path), "source_size_bytes": stat.st_size,
                       "source_mtime_ns": stat.st_mtime_ns, "converted": working != path,
                       "source_hash_policy": "Original size/mtime and full reader consumption; derived features and baseline use SHA-256."})
    extraction["warnings"].append(f"Excluded {excluded} partial capture-edge windows. Interior gaps remain unknown; no zeros were added.")
    feature_path = out / "features.csv"
    export_features(feature_path, complete)
    return feature_path, complete, extraction


def execute(workspace, out, options, progress):
    """Prepare new artifacts, then call the existing frozen training/detection API."""
    kind = options.get("kind")
    if kind not in ("analyze", "train"):
        raise CaptureError("Choose analysis or baseline training.")
    path = resolve_input(workspace, options.get("input"), {".csv", ".pcap", ".pcapng"})
    original_stat = path.stat()
    if path.suffix.lower() == ".csv":
        progress("Reading feature table")
        rows = load_features(path)
        features, extraction = path, {"excluded_capture_edge_windows": 0,
                                      "warnings": ["Imported feature rows retain their supplied coverage. Verify capture edges and normal eligibility at their source."]}
    else:
        features, rows, extraction = prepare_capture(path, options, out, progress)
    starts = [utc_boundary(r["window_start_utc"]) for r in rows]
    start = options.get("start", "").strip() or _iso(min(starts))
    end = options.get("end", "").strip() or _iso(max(utc_boundary(r["window_start_utc"]) + timedelta(seconds=int(r["window_seconds"])) for r in rows))
    _ = utc_boundary(start), utc_boundary(end)
    source = {"input": str(path), "features_sha256": digest(features), "selection_start": start,
              "selection_end": end, "extraction": extraction}
    if kind == "train":
        if options.get("normal_confirmed") is not True:
            raise CaptureError("Confirm that the selected training period is known normal before training.")
        normal_source = options.get("normal_source", "").strip()
        if not normal_source:
            raise CaptureError("Describe why the training period is considered normal.")
        progress("Learning a device baseline from the selected normal period")
        trusted = parse_trusted_arguments([v.strip() for v in options.get("trusted_arp", "").splitlines() if v.strip()])
        baseline = train_baseline(features, start=start, end=end, normal_source=normal_source,
                                  trusted_arp_mappings=trusted)
        export_baseline(out / "baseline.json", baseline)
        result = {"kind": "train", "title": "New device baseline", "baseline": baseline,
                  "summary": {"selected_window_count": baseline["training_provenance"]["selected_window_count"],
                              "flagged_window_count": 0, "warnings": baseline["warnings"] + extraction["warnings"]},
                  "windows": [], "alerts": [], "metrics": None, "source": source}
    else:
        baseline_path = resolve_input(workspace, options.get("baseline"), {".json"})
        baseline_hash = digest(baseline_path)
        progress("Applying saved rules · the baseline is not updated")
        alerts, windows, summary = detect_features(features, baseline_path, start=start, end=end)
        export_detection(out / "alerts.csv", out / "windows.csv", alerts, windows, summary)
        if digest(baseline_path) != baseline_hash:
            raise CaptureError("The baseline changed during analysis; results cannot be accepted.")
        metrics = None
        if options.get("labels", "").strip():
            progress("Comparing predictions with supplied minute labels")
            labels = resolve_input(workspace, options["labels"], {".csv"})
            metrics = evaluate_labels(windows, labels)
            source.update({"labels_sha256": digest(labels), "labels_path": str(labels)})
            (out / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        lookup = {row_key(r): r for r in rows}
        numeric = ("packet_count", "byte_count", "new_connection_count", "inbound_syn_count", "inbound_udp_count",
                   "inbound_icmp_echo_request_count", "outbound_snmp_response_count")
        for window in windows:
            row = lookup[row_key(window)]
            window["features"] = {name: int(row[name]) for name in numeric if name in row}
            window["rules"] = json.loads(window["triggered_rules_json"])
            window.setdefault("label", "unknown")
        summary["warnings"] += extraction["warnings"]
        result = {"kind": "analyze", "title": path.stem, "summary": summary, "windows": windows,
                  "alerts": alerts, "metrics": metrics, "source": source,
                  "baseline": json.loads(baseline_path.read_text(encoding="utf-8"))}
    if path.stat().st_size != original_stat.st_size or path.stat().st_mtime_ns != original_stat.st_mtime_ns:
        raise CaptureError("The source file changed during the operation.")
    (out / "report.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return result
