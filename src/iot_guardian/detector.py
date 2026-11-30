"""Baseline-supported rules for held-out feature windows; no baseline updates."""

import csv
from datetime import timedelta
import hashlib
import ipaddress
import json
import math
import platform
from pathlib import Path

from .baseline import REQUIRED_COLUMNS, _integer, _iso, utc_boundary
from .feature_extractor import normalize_device_mac
from .pcap_reader import CaptureError
from .arp import trusted_mappings, sender_claims


ALERT_COLUMNS = [
    "capture_id", "device_id", "window_start_utc", "window_seconds", "rule_id",
    "observed_value", "baseline_value", "threshold", "explanation", "evidence",
    "data_source_type",
]
WINDOW_COLUMNS = [
    "capture_id", "device_id", "window_start_utc", "window_seconds",
    "status", "is_anomaly", "triggered_rules_json", "data_source_type",
]


def _addresses(value):
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        raise CaptureError("Destination addresses must be a JSON list of IP strings.")
    try:
        return {str(ipaddress.ip_address(v)) for v in value}
    except ValueError as exc:
        raise CaptureError("Invalid destination IP address.") from exc


def _finite_nonnegative(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def _load_baseline(path):
    try:
        content = Path(path).read_bytes()
        baseline = json.loads(content)
    except (OSError, ValueError, UnicodeError) as exc:
        raise CaptureError(f"Cannot read baseline '{path}': {exc}") from exc
    try:
        if baseline["schema_version"] not in (1, 2, 3, 4, 5, 6) or not isinstance(baseline["profiles"], list) or not baseline["profiles"]:
            raise CaptureError("Unsupported or empty baseline schema.")
        profiles = {}
        intervals = {}
        for p in baseline["profiles"]:
            if p["schema_version"] != baseline["schema_version"]:
                raise CaptureError("Unsupported profile schema.")
            device = normalize_device_mac(p["device_id"])
            width = p["window_seconds"]
            if isinstance(width, bool) or not isinstance(width, int) or width not in (60, 300):
                raise CaptureError("Unsupported baseline window size.")
            key = (device, width)
            if key in profiles:
                raise CaptureError("Duplicate device/window-size baseline profile.")
            known = _addresses(p["known_destination_ips"])
            for feature in (("new_connection_count", "byte_count")
                            + (("inbound_syn_count",) if p["schema_version"] >= 2 else ())
                            + (("inbound_udp_count",) if p["schema_version"] >= 4 else ())
                            + (("inbound_icmp_echo_request_count",) if p["schema_version"] >= 5 else ())
                            + (("outbound_snmp_response_count",) if p["schema_version"] >= 6 else ())):
                stats = p["statistics"][feature]
                if any(not _finite_nonnegative(stats[name]) for name in ("mean", "std", "threshold")):
                    raise CaptureError("Baseline statistics and thresholds must be finite and nonnegative.")
            if p["schema_version"] == 3 or (p["schema_version"] >= 4 and "trusted_arp_mappings" in p):
                trusted = trusted_mappings(p["trusted_arp_mappings"])
                evidence = p["training_arp_claim_counts"]
                if not trusted or not isinstance(evidence, dict) or set(evidence) != set(trusted):
                    raise CaptureError("R5 baseline requires explicit mappings and training evidence.")
                if any(isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in evidence.values()):
                    raise CaptureError("R5 training evidence counts must be positive integers.")
                p = {**p, "trusted_arp_mappings": trusted}
            start, end = utc_boundary(p["training_start_utc"]), utc_boundary(p["training_end_utc"])
            if start >= end:
                raise CaptureError("Invalid baseline training interval.")
            if not isinstance(p["training_windows"], list) or not p["training_windows"]:
                raise CaptureError("Baseline must include training window provenance.")
            if len(p["training_windows"]) != p["training_window_count"]:
                raise CaptureError("Baseline training window count disagrees with provenance.")
            for trained in p["training_windows"]:
                timestamp = utc_boundary(trained["window_start_utc"])
                if not trained["capture_id"] or timestamp < start or timestamp + timedelta(seconds=width) > end:
                    raise CaptureError("Invalid baseline training window provenance.")
            profiles[key] = {"profile": p, "known": known}
            intervals.setdefault(device, []).append((start, end))
        return profiles, intervals, hashlib.sha256(content).hexdigest()
    except (KeyError, TypeError, AttributeError) as exc:
        raise CaptureError("Malformed baseline: required fields are missing or invalid.") from exc


def detect_features(features, baseline_path, *, start, end, allow_destinations=()):
    """Score selected complete windows without tuning or modifying the baseline."""
    start_time, end_time = utc_boundary(start), utc_boundary(end)
    if start_time >= end_time:
        raise CaptureError("Detection start must precede the exclusive end.")
    try:
        allowlist = [ipaddress.ip_network(value, strict=False) for value in allow_destinations]
    except ValueError as exc:
        raise CaptureError("Allowlisted destinations must be valid IP addresses or CIDR networks.") from exc
    profiles, training_intervals, baseline_hash = _load_baseline(baseline_path)
    inbound_enabled = any(m["profile"]["schema_version"] >= 2 for m in profiles.values())
    arp_enabled = any(m["profile"]["schema_version"] >= 3 and m["profile"].get("trusted_arp_mappings") for m in profiles.values())
    udp_enabled = any(m["profile"]["schema_version"] >= 4 for m in profiles.values())
    icmp_enabled = any(m["profile"]["schema_version"] >= 5 for m in profiles.values())
    snmp_enabled = any(m["profile"]["schema_version"] >= 6 for m in profiles.values())
    active_rules = ("R1", "R2", "R3", "R4") if inbound_enabled else ("R1", "R2", "R3")
    if arp_enabled:
        active_rules += ("R5",)
    if udp_enabled:
        active_rules += ("R6",)
    if icmp_enabled:
        active_rules += ("R7",)
    if snmp_enabled:
        active_rules += ("R8",)
    alerts, windows = [], []
    seen = set()
    selected_intervals = {}
    total = 0
    features = Path(features)
    try:
        with features.open("rb") as raw:
            feature_hash = hashlib.file_digest(raw, "sha256").hexdigest()
        with features.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
                raise CaptureError("Feature CSV is missing required detector columns.")
            if len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise CaptureError("Feature CSV contains duplicate column names.")
            if inbound_enabled and "inbound_syn_count" not in reader.fieldnames:
                raise CaptureError("R4 baseline requires inbound_syn_count; re-extract the scoring captures.")
            if arp_enabled and "arp_sender_claims_json" not in reader.fieldnames:
                raise CaptureError("R5 baseline requires arp_sender_claims_json; re-extract the scoring captures.")
            if udp_enabled and "inbound_udp_count" not in reader.fieldnames:
                raise CaptureError("R6 baseline requires inbound_udp_count; re-extract the scoring captures.")
            if icmp_enabled and "inbound_icmp_echo_request_count" not in reader.fieldnames:
                raise CaptureError("R7 baseline requires inbound_icmp_echo_request_count; re-extract the scoring captures.")
            if snmp_enabled and "outbound_snmp_response_count" not in reader.fieldnames:
                raise CaptureError("R8 baseline requires outbound_snmp_response_count; re-extract the scoring captures.")
            for line, row in enumerate(reader, start=2):
                total += 1
                if None in row or any(row.get(k) is None for k in REQUIRED_COLUMNS):
                    raise CaptureError(f"CSV row {line}: wrong number of fields.")
                timestamp = utc_boundary(row["window_start_utc"])
                width = _integer(row["window_seconds"], "window_seconds", line)
                if width not in (60, 300) or int(timestamp.timestamp()) % width:
                    raise CaptureError(f"CSV row {line}: unsupported or unaligned window.")
                window_end = timestamp + timedelta(seconds=width)
                if timestamp >= end_time or window_end <= start_time:
                    continue
                if timestamp < start_time or window_end > end_time:
                    raise CaptureError(f"CSV row {line}: detection boundary cuts through a window.")
                device = normalize_device_mac(row["device_id"])
                capture = row["capture_id"].strip()
                source = row["data_source_type"]
                if not capture or source not in ("real", "synthetic"):
                    raise CaptureError(f"CSV row {line}: invalid capture ID or source type.")
                key = (capture, device, timestamp, width)
                if key in seen:
                    raise CaptureError(f"CSV row {line}: duplicate capture/device/window key.")
                seen.add(key)
                selected_intervals.setdefault((device, width), []).append((timestamp, window_end))
                # Conservatively reject the entire training span even under renamed
                # capture IDs or a different requested bin width.
                if any(timestamp < train_end and window_end > train_start for train_start, train_end in training_intervals.get(device, [])):
                    raise CaptureError(f"CSV row {line}: scoring overlaps the device's training period.")
                connections = _integer(row["new_connection_count"], "new_connection_count", line)
                byte_count = _integer(row["byte_count"], "byte_count", line)
                inbound_syn = _integer(row["inbound_syn_count"], "inbound_syn_count", line) if inbound_enabled else None
                arp_claims = sender_claims(row["arp_sender_claims_json"]) if arp_enabled else {}
                inbound_udp = _integer(row["inbound_udp_count"], "inbound_udp_count", line) if udp_enabled else None
                inbound_icmp = _integer(row["inbound_icmp_echo_request_count"], "inbound_icmp_echo_request_count", line) if icmp_enabled else None
                outbound_snmp = _integer(row["outbound_snmp_response_count"], "outbound_snmp_response_count", line) if snmp_enabled else None
                try:
                    destinations = _addresses(json.loads(row["destination_ips_json"]))
                except ValueError as exc:
                    raise CaptureError(f"CSV row {line}: invalid destination JSON.") from exc
                base = {"capture_id": capture, "device_id": device,
                        "window_start_utc": _iso(timestamp), "window_seconds": width,
                        "data_source_type": source}
                match = profiles.get((device, width))
                if match is None:
                    if device in training_intervals:
                        raise CaptureError(f"No matching {width}-second baseline for known device {device}.")
                    windows.append({**base, "status": "unknown_device_for_review", "is_anomaly": None,
                                    "triggered_rules_json": "[]"})
                    continue
                profile, known = match["profile"], match["known"]
                triggered = []

                def alert(rule, observed, baseline_value, threshold, explanation, evidence):
                    triggered.append(rule)
                    alerts.append({**base, "rule_id": rule, "observed_value": observed,
                                   "baseline_value": baseline_value, "threshold": threshold,
                                   "explanation": explanation, "evidence": json.dumps(evidence, sort_keys=True)})

                novel = []
                for destination in sorted(destinations - known):
                    address = ipaddress.ip_address(destination)
                    if (not address.is_global or address.is_multicast or address.is_unspecified
                            or address.is_reserved or address.is_loopback or address.is_link_local):
                        continue
                    if any(address.version == network.version and address in network for network in allowlist):
                        continue
                    novel.append(destination)
                if novel:
                    alert("R1", len(novel), 0, 0,
                          "Outbound destination IPs were not observed during training; review legitimate service changes.",
                          {"new_destination_ips": novel, "known_destination_count": len(known)})
                for rule, feature, observed, unit in (
                    ("R2", "new_connection_count", connections, "outbound TCP starts"),
                    ("R3", "byte_count", byte_count, "captured bytes"),
                ) + ((("R4", "inbound_syn_count", inbound_syn, "inbound TCP SYN packets"),) if inbound_enabled else ()):
                    stats = profile["statistics"][feature]
                    if observed > stats["threshold"]:
                        alert(rule, observed, stats["mean"], stats["threshold"],
                              f"{observed} {unit} exceed the saved threshold {stats['threshold']}; review this window.",
                              {"feature": feature, "training_mean": stats["mean"], "training_std": stats["std"]})
                if arp_enabled:
                    conflicts = [
                        {"ip": ip, "expected_mac": profile["trusted_arp_mappings"][ip], "observed_mac": mac, "count": count}
                        for (ip, mac), count in sorted(arp_claims.items())
                        if ip in profile["trusted_arp_mappings"] and mac != profile["trusted_arp_mappings"][ip]
                    ]
                    if conflicts:
                        alert("R5", sum(c["count"] for c in conflicts), 0, 0,
                              "ARP sender claims conflict with a saved trusted mapping; verify identity changes.",
                              {"conflicts": conflicts, "mapping_policy": "explicit configuration; never updated from scoring traffic"})
                if udp_enabled:
                    stats = profile["statistics"]["inbound_udp_count"]
                    if inbound_udp > stats["threshold"]:
                        alert("R6", inbound_udp, stats["mean"], stats["threshold"],
                              f"{inbound_udp} inbound UDP packets exceed the saved threshold {stats['threshold']}; review this window.",
                              {"feature": "inbound_udp_count", "training_mean": stats["mean"], "training_std": stats["std"]})
                if icmp_enabled:
                    stats = profile["statistics"]["inbound_icmp_echo_request_count"]
                    if inbound_icmp > stats["threshold"]:
                        alert("R7", inbound_icmp, stats["mean"], stats["threshold"],
                              f"{inbound_icmp} inbound IPv4 ICMP echo requests exceed the saved threshold {stats['threshold']}; review this window.",
                              {"feature": "inbound_icmp_echo_request_count", "training_mean": stats["mean"], "training_std": stats["std"],
                               "scope": "IPv4 ICMP type 8 code 0 only; high request count does not identify a specific exploit"})
                if snmp_enabled:
                    stats = profile["statistics"]["outbound_snmp_response_count"]
                    if outbound_snmp > stats["threshold"]:
                        alert("R8", outbound_snmp, stats["mean"], stats["threshold"],
                              "Unusual outgoing SNMP response activity; review legitimate management as well as attack traffic.",
                              {"feature": "outbound_snmp_response_count", "training_mean": stats["mean"], "training_std": stats["std"],
                               "scope": "decoded plain SNMPv1/v2c UDP responses, including local destinations; not confirmed attacks"})
                windows.append({**base, "status": "anomaly_for_review" if triggered else "no_rule_triggered",
                                "is_anomaly": bool(triggered), "triggered_rules_json": json.dumps(triggered)})
    except (OSError, UnicodeError, csv.Error) as exc:
        raise CaptureError(f"Cannot read feature CSV '{features}': {exc}") from exc
    if not windows:
        raise CaptureError("No complete feature windows fall in the scoring interval.")
    if len({w["data_source_type"] for w in windows}) != 1:
        raise CaptureError("Score real and synthetic windows separately; selected sources are mixed.")
    for intervals in selected_intervals.values():
        intervals.sort()
        if any(current[0] < previous[1] for previous, current in zip(intervals, intervals[1:])):
            raise CaptureError("Overlapping scoring windows; check duplicate or converted captures.")
    sort_key = lambda r: (r["window_start_utc"], r["device_id"], r["window_seconds"], r["capture_id"])
    windows.sort(key=sort_key)
    alerts.sort(key=lambda r: (*sort_key(r), r["rule_id"]))
    summary = {
        "schema_version": 6 if snmp_enabled else 5 if icmp_enabled else 4 if udp_enabled else 3 if arp_enabled else 2 if inbound_enabled else 1, "python_version": platform.python_version(),
        "active_rules": list(active_rules),
        "features_path": str(features), "features_sha256": feature_hash,
        "baseline_path": str(baseline_path), "baseline_sha256": baseline_hash,
        "selection_start_utc": _iso(start_time), "selection_end_utc_exclusive": _iso(end_time),
        "input_window_count": total, "selected_window_count": len(windows),
        "scored_known_window_count": sum(w["is_anomaly"] is not None for w in windows),
        "unknown_device_window_count": sum(w["is_anomaly"] is None for w in windows),
        "flagged_window_count": sum(w["is_anomaly"] is True for w in windows),
        "alert_count": len(alerts), "rule_alert_counts": {rule: sum(a["rule_id"] == rule for a in alerts) for rule in active_rules},
        "data_source_type": windows[0]["data_source_type"],
        "destination_policy": "novel global unicast IPs only; excludes non-global, multicast, unspecified, reserved, loopback and link-local addresses",
        "allow_destinations": sorted({str(network) for network in allowlist}),
        "warnings": [
            "Alerts describe deviations, not confirmed attacks; no trustworthy ground-truth labels were evaluated.",
            "Unknown devices have null predictions and are excluded from rule-positive windows.",
            "Only active windows are scored; no zero rows are inferred for missing periods.",
            "Thresholds and destination sets are read from the baseline unchanged; no tuning is performed.",
            "Global-address classification follows the installed Python ipaddress library; external DNS is not automatically exempt.",
        ],
    }
    if not inbound_enabled:
        summary["warnings"].append("Legacy baseline: R4 inbound SYN detection is disabled; retrain from newly extracted features to enable it.")
    if not arp_enabled:
        summary["warnings"].append("R5 ARP conflict detection is disabled; train with explicit evidenced trusted mappings to enable it.")
    if not udp_enabled:
        summary["warnings"].append("R6 incoming UDP detection is disabled; retrain from newly extracted features to enable it.")
    if not icmp_enabled:
        summary["warnings"].append("R7 incoming IPv4 echo-request detection is disabled; retrain from newly extracted features to enable it.")
    if not snmp_enabled:
        summary["warnings"].append("R8 outgoing SNMP response detection is disabled; retrain from newly extracted features to enable it.")
    return alerts, windows, summary


def export_detection(alert_path, window_path, alerts, windows, summary):
    """Write new alert/window CSVs and a provenance sidecar; preserve existing work."""
    alert_path, window_path = Path(alert_path), Path(window_path)
    metadata_path = alert_path.with_suffix(".metadata.json")
    paths = (alert_path, window_path, metadata_path)
    if len({p.resolve() for p in paths}) != 3:
        raise CaptureError("Alert, window, and metadata output paths must be distinct.")
    if any(p.exists() for p in paths):
        raise CaptureError("A detection output already exists; choose new output paths.")
    try:
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
        for path, columns, rows in ((alert_path, ALERT_COLUMNS, alerts), (window_path, WINDOW_COLUMNS, windows)):
            with path.open("x", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
                writer.writeheader()
                for row in rows:
                    writer.writerow({k: str(v).lower() if isinstance(v, bool) else v for k, v in row.items()})
        with metadata_path.open("x", encoding="utf-8") as stream:
            json.dump({**summary, "alerts_path": str(alert_path), "windows_path": str(window_path)}, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
    except OSError as exc:
        raise CaptureError(f"Cannot write detection outputs: {exc}") from exc
    return str(metadata_path)
