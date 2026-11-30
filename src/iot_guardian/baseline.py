"""Explainable normal-only baselines with explicit time selection and provenance."""

from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import io
import json
import math
from pathlib import Path
import re
from statistics import mean, pstdev

from .feature_extractor import normalize_device_mac
from .pcap_reader import CaptureError
from .arp import trusted_mappings, sender_claims


REQUIRED_COLUMNS = {
    "capture_id", "device_id", "window_start_utc", "window_seconds",
    "byte_count", "new_connection_count", "destination_ips_json", "data_source_type",
}


def utc_boundary(value):
    """Date-only input means midnight UTC; datetime input needs an offset."""
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError("timezone missing")
        if re.search(r"[.,]\d*[1-9]\d*(?:Z|[+-]\d\d:\d\d)$", value):
            raise ValueError("fractional boundary")
        if result.microsecond:
            raise ValueError("fractional boundary")
        return result.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError) as exc:
        raise CaptureError(f"Invalid time '{value}': use YYYY-MM-DD or an ISO timestamp with timezone and whole seconds.") from exc


def _iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _integer(value, field, line):
    if not isinstance(value, str) or not re.fullmatch(r"\d+", value):
        raise CaptureError(f"CSV row {line}: {field} must be a nonnegative integer.")
    try:
        return int(value)
    except ValueError as exc:
        raise CaptureError(f"CSV row {line}: invalid integer in {field}.") from exc


def _statistics(values, sigma, floor):
    average = mean(values)
    std = pstdev(values)
    threshold = max(floor, average + sigma * std)
    if not all(math.isfinite(value) for value in (average, std, threshold)):
        raise CaptureError("Nonfinite baseline statistics; input counts are too large.")
    return {"mean": average, "std": std, "threshold": threshold}


def train_baseline(features, *, start, end, normal_source, min_training_windows=30,
                   connection_sigma=3.0, volume_sigma=3.0,
                   min_connection_threshold=3, min_volume_threshold_bytes=1024,
                   inbound_syn_sigma=3.0, min_inbound_syn_threshold=3,
                   trusted_arp_mappings=None, udp_sigma=3.0, min_inbound_udp_threshold=3,
                   icmp_echo_sigma=3.0, min_inbound_icmp_echo_threshold=3,
                   snmp_response_sigma=3.0, min_outbound_snmp_response_threshold=3):
    """Select complete windows in [start,end) and train separate device/size groups.

    normal_source is an explicit provenance statement, not an inferred label.
    No selected data may mix real and synthetic records. Unselected destination
    and count values are never used to construct profiles.
    """
    start_time, end_time = utc_boundary(start), utc_boundary(end)
    trusted = trusted_mappings({} if trusted_arp_mappings is None else trusted_arp_mappings)
    if start_time >= end_time:
        raise CaptureError("Training start must precede the exclusive training end.")
    if not normal_source or not normal_source.strip():
        raise CaptureError("Provide normal-data provenance; unknown-status traffic must not be silently treated as normal.")
    if isinstance(min_training_windows, bool) or not isinstance(min_training_windows, int) or min_training_windows < 2:
        raise CaptureError("Minimum training windows must be an integer of at least 2.")
    settings = (connection_sigma, volume_sigma, min_connection_threshold, min_volume_threshold_bytes,
                inbound_syn_sigma, min_inbound_syn_threshold, udp_sigma, min_inbound_udp_threshold,
                icmp_echo_sigma, min_inbound_icmp_echo_threshold,
                snmp_response_sigma, min_outbound_snmp_response_threshold)
    if any(not isinstance(v, (int, float)) or isinstance(v, bool) or not math.isfinite(v) or v < 0 for v in settings):
        raise CaptureError("Sigma multipliers and threshold floors must be finite and nonnegative.")
    features = Path(features)
    groups = defaultdict(list)
    seen_keys = set()
    total = 0
    try:
        with features.open("rb") as raw:
            source_hash = hashlib.file_digest(raw, "sha256").hexdigest()
            raw.seek(0)
            # Read the exact hashed file through a text wrapper.
            text = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
            reader = csv.DictReader(text)
            if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
                raise CaptureError("Feature CSV is missing required baseline columns.")
            if len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise CaptureError("Feature CSV contains duplicate column names.")
            has_inbound_syn = "inbound_syn_count" in reader.fieldnames
            has_inbound_udp = "inbound_udp_count" in reader.fieldnames
            has_inbound_icmp = "inbound_icmp_echo_request_count" in reader.fieldnames
            has_snmp = "outbound_snmp_response_count" in reader.fieldnames
            if has_snmp and not has_inbound_icmp:
                raise CaptureError("R8 features require inbound_icmp_echo_request_count; re-extract captures.")
            if has_inbound_icmp and not has_inbound_udp:
                raise CaptureError("R7 features require inbound_udp_count as well; re-extract captures.")
            if has_inbound_udp and not has_inbound_syn:
                raise CaptureError("R6 features require inbound_syn_count as well; re-extract captures.")
            if trusted and (not has_inbound_syn or "arp_sender_claims_json" not in reader.fieldnames):
                raise CaptureError("R5 training requires inbound_syn_count and arp_sender_claims_json; re-extract captures.")
            schema = 6 if has_snmp else 5 if has_inbound_icmp else 4 if has_inbound_udp else 3 if trusted else 2 if has_inbound_syn else 1
            for line, row in enumerate(reader, start=2):
                total += 1
                if None in row or any(row.get(key) is None for key in REQUIRED_COLUMNS):
                    raise CaptureError(f"CSV row {line}: wrong number of fields.")
                capture_id = row["capture_id"].strip()
                if not capture_id:
                    raise CaptureError(f"CSV row {line}: capture_id is empty.")
                device = normalize_device_mac(row["device_id"])
                timestamp = utc_boundary(row["window_start_utc"])
                width = _integer(row["window_seconds"], "window_seconds", line)
                if width not in (60, 300) or int(timestamp.timestamp()) % width:
                    raise CaptureError(f"CSV row {line}: unsupported or unaligned window.")
                key = (capture_id, device, timestamp, width)
                if key in seen_keys:
                    raise CaptureError(f"CSV row {line}: duplicate capture/device/window key.")
                seen_keys.add(key)
                window_end = timestamp + timedelta(seconds=width)
                if timestamp >= end_time or window_end <= start_time:
                    continue
                if timestamp < start_time or window_end > end_time:
                    raise CaptureError(f"CSV row {line}: training boundary cuts through a window.")
                source_type = row["data_source_type"]
                if source_type not in ("real", "synthetic"):
                    raise CaptureError(f"CSV row {line}: missing/invalid real or synthetic marker.")
                try:
                    destinations = json.loads(row["destination_ips_json"])
                    if not isinstance(destinations, list) or any(not isinstance(v, str) for v in destinations):
                        raise ValueError("expected address list")
                    destinations = {str(ipaddress.ip_address(v)) for v in destinations}
                except (ValueError, TypeError) as exc:
                    raise CaptureError(f"CSV row {line}: invalid destination IP list.") from exc
                # Separate explicit normal provenance from any contradictory labels.
                if "is_anomaly" in row and (row["is_anomaly"] or "").strip().lower() not in ("0", "false"):
                    raise CaptureError(f"CSV row {line}: selected row is anomalous or has an unknown anomaly label.")
                groups[(device, width)].append({
                    "capture_id": capture_id, "start": timestamp, "end": window_end,
                    "bytes": _integer(row["byte_count"], "byte_count", line),
                    "connections": _integer(row["new_connection_count"], "new_connection_count", line),
                    "inbound_syn": _integer(row["inbound_syn_count"], "inbound_syn_count", line) if has_inbound_syn else None,
                    "inbound_udp": _integer(row["inbound_udp_count"], "inbound_udp_count", line) if has_inbound_udp else None,
                    "inbound_icmp_echo": _integer(row["inbound_icmp_echo_request_count"], "inbound_icmp_echo_request_count", line) if has_inbound_icmp else None,
                    "outbound_snmp": _integer(row["outbound_snmp_response_count"], "outbound_snmp_response_count", line) if has_snmp else None,
                    "arp_claims": sender_claims(row["arp_sender_claims_json"]) if trusted else {},
                    "destinations": destinations, "data_source_type": source_type,
                })
    except (OSError, UnicodeError, csv.Error) as exc:
        raise CaptureError(f"Cannot read feature CSV '{features}': {exc}") from exc
    if not groups:
        raise CaptureError("No complete feature windows fall in the training interval.")
    source_types = {r["data_source_type"] for records in groups.values() for r in records}
    if len(source_types) != 1:
        raise CaptureError("Real and synthetic training data must not be mixed in a baseline file.")
    profiles = []
    for (device, width), records in sorted(groups.items()):
        records.sort(key=lambda r: (r["start"], r["capture_id"]))
        if len(records) < min_training_windows:
            raise CaptureError(f"Device {device}, {width}s: only {len(records)} training windows; at least {min_training_windows} required.")
        # Even different capture IDs must not introduce overlapping device windows.
        for previous, current in zip(records, records[1:]):
            if current["start"] < previous["end"]:
                raise CaptureError(f"Overlapping training windows for device {device}; check duplicate or converted captures.")
        training_claims = {}
        for address, expected in trusted.items():
            count = 0
            for record in records:
                for (ip, mac), observed in record["arp_claims"].items():
                    if ip == address:
                        if mac != expected:
                            raise CaptureError(f"Conflicting training ARP claim for {address}; review trusted mapping and normal eligibility.")
                        count += observed
            if not count:
                raise CaptureError(f"No training ARP sender evidence for trusted IP {address}; mapping not installed.")
            training_claims[address] = count
        profiles.append({
            "schema_version": schema, "device_id": device, "window_seconds": width,
            **({"trusted_arp_mappings": trusted.copy(), "training_arp_claim_counts": training_claims} if trusted else {}),
            "training_capture_ids": sorted({r["capture_id"] for r in records}),
            "training_start_utc": _iso(records[0]["start"]),
            "training_end_utc": _iso(max(r["end"] for r in records)),
            "training_window_count": len(records),
            "known_destination_ips": sorted(set().union(*(r["destinations"] for r in records))),
            "statistics": {
                "new_connection_count": _statistics([r["connections"] for r in records], connection_sigma, min_connection_threshold),
                "byte_count": _statistics([r["bytes"] for r in records], volume_sigma, min_volume_threshold_bytes),
                **({"inbound_syn_count": _statistics([r["inbound_syn"] for r in records], inbound_syn_sigma, min_inbound_syn_threshold)} if has_inbound_syn else {}),
                **({"inbound_udp_count": _statistics([r["inbound_udp"] for r in records], udp_sigma, min_inbound_udp_threshold)} if has_inbound_udp else {}),
                **({"inbound_icmp_echo_request_count": _statistics([r["inbound_icmp_echo"] for r in records], icmp_echo_sigma, min_inbound_icmp_echo_threshold)} if has_inbound_icmp else {}),
                **({"outbound_snmp_response_count": _statistics([r["outbound_snmp"] for r in records], snmp_response_sigma, min_outbound_snmp_response_threshold)} if has_snmp else {}),
            },
            "training_windows": [{"capture_id": r["capture_id"], "window_start_utc": _iso(r["start"])} for r in records],
        })
    warnings = [
        "Normal eligibility is based on the supplied provenance statement, not verified by the trainer.",
        "Statistics describe active windows only; absent windows were not added as zeros.",
        "Short or sparse baselines can miss periodic behavior; window count does not establish continuous coverage.",
        "Thresholds are initial configurable assumptions, not validated attack-detection guarantees.",
    ]
    if not has_inbound_syn:
        warnings.append("Legacy features lack inbound_syn_count: R4 is not trained; re-extract captures to enable it.")
    if not trusted:
        warnings.append("R5 is disabled: no explicit trusted ARP mappings were supplied.")
    if not has_inbound_udp:
        warnings.append("R6 is disabled: features lack inbound_udp_count; re-extract to enable it.")
    if not has_inbound_icmp:
        warnings.append("R7 is disabled: features lack inbound_icmp_echo_request_count; re-extract to enable it.")
    if not has_snmp:
        warnings.append("R8 is disabled: features lack outbound_snmp_response_count; re-extract to enable it.")
    return {
        "schema_version": schema,
        "training_provenance": {
            "features_path": str(features), "features_sha256": source_hash,
            "normal_source": normal_source.strip(), "data_source_type": next(iter(source_types)),
            "selection_start_utc": _iso(start_time), "selection_end_utc_exclusive": _iso(end_time),
            "input_window_count": total,
            "selected_window_count": sum(p["training_window_count"] for p in profiles),
            "excluded_window_count": total - sum(p["training_window_count"] for p in profiles),
        },
        "configuration": {
            "min_training_windows": min_training_windows,
            "connection_sigma": connection_sigma, "volume_sigma": volume_sigma,
            "min_connection_threshold": min_connection_threshold,
            "min_volume_threshold_bytes": min_volume_threshold_bytes,
            **({"inbound_syn_sigma": inbound_syn_sigma, "min_inbound_syn_threshold": min_inbound_syn_threshold} if has_inbound_syn else {}),
            **({"udp_sigma": udp_sigma, "min_inbound_udp_threshold": min_inbound_udp_threshold} if has_inbound_udp else {}),
            **({"icmp_echo_sigma": icmp_echo_sigma, "min_inbound_icmp_echo_threshold": min_inbound_icmp_echo_threshold} if has_inbound_icmp else {}),
            **({"snmp_response_sigma": snmp_response_sigma, "min_outbound_snmp_response_threshold": min_outbound_snmp_response_threshold} if has_snmp else {}),
            "threshold_method": "max(floor, mean + sigma * population_std)",
            "threshold_trigger": "observed > threshold",
            "zero_variance_fallback": "max(floor, mean)",
            **({"trusted_arp_mappings": trusted, "arp_conflict_threshold": 0} if trusted else {}),
        },
        "profiles": profiles, "warnings": warnings,
    }


def export_baseline(path, baseline):
    path = Path(path)
    try:
        content = json.dumps(baseline, indent=2, sort_keys=True, allow_nan=False) + "\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as output:
            output.write(content)
    except OSError as exc:
        raise CaptureError(f"Cannot write baseline '{path}': {exc.strerror or exc}") from exc
