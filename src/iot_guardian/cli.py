"""Command-line entry point."""

import argparse
import json
import sys
from pathlib import Path

from .pcap_reader import CaptureError, inspect_capture
from .feature_extractor import extract_features, export_features
from .baseline import train_baseline, export_baseline
from .detector import detect_features, export_detection
from .arp import parse_trusted_arguments


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline IoT traffic metadata inspection")
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Inspect a classic Ethernet PCAP")
    inspect.add_argument("--pcap", required=True, help="Path to a local capture")
    extract = commands.add_parser("extract", help="Export active per-device time windows to CSV")
    extract.add_argument("--pcap", required=True, help="Classic Ethernet PCAP")
    extract.add_argument("--device-mac", required=True, help="Verified endpoint MAC; not a gateway or broadcast MAC")
    extract.add_argument("--capture-id", required=True, help="Original session ID; use the same ID for converted copies")
    extract.add_argument("--window", type=int, choices=(60, 300), default=60, help="Window width in seconds")
    extract.add_argument("--out", required=True, help="New output CSV path (existing files are preserved)")
    extract.add_argument("--data-source-type", choices=("real", "synthetic"), default="real")
    train = commands.add_parser("train", help="Train per-device baselines from explicitly normal feature windows")
    train.add_argument("--features", required=True, help="Feature CSV")
    train.add_argument("--start", required=True, help="Inclusive training boundary (UTC date or timestamp with offset)")
    train.add_argument("--end", required=True, help="Exclusive training boundary")
    train.add_argument("--normal-source", required=True, help="Evidence/assumption establishing normal-only eligibility")
    train.add_argument("--out", required=True, help="New baseline JSON path")
    train.add_argument("--min-training-windows", type=int, default=30)
    train.add_argument("--connection-sigma", type=float, default=3.0)
    train.add_argument("--volume-sigma", type=float, default=3.0)
    train.add_argument("--min-connection-threshold", type=float, default=3)
    train.add_argument("--min-volume-threshold-bytes", type=float, default=1024)
    train.add_argument("--inbound-syn-sigma", type=float, default=3.0)
    train.add_argument("--min-inbound-syn-threshold", type=float, default=3)
    train.add_argument("--udp-sigma", type=float, default=3.0)
    train.add_argument("--min-inbound-udp-threshold", type=float, default=3)
    train.add_argument("--icmp-echo-sigma", type=float, default=3.0)
    train.add_argument("--min-inbound-icmp-echo-threshold", type=float, default=3)
    train.add_argument("--snmp-response-sigma", type=float, default=3.0)
    train.add_argument("--min-outbound-snmp-response-threshold", type=float, default=3)
    train.add_argument("--trusted-arp", action="append", default=[], help="Explicit evidenced IPv4=MAC mapping for R5; repeatable")
    detect = commands.add_parser("detect", help="Score held-out feature windows with baseline-supported rules")
    detect.add_argument("--features", required=True)
    detect.add_argument("--baseline", required=True)
    detect.add_argument("--start", required=True, help="Inclusive UTC scoring boundary")
    detect.add_argument("--end", required=True, help="Exclusive UTC scoring boundary")
    detect.add_argument("--out", required=True, help="New alerts CSV")
    detect.add_argument("--windows-out", help="New window predictions CSV (default: alerts filename plus _windows)")
    detect.add_argument("--allow-destination", action="append", default=[], help="Exclude an IP/CIDR from R1; repeatable")
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result = inspect_capture(args.pcap)
        elif args.command == "extract":
            rows, result = extract_features(
                args.pcap, device_mac=args.device_mac, capture_id=args.capture_id,
                window_seconds=args.window, data_source_type=args.data_source_type,
            )
            export_features(args.out, rows)
            result["output_path"] = args.out
        elif args.command == "train":
            baseline = train_baseline(
                args.features, start=args.start, end=args.end, normal_source=args.normal_source,
                min_training_windows=args.min_training_windows,
                connection_sigma=args.connection_sigma, volume_sigma=args.volume_sigma,
                min_connection_threshold=args.min_connection_threshold,
                min_volume_threshold_bytes=args.min_volume_threshold_bytes,
                inbound_syn_sigma=args.inbound_syn_sigma,
                min_inbound_syn_threshold=args.min_inbound_syn_threshold,
                trusted_arp_mappings=parse_trusted_arguments(args.trusted_arp),
                udp_sigma=args.udp_sigma, min_inbound_udp_threshold=args.min_inbound_udp_threshold,
                icmp_echo_sigma=args.icmp_echo_sigma,
                min_inbound_icmp_echo_threshold=args.min_inbound_icmp_echo_threshold,
                snmp_response_sigma=args.snmp_response_sigma,
                min_outbound_snmp_response_threshold=args.min_outbound_snmp_response_threshold,
            )
            export_baseline(args.out, baseline)
            result = {
                "output_path": args.out,
                "training_provenance": baseline["training_provenance"],
                "profiles": [{
                    "device_id": p["device_id"], "window_seconds": p["window_seconds"],
                    "training_window_count": p["training_window_count"],
                    "known_destination_count": len(p["known_destination_ips"]),
                    "statistics": p["statistics"],
                } for p in baseline["profiles"]],
                "warnings": baseline["warnings"],
            }
        else:
            alerts, windows, result = detect_features(
                args.features, args.baseline, start=args.start, end=args.end,
                allow_destinations=args.allow_destination,
            )
            window_path = args.windows_out or str(Path(args.out).with_name(Path(args.out).stem + "_windows.csv"))
            metadata_path = export_detection(args.out, window_path, alerts, windows, result)
            result.update({"alerts_path": args.out, "windows_path": window_path, "metadata_path": metadata_path})
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
