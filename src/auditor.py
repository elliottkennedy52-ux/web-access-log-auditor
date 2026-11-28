#!/usr/bin/env python3
"""Web Access Log Auditor - Detects Recon Bursts, SQLi, XSS, LFI, and Brute Force."""

import argparse
import json
import re
import sys
from collections import Counter

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) [^"]+" (?P<status>\d{3}) (?P<size>\S+)'
)

SIGNATURES = {
    "Path Traversal (T1190)": re.compile(r'(\.\./|%2e%2e|%252e%252e|/etc/passwd|win\.ini)', re.IGNORECASE),
    "SQL Injection Probe (T1190)": re.compile(r'(union\s+select|or\s+1=1|%27|\'|--|sleep\(|benchmark\()', re.IGNORECASE),
    "XSS Probe (T1190)": re.compile(r'(<script|%3cscript|onerror=|onload=|alert\()', re.IGNORECASE),
    "Command Injection Probe (T1190)": re.compile(r'(;\s*id\b|\|\s*whoami|&&\s*cat\b|%3b)', re.IGNORECASE),
}

def audit_lines(lines, scan_threshold=20, auth_threshold=10):
    not_found_by_ip = Counter()
    auth_failures_by_ip = Counter()
    signature_hits = []
    total_parsed = 0

    for line in lines:
        match = LOG_PATTERN.search(line)
        if not match:
            continue
        total_parsed += 1
        ip = match.group("ip")
        ts = match.group("timestamp")
        uri = match.group("uri")
        status = match.group("status")

        if status == "404":
            not_found_by_ip[ip] += 1
        if status in ("401", "403") or ("login" in uri.lower() and status == "200"):
            auth_failures_by_ip[ip] += 1

        for rule_name, regex in SIGNATURES.items():
            if regex.search(uri):
                signature_hits.append({
                    "rule": rule_name,
                    "source_ip": ip,
                    "timestamp": ts,
                    "uri": uri,
                    "status": status,
                })

    recon_alerts = [
        {"rule": "Automated 404 Recon Burst (T1595.003)", "source_ip": ip, "count": count}
        for ip, count in not_found_by_ip.items()
        if count >= scan_threshold
    ]

    brute_alerts = [
        {"rule": "High-Velocity Auth/Access Probing (T1110)", "source_ip": ip, "count": count}
        for ip, count in auth_failures_by_ip.items()
        if count >= auth_threshold
    ]

    return {
        "total_events_parsed": total_parsed,
        "recon_alerts": recon_alerts,
        "brute_force_alerts": brute_alerts,
        "signature_alerts": signature_hits,
    }

def main():
    parser = argparse.ArgumentParser(description="Audit Apache/Nginx access logs for web attacks.")
    parser.add_argument("logfile", nargs="?", default="-", help="Path to access log file (default: stdin)")
    parser.add_argument("--scan-threshold", type=int, default=20, help="404 threshold per IP (default: 20)")
    parser.add_argument("--auth-threshold", type=int, default=10, help="Auth probe threshold per IP (default: 10)")
    parser.add_argument("--json", action="store_true", help="Output findings as structured JSON")
    args = parser.parse_args()

    if args.logfile == "-":
        results = audit_lines(sys.stdin, args.scan_threshold, args.auth_threshold)
    else:
        with open(args.logfile, "r", encoding="utf-8", errors="ignore") as stream:
            results = audit_lines(stream, args.scan_threshold, args.auth_threshold)

    if args.json:
        print(json.dumps(results, indent=2))
        return

    print(f"Events Parsed: {results['total_events_parsed']}")
    print("\n--- Recon & Brute-Force Alerts ---")
    for alert in results["recon_alerts"] + results["brute_force_alerts"]:
        print(f"[HIGH] {alert['rule']} | IP: {alert['source_ip']} | Count: {alert['count']}")

    print(f"\n--- Application Attack Signatures ({len(results['signature_alerts'])} hits) ---")
    for hit in results["signature_alerts"][:15]:
        print(f"[ALERT] {hit['rule']} | {hit['source_ip']} @ {hit['timestamp']} -> {hit['uri']}")

if __name__ == "__main__":
    main()
