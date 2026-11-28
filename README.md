[![Python CI](https://github.com/elliottkennedy52-ux/web-access-log-auditor/actions/workflows/python-ci.yml/badge.svg)](https://github.com/elliottkennedy52-ux/web-access-log-auditor/actions/workflows/python-ci.yml)

# Web Access Log Auditor

Zero-dependency Python CLI detection tool that parses Apache/Nginx combined access logs (or live container log streams) to flag **automated 404 reconnaissance bursts**, **credential brute-forcing**, and **web application exploit probes** mapped to **MITRE ATT&CK**.

## Detections & MITRE ATT&CK Mapping
- **Automated 404 Recon Bursts (`T1595.003`):** Flags source IPs exceeding configurable HTTP 404 scan thresholds.
- **High-Velocity Auth & Access Probing (`T1110`):** Identifies repeated `401`/`403` responses and login endpoint hammering.
- **Application Exploit Signatures (`T1190`):** Detects SQL Injection, Path Traversal (`../`), Cross-Site Scripting (XSS), and OS Command Injection payloads in URI strings.

## Quick Start
```bash
# Audit a static access log file
python3 src/auditor.py samples/sample_access.log

# Stream live container logs with structured JSON output
podman logs dvwa 2>&1 | python3 src/auditor.py --json
```
