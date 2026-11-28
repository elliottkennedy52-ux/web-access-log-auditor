from src.auditor import audit_lines


def test_detects_application_signatures():
    logs = [
        '10.0.0.5 - - [28/Nov/2026:10:00:01 +0000] "GET /item?id=1\' OR 1=1-- HTTP/1.1" 200 512',
        '10.0.0.5 - - [28/Nov/2026:10:00:02 +0000] "GET /file?p=../../etc/passwd HTTP/1.1" 403 256',
        '10.0.0.5 - - [28/Nov/2026:10:00:03 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 512',
        '10.0.0.5 - - [28/Nov/2026:10:00:04 +0000] "GET /ping?ip=127.0.0.1;id HTTP/1.1" 200 512',
    ]
    res = audit_lines(logs)
    assert res["total_events_parsed"] == 4
    rules = {hit["rule"] for hit in res["signature_alerts"]}
    assert "SQL Injection Probe (T1190)" in rules
    assert "Path Traversal (T1190)" in rules
    assert "XSS Probe (T1190)" in rules
    assert "Command Injection Probe (T1190)" in rules


def test_detects_recon_and_brute_force_thresholds():
    logs = [f'192.168.1.10 - - [28/Nov/2026:10:00:{i:02d} +0000] "GET /missing{i} HTTP/1.1" 404 128' for i in range(25)]
    logs += [f'192.168.1.20 - - [28/Nov/2026:10:01:{i:02d} +0000] "POST /login.php HTTP/1.1" 401 128' for i in range(12)]
    res = audit_lines(logs, scan_threshold=20, auth_threshold=10)
    assert len(res["recon_alerts"]) == 1
    assert res["recon_alerts"][0]["source_ip"] == "192.168.1.10"
    assert len(res["brute_force_alerts"]) == 1
    assert res["brute_force_alerts"][0]["source_ip"] == "192.168.1.20"
