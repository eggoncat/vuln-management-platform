import pytest

from backend.app.services.importer import parse_scan_csv


def test_parse_scan_csv():
    csv = "asset_hostname,cve_id,severity,cvss_score\nserver-01,CVE-2026-0001,High,8.1\n"
    findings = parse_scan_csv(csv)
    assert findings[0]["asset_hostname"] == "server-01"
    assert findings[0]["cvss_score"] == 8.1


def test_parse_scan_csv_rejects_missing_columns():
    with pytest.raises(ValueError):
        parse_scan_csv("asset_hostname,cve_id\nserver-01,CVE-2026-0001\n")
