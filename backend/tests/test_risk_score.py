from types import SimpleNamespace

from app.services.risk_score import calculate_asset_risk


def test_calculate_asset_risk():
    findings = [
        SimpleNamespace(cvss_score=9.8, status="open"),
        SimpleNamespace(cvss_score=7.5, status="open"),
        SimpleNamespace(cvss_score=10.0, status="closed"),
    ]
    assert calculate_asset_risk(findings) == 86.5


def test_closed_findings_return_zero():
    findings = [SimpleNamespace(cvss_score=10.0, status="closed")]
    assert calculate_asset_risk(findings) == 0.0
