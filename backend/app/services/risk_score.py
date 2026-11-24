def calculate_asset_risk(vulnerabilities) -> float:
    """Return a 0-100 score based on open findings and CVSS severity."""
    open_findings = [
        finding for finding in vulnerabilities if finding.status.lower() == "open"
    ]
    if not open_findings:
        return 0.0

    total = sum(min(max(float(finding.cvss_score), 0), 10) for finding in open_findings)
    score = total * 10 / max(len(open_findings), 1)
    return round(min(score, 100), 2)
