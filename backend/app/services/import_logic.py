import csv
from io import StringIO


def parse_scan_csv(content: str) -> list[dict]:
    required = {"asset_hostname", "cve_id", "severity", "cvss_score"}
    reader = csv.DictReader(StringIO(content))
    if not reader.fieldnames or not required.issubset(reader.fieldnames):
        raise ValueError("CSV must include asset_hostname, cve_id, severity, and cvss_score")

    findings = []
    for row in reader:
        score = float(row["cvss_score"])
        if not 0 <= score <= 10:
            raise ValueError("cvss_score must be between 0 and 10")
        findings.append(
            {
                "asset_hostname": row["asset_hostname"].strip(),
                "cve_id": row["cve_id"].strip(),
                "severity": row["severity"].strip(),
                "cvss_score": score,
                "status": "open",
            }
        )
    return findings
