import csv
from pathlib import Path


ASSETS = [
    ("web-01", "Web Server", "Platform", "production"),
    ("db-01", "Database Server", "Data", "production"),
    ("dev-01", "Developer Workstation", "Engineering", "development"),
]

FINDINGS = [
    ("web-01", "CVE-2024-3094", "Critical", "9.8"),
    ("db-01", "CVE-2023-44487", "High", "7.5"),
    ("dev-01", "CVE-2024-6387", "Medium", "5.3"),
]


def generate_demo_data(output: Path) -> None:
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["asset_hostname", "asset_name", "owner", "environment",
                         "cve_id", "severity", "cvss_score"])
        finding_by_host = {finding[0]: finding for finding in FINDINGS}
        for hostname, name, owner, environment in ASSETS:
            finding = finding_by_host[hostname]
            writer.writerow([
                hostname,
                name,
                owner,
                environment,
                finding[1],
                finding[2],
                finding[3],
            ])


if __name__ == "__main__":
    generate_demo_data(Path(__file__).with_name("demo_scan.csv"))
