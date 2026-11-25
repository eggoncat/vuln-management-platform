import argparse
import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

from catalog import (API_STACKS, DB_SERVERS, OPENSSH_BY_OS, PORT_OVERRIDES,
                     SOFTWARE, WEB_SERVERS, WINDOWS_STACK)

TODAY = date.today()

APPLICATIONS = {
    "Customer Portal": "Web Team",
    "Payment API": "Payments Team",
    "HR System": "Corporate IT",
    "Inventory Service": "Operations",
    "Reporting Tool": "Data Team",
}
OS_LIST = ["Ubuntu 24.04", "RHEL 9", "Windows Server 2012 R2", "Debian 12"]
ENVIRONMENTS = ["PROD", "UAT", "DEV"]

SLA_DAYS = {"Critical": 7, "High": 14, "Medium": 30, "Low": 60}
STATUSES = ["Open", "In Progress", "Resolved", "Verified"]
STATUS_WEIGHTS = [50, 25, 15, 10]

CACHE = json.loads(
    Path(__file__).with_name("cve_cache.json").read_text(encoding="utf-8")
)


def severity_from_cvss(cvss: float) -> str:
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low"


def make_assets(count: int = 50) -> list[dict]:
    assets = []
    for i in range(1, count + 1):
        env = random.choice(ENVIRONMENTS)
        role = random.choice(["web", "db", "api"])
        app = random.choice(list(APPLICATIONS))
        assets.append({
            "hostname": f"{role}-{env.lower()}-{i:02d}.lab",
            "ip": f"10.50.{random.randint(1, 9)}.{random.randint(10, 250)}",
            "os": random.choice(OS_LIST),
            "environment": env,
            "application": app,
            "owner": APPLICATIONS[app],
            "role": role,  # used to pick software, not written to the CSV
        })
    return assets


def software_for(asset: dict) -> list[str]:
    """What is installed on this host. Findings can only come from this list."""
    if "Windows" in asset["os"]:
        return random.sample(WINDOWS_STACK, random.randint(2, 3))
    stack = [OPENSSH_BY_OS[asset["os"]]]
    if asset["role"] == "web":
        stack.append(random.choice(WEB_SERVERS))
        if random.random() < 0.4:
            stack.append("OpenSSL 1.0.2k")
    elif asset["role"] == "api":
        stack.append(random.choice(API_STACKS))
    else:
        stack.append(random.choice(DB_SERVERS))
    if random.random() < 0.3:
        stack.append("sudo 1.9.5p1")
    return stack


def make_findings(assets: list[dict], target: int = 200) -> list[dict]:
    rows = []
    for asset in assets:
        asset_fields = {k: v for k, v in asset.items() if k != "role"}
        for software in software_for(asset):
            port, cve_ids = SOFTWARE[software]
            # each host only has some of the CVEs for its software version
            chosen = random.sample(
                cve_ids, random.randint(max(1, len(cve_ids) // 2), len(cve_ids))
            )
            for cve_id in chosen:
                if cve_id not in CACHE:
                    print(f"Warning: {cve_id} missing from cache, skipped")
                    continue
                cvss = CACHE[cve_id]["cvss_score"]
                severity = severity_from_cvss(cvss)
                detected = TODAY - timedelta(days=random.randint(1, 60))
                rows.append({
                    **asset_fields,
                    "software": software,
                    "cve_id": cve_id,
                    "cvss": cvss,
                    "severity": severity,
                    "port": PORT_OVERRIDES.get(cve_id, port),
                    "status": random.choices(STATUSES, STATUS_WEIGHTS)[0],
                    "detected_date": detected.isoformat(),
                    "due_date": (detected + timedelta(days=SLA_DAYS[severity])).isoformat(),
                })
    if len(rows) > target:
        rows = random.sample(rows, target)
    return rows


def add_bad_rows(rows: list[dict]) -> None:
    """Rows your import validation should catch."""
    bad_ip = {**rows[0], "ip": "10.50.999.1"}
    unknown_cve = {**rows[1], "cve_id": "CVE-9999-00000"}
    malformed_cve = {**rows[2], "cve_id": "NOT-A-CVE"}
    duplicate = dict(rows[3])
    rows.extend([bad_ip, unknown_cve, malformed_cve, duplicate])


def generate_demo_data(output: Path) -> None:
    rows = make_findings(make_assets())
    add_bad_rows(rows)
    fields = list(rows[0].keys())
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=None,
                        help="fix the seed to reproduce an earlier CSV")
    args = parser.parse_args()
    seed = args.seed if args.seed is not None else random.randrange(1_000_000)
    random.seed(seed)
    print(f"Using seed {seed} (rerun with --seed {seed} to reproduce this file)")
    generate_demo_data(Path(__file__).with_name("demo_scan.csv"))