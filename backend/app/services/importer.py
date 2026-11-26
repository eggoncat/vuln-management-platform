import csv
import io
import ipaddress
import json
import re
from datetime import date
from pathlib import Path

from sqlalchemy.orm import Session

from .. import models

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
# importer.py -> services -> app -> backend -> repo root
CACHE_PATH = Path(__file__).resolve().parents[3] / "data" / "cve_cache.json"
VALID_STATUSES = {"Open", "In Progress", "Resolved", "Verified"}
REQUIRED_COLUMNS = {
    "hostname", "ip", "os", "environment", "application", "owner",
    "cve_id", "port", "status", "detected_date", "due_date",
}


def seed_cves(db: Session) -> None:
    """Load the public CVE data from the cache into the cves table."""
    cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    for cve_id, d in cache.items():
        if db.get(models.CVE, cve_id) is None:
            db.add(models.CVE(
                cve_id=cve_id,
                description=d["description"],
                cvss=d["cvss_score"],
                severity=d["severity"].title(),
            ))
    db.commit()


def validate_row(db: Session, row: dict) -> str | None:
    """Return a reason string if the row is bad, otherwise None."""
    try:
        ipaddress.ip_address(row["ip"])
    except (ValueError, KeyError):
        return "invalid IP"
    cve_id = row.get("cve_id", "")
    if not CVE_PATTERN.match(cve_id):
        return "malformed CVE ID"
    if db.get(models.CVE, cve_id) is None:
        return "unknown CVE"
    if row.get("status") not in VALID_STATUSES:
        return "invalid status"
    try:
        int(row["port"])
        date.fromisoformat(row["detected_date"])
        date.fromisoformat(row["due_date"])
    except (ValueError, KeyError):
        return "invalid port or date"
    return None


def import_csv(db: Session, text: str) -> dict:
    imported, duplicates, rejected = 0, 0, []

    for line_no, row in enumerate(csv.DictReader(io.StringIO(text)), start=2):
        reason = validate_row(db, row)
        if reason:
            rejected.append({"line": line_no, "reason": reason})
            continue

        # 1. find or create the application
        app = db.query(models.Application).filter_by(name=row["application"]).first()
        if app is None:
            app = models.Application(name=row["application"], owner=row["owner"])
            db.add(app)
            db.flush()

        # 2. find or create the asset
        asset = db.query(models.Asset).filter_by(hostname=row["hostname"]).first()
        if asset is None:
            asset = models.Asset(
                hostname=row["hostname"], ip=row["ip"], os=row["os"],
                environment=row["environment"], application_id=app.id,
            )
            db.add(asset)
            db.flush()

        # 3. skip if this finding already exists
        existing = db.query(models.Finding).filter_by(
            asset_id=asset.id, cve_id=row["cve_id"], port=int(row["port"])
        ).first()
        if existing:
            duplicates += 1
            continue

        # 4. create the finding
        db.add(models.Finding(
            asset_id=asset.id,
            cve_id=row["cve_id"],
            software=row.get("software"),
            port=int(row["port"]),
            status=row["status"],
            detected_date=date.fromisoformat(row["detected_date"]),
            due_date=date.fromisoformat(row["due_date"]),
        ))
        imported += 1

    db.commit()
    return {"imported": imported, "duplicates": duplicates, "rejected": rejected}