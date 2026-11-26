from datetime import date

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from .assets import OPEN_STATUSES  # reuse the same definition of "open"
from ..services.risk import risk_score

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
STATUS_ORDER = ["Open", "In Progress", "Resolved", "Verified"]


@router.get("/summary")
def summary(db: Session = Depends(get_db)):
    today = date.today()
    is_open = models.Finding.status.in_(OPEN_STATUSES)

    # Open findings by severity (severity lives on the CVE)
    sev_rows = (
        db.query(models.CVE.severity, func.count(models.Finding.id))
        .join(models.Finding, models.Finding.cve_id == models.CVE.cve_id)
        .filter(is_open)
        .group_by(models.CVE.severity)
        .all()
    )
    by_severity = {s: 0 for s in SEVERITY_ORDER}
    by_severity.update({sev: count for sev, count in sev_rows})

    # Open findings by application
    app_rows = (
        db.query(models.Application.name, func.count(models.Finding.id))
        .join(models.Asset, models.Asset.application_id == models.Application.id)
        .join(models.Finding, models.Finding.asset_id == models.Asset.id)
        .filter(is_open)
        .group_by(models.Application.name)
        .order_by(func.count(models.Finding.id).desc())
        .all()
    )
    by_application = [{"application": name, "open": count} for name, count in app_rows]

    # All findings by status (the whole remediation pipeline)
    status_rows = (
        db.query(models.Finding.status, func.count(models.Finding.id))
        .group_by(models.Finding.status)
        .all()
    )
    by_status = {s: 0 for s in STATUS_ORDER}
    by_status.update({status: count for status, count in status_rows})

    # Overdue = still open and past the due date
    overdue_total = (
        db.query(func.count(models.Finding.id))
        .filter(is_open, models.Finding.due_date < today)
        .scalar()
    )
    overdue_sev_rows = (
        db.query(models.CVE.severity, func.count(models.Finding.id))
        .join(models.Finding, models.Finding.cve_id == models.CVE.cve_id)
        .filter(is_open, models.Finding.due_date < today)
        .group_by(models.CVE.severity)
        .all()
    )
    overdue_by_severity = {s: 0 for s in SEVERITY_ORDER}
    overdue_by_severity.update({sev: count for sev, count in overdue_sev_rows})

    top_rows = (
        db.query(models.Finding, models.CVE, models.Asset)
        .join(models.CVE, models.Finding.cve_id == models.CVE.cve_id)
        .join(models.Asset, models.Finding.asset_id == models.Asset.id)
        .filter(is_open)
        .all()
    )
    ranked = sorted(
        (
            {
                "finding_id": f.id,
                "cve_id": cve.cve_id,
                "hostname": asset.hostname,
                "environment": asset.environment,
                "cvss": cve.cvss,
                "risk_score": risk_score(cve.cvss, asset.environment),
                "status": f.status,
                "due_date": f.due_date,
            }
            for f, cve, asset in top_rows
        ),
        key=lambda r: (-r["risk_score"], r["due_date"]),
    )[:10]


    return {
        "totals": {
            "assets": db.query(func.count(models.Asset.id)).scalar(),
            "findings": db.query(func.count(models.Finding.id)).scalar(),
            "open_findings": sum(by_severity.values()),
        },
        "open_by_severity": by_severity,
        "open_by_application": by_application,
        "by_status": by_status,
        "overdue": {"total": overdue_total, "by_severity": overdue_by_severity},
        "top_risks": ranked,
    }