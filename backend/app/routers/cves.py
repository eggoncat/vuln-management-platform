from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from .assets import OPEN_STATUSES
from ..services.risk import risk_score

router = APIRouter(prefix="/cves", tags=["cves"])

STATUS_ORDER = ["Open", "In Progress", "Resolved", "Verified"]


@router.get("")
def list_cves(db: Session = Depends(get_db)):
    """Every CVE in the database, with how widely it is deployed."""
    open_count = func.coalesce(
        func.sum(case((models.Finding.status.in_(OPEN_STATUSES), 1), else_=0)), 0
    )
    rows = (
        db.query(
            models.CVE,
            func.count(func.distinct(models.Finding.asset_id)),
            open_count,
        )
        .outerjoin(models.Finding, models.Finding.cve_id == models.CVE.cve_id)
        .group_by(models.CVE.cve_id)
        .order_by(models.CVE.cvss.desc(), models.CVE.cve_id)
        .all()
    )
    return [
        {
            "cve_id": cve.cve_id,
            "severity": cve.severity,
            "cvss": cve.cvss,
            "affected_assets": assets,
            "open_findings": int(open_findings),
        }
        for cve, assets, open_findings in rows
    ]


@router.get("/{cve_id}")
def get_cve(cve_id: str, db: Session = Depends(get_db)):
    cve = db.get(models.CVE, cve_id.upper())
    if cve is None:
        raise HTTPException(status_code=404, detail="CVE not found")

    rows = (
        db.query(models.Finding, models.Asset, models.Application)
        .join(models.Asset, models.Finding.asset_id == models.Asset.id)
        .outerjoin(models.Application, models.Asset.application_id == models.Application.id)
        .filter(models.Finding.cve_id == cve.cve_id)
        .order_by(models.Asset.hostname)
        .all()
    )

    today = date.today()
    status_counts = {s: 0 for s in STATUS_ORDER}
    applications: dict[str, dict] = {}
    affected_assets = []
    overdue = 0

    for finding, asset, app in rows:
        status_counts[finding.status] = status_counts.get(finding.status, 0) + 1
        is_open = finding.status in OPEN_STATUSES
        is_overdue = is_open and finding.due_date < today
        overdue += is_overdue

        affected_assets.append({
            "asset_id": asset.id,
            "hostname": asset.hostname,
            "environment": asset.environment,
            "application": app.name if app else None,
            "software": finding.software,
            "port": finding.port,
            "finding_id": finding.id,
            "status": finding.status,
            "due_date": finding.due_date,
            "overdue": is_overdue,
            "risk_score": risk_score(cve.cvss, asset.environment),
        })

        if app:
            entry = applications.setdefault(
                app.name, {"application": app.name, "owner": app.owner,
                           "affected_assets": set(), "open_findings": 0}
            )
            entry["affected_assets"].add(asset.id)
            entry["open_findings"] += is_open

    return {
        "cve_id": cve.cve_id,
        "description": cve.description,
        "cvss": cve.cvss,
        "severity": cve.severity,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}",
        "remediation_status": {
            "total_findings": len(rows),
            "by_status": status_counts,
            "open": status_counts["Open"] + status_counts["In Progress"],
            "overdue": overdue,
        },
        "affected_applications": [
            {**a, "affected_assets": len(a["affected_assets"])}
            for a in sorted(applications.values(), key=lambda a: a["application"])
        ],
        "affected_assets": affected_assets,
    }