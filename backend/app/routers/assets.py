from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from ..services.risk import risk_score
from ..services.remediation import ALLOWED_TRANSITIONS

router = APIRouter(prefix="/assets", tags=["assets"])

# Design decision: a finding counts as "open" until it is Resolved.
OPEN_STATUSES = ("Open", "In Progress")


@router.get("")
def list_assets(db: Session = Depends(get_db)):
    open_vulns = func.coalesce(
        func.sum(case((models.Finding.status.in_(OPEN_STATUSES), 1), else_=0)), 0
    )
    rows = (
        db.query(models.Asset, models.Application.name, open_vulns.label("open_vulns"))
        .outerjoin(models.Application, models.Asset.application_id == models.Application.id)
        .outerjoin(models.Finding, models.Finding.asset_id == models.Asset.id)
        .group_by(models.Asset.id, models.Application.name)
        .order_by(open_vulns.desc())
        .all()
    )
    return [
        {
            "id": a.id,
            "hostname": a.hostname,
            "ip": a.ip,
            "os": a.os,
            "environment": a.environment,
            "application": app_name,
            "open_vulns": int(count),
        }
        for a, app_name, count in rows
    ]


@router.get("/{asset_id}")
def get_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(models.Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    app = db.get(models.Application, asset.application_id)

    rows = (
        db.query(models.Finding, models.CVE)
        .join(models.CVE, models.Finding.cve_id == models.CVE.cve_id)
        .filter(models.Finding.asset_id == asset_id)
        .order_by(models.CVE.cvss.desc())
        .all()
    )
    today = date.today()
    return {
        "id": asset.id,
        "hostname": asset.hostname,
        "ip": asset.ip,
        "os": asset.os,
        "environment": asset.environment,
        "application": app.name if app else None,
        "owner": app.owner if app else None,
        "findings": [
            {
                "id": f.id,
                "cve_id": f.cve_id,
                "severity": cve.severity,
                "cvss": cve.cvss,
                "software": f.software,
                "port": f.port,
                "status": f.status,
                "detected_date": f.detected_date,
                "due_date": f.due_date,
                "overdue": f.status in OPEN_STATUSES and f.due_date < today,
                "risk_score": risk_score(cve.cvss, asset.environment),
                "allowed_next_statuses": sorted(ALLOWED_TRANSITIONS.get(f.status, set())),
            }
            for f, cve in rows
        ],
    }