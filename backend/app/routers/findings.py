from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from ..services.remediation import ALLOWED_TRANSITIONS, can_transition

router = APIRouter(prefix="/findings", tags=["findings"])


class StatusUpdate(BaseModel):
    # Anything other than these four values is rejected automatically (422)
    status: Literal["Open", "In Progress", "Resolved", "Verified"]


def finding_to_dict(f: models.Finding) -> dict:
    return {
        "id": f.id,
        "asset_id": f.asset_id,
        "cve_id": f.cve_id,
        "software": f.software,
        "port": f.port,
        "status": f.status,
        "detected_date": f.detected_date,
        "due_date": f.due_date,
        "allowed_next_statuses": sorted(ALLOWED_TRANSITIONS.get(f.status, set())),
    }


@router.get("/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    finding = db.get(models.Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding_to_dict(finding)


@router.patch("/{finding_id}")
def update_status(finding_id: int, body: StatusUpdate, db: Session = Depends(get_db)):
    finding = db.get(models.Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    if not can_transition(finding.status, body.status):
        allowed = sorted(ALLOWED_TRANSITIONS.get(finding.status, set()))
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot move from '{finding.status}' to '{body.status}'. "
                f"Allowed next statuses: {allowed or 'none (final state)'}"
            ),
        )

    finding.status = body.status
    db.commit()
    db.refresh(finding)
    return finding_to_dict(finding)