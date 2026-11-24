from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app import models, schemas
from app.services.risk_score import calculate_asset_risk


router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("", response_model=list[schemas.Asset])
def list_assets(db: Session = Depends(get_db)):
    return db.query(models.Asset).all()


@router.post("", response_model=schemas.Asset, status_code=201)
def create_asset(payload: schemas.AssetCreate, db: Session = Depends(get_db)):
    asset = models.Asset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/{asset_id}/risk")
def get_asset_risk(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(models.Asset).filter(models.Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    vulnerabilities = (
        db.query(models.Vulnerability)
        .filter(models.Vulnerability.asset_id == asset_id)
        .all()
    )
    return {"asset_id": asset_id, "risk_score": calculate_asset_risk(vulnerabilities)}
