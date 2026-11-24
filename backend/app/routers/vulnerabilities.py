from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app import models, schemas


router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=list[schemas.Vulnerability])
def list_vulnerabilities(db: Session = Depends(get_db)):
    return db.query(models.Vulnerability).all()


@router.post("", response_model=schemas.Vulnerability, status_code=201)
def create_vulnerability(payload: schemas.VulnerabilityCreate, db: Session = Depends(get_db)):
    vulnerability = models.Vulnerability(**payload.model_dump())
    db.add(vulnerability)
    db.commit()
    db.refresh(vulnerability)
    return vulnerability
