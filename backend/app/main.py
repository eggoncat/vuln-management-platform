import csv
import io
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, UploadFile
from sqlalchemy.orm import Session

from .database import Base, SessionLocal, engine, get_db
from .routers import assets, cves, dashboard, findings
from .services.importer import REQUIRED_COLUMNS, import_csv, seed_cves

Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(app: FastAPI):
    with SessionLocal() as db:
        seed_cves(db)
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(assets.router)
app.include_router(dashboard.router)
app.include_router(cves.router)
app.include_router(findings.router)


@app.post("/import")
async def import_scan(file: UploadFile, db: Session = Depends(get_db)):
    try:
        text = (await file.read()).decode("utf-8-sig")  # also strips an Excel BOM
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File is not valid UTF-8 text.")
    header = csv.DictReader(io.StringIO(text)).fieldnames or []
    missing = sorted(REQUIRED_COLUMNS - set(header))
    if missing:
        raise HTTPException(status_code=400, detail=f"Missing columns: {', '.join(missing)}")
    return import_csv(db, text)