# backend/app/main.py
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, UploadFile
from sqlalchemy.orm import Session

from . import models
from .database import Base, SessionLocal, engine, get_db
from .services.importer import import_csv, seed_cves

from .routers import assets, dashboard, cves, findings


Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(app: FastAPI):
    with SessionLocal() as db:
        seed_cves(db)  # fill the cves table on startup
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(assets.router)
app.include_router(dashboard.router)
app.include_router(cves.router)
app.include_router(findings.router)


@app.post("/import")
async def import_scan(file: UploadFile, db: Session = Depends(get_db)):
    text = (await file.read()).decode("utf-8")
    return import_csv(db, text)