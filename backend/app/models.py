# backend/app/models.py
from sqlalchemy import Column, Integer, String, Float, Date, ForeignKey, UniqueConstraint
from .database import Base

class Application(Base):
    __tablename__ = "applications"
    id = Column(Integer, primary_key=True)
    name = Column(String, unique=True, nullable=False)
    owner = Column(String)

class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True)
    hostname = Column(String, unique=True, nullable=False)
    ip = Column(String)
    os = Column(String)
    environment = Column(String)
    application_id = Column(Integer, ForeignKey("applications.id"))

class CVE(Base):
    __tablename__ = "cves"
    cve_id = Column(String, primary_key=True)
    description = Column(String)
    cvss = Column(Float)
    severity = Column(String)

class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    cve_id = Column(String, ForeignKey("cves.cve_id"), nullable=False)
    software = Column(String)
    port = Column(Integer)
    status = Column(String, default="Open")
    detected_date = Column(Date)
    due_date = Column(Date)
    __table_args__ = (UniqueConstraint("asset_id", "cve_id", "port"),)