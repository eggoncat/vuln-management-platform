import csv
import io

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.database import Base, get_db
from app.main import app

FIELDS = ["hostname", "ip", "os", "environment", "application", "owner",
          "software", "cve_id", "cvss", "severity", "port", "status",
          "detected_date", "due_date"]


def make_row(**overrides) -> dict:
    row = {
        "hostname": "web-prod-01.lab", "ip": "10.50.1.15", "os": "Ubuntu 24.04",
        "environment": "PROD", "application": "Customer Portal", "owner": "Web Team",
        "software": "Apache Log4j 2.14.1", "cve_id": "CVE-2021-44228", "cvss": 10.0,
        "severity": "Critical", "port": 8080, "status": "Open",
        "detected_date": "2026-11-01", "due_date": "2026-11-08",
    }
    row.update(overrides)
    return row


def make_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,  # one shared in-memory database
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    # Small fixed set of CVEs, so tests don't depend on cve_cache.json
    session.add_all([
        models.CVE(cve_id="CVE-2021-44228", description="Log4Shell test entry",
                   cvss=10.0, severity="Critical"),
        models.CVE(cve_id="CVE-2024-6387", description="regreSSHion test entry",
                   cvss=8.1, severity="High"),
    ])
    session.commit()
    yield session
    session.close()


@pytest.fixture
def client(db):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    # No "with" block, so the startup seeding of the real database doesn't run
    yield TestClient(app)
    app.dependency_overrides.clear()