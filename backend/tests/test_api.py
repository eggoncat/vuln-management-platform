from app.services.importer import import_csv
from tests.conftest import make_csv, make_row


def load_one_finding(db) -> int:
    import_csv(db, make_csv([make_row()]))
    from app import models
    return db.query(models.Finding).first().id


def test_valid_transition_succeeds(client, db):
    fid = load_one_finding(db)
    r = client.patch(f"/findings/{fid}", json={"status": "In Progress"})
    assert r.status_code == 200
    assert r.json()["status"] == "In Progress"
    assert r.json()["allowed_next_statuses"] == ["Open", "Resolved"]


def test_skipping_steps_returns_409(client, db):
    fid = load_one_finding(db)
    r = client.patch(f"/findings/{fid}", json={"status": "Verified"})
    assert r.status_code == 409


def test_unknown_status_returns_422(client, db):
    fid = load_one_finding(db)
    r = client.patch(f"/findings/{fid}", json={"status": "Done"})
    assert r.status_code == 422


def test_missing_finding_returns_404(client):
    # the body must be valid, or FastAPI returns 422 before reaching the 404
    r = client.patch("/findings/999999", json={"status": "In Progress"})
    assert r.status_code == 404


def test_verified_is_final(client, db):
    fid = load_one_finding(db)
    for status in ["In Progress", "Resolved", "Verified"]:
        assert client.patch(f"/findings/{fid}", json={"status": status}).status_code == 200
    r = client.patch(f"/findings/{fid}", json={"status": "Open"})
    assert r.status_code == 409


def test_resolving_reduces_open_count_everywhere(client, db):
    fid = load_one_finding(db)
    assets = client.get("/assets").json()
    assert assets[0]["open_vulns"] == 1
    assert client.get("/dashboard/summary").json()["totals"]["open_findings"] == 1

    client.patch(f"/findings/{fid}", json={"status": "In Progress"})
    assert client.get("/assets").json()[0]["open_vulns"] == 1  # still open

    client.patch(f"/findings/{fid}", json={"status": "Resolved"})
    assert client.get("/assets").json()[0]["open_vulns"] == 0
    assert client.get("/dashboard/summary").json()["totals"]["open_findings"] == 0


def test_overdue_only_applies_to_open_findings(client, db):
    fid = load_one_finding(db)  # due_date 2026-11-08 is in the past
    asset_id = client.get("/assets").json()[0]["id"]
    assert client.get(f"/assets/{asset_id}").json()["findings"][0]["overdue"] is True

    client.patch(f"/findings/{fid}", json={"status": "In Progress"})
    client.patch(f"/findings/{fid}", json={"status": "Resolved"})
    assert client.get(f"/assets/{asset_id}").json()["findings"][0]["overdue"] is False


def test_unknown_cve_returns_404(client):
    assert client.get("/cves/CVE-1999-0000").status_code == 404


def test_cve_detail_lists_affected_assets(client, db):
    load_one_finding(db)
    data = client.get("/cves/CVE-2021-44228").json()
    assert data["remediation_status"]["total_findings"] == 1
    assert data["affected_assets"][0]["hostname"] == "web-prod-01.lab"
    assert data["affected_applications"][0]["application"] == "Customer Portal"

def test_import_rejects_csv_with_missing_columns(client):
    r = client.post("/import", files={"file": ("bad.csv", "hostname,ip\nweb-01,10.0.0.1\n", "text/csv")})
    assert r.status_code == 400
    assert "Missing columns" in r.json()["detail"]


def test_import_endpoint_accepts_valid_csv(client):
    from tests.conftest import make_csv, make_row
    r = client.post("/import", files={"file": ("scan.csv", make_csv([make_row()]), "text/csv")})
    assert r.status_code == 200
    assert r.json()["imported"] == 1