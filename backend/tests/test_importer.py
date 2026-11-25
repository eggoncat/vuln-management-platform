from app import models
from app.services.importer import import_csv
from tests.conftest import make_csv, make_row


def test_valid_row_is_imported(db):
    result = import_csv(db, make_csv([make_row()]))
    assert result == {"imported": 1, "duplicates": 0, "rejected": []}
    assert db.query(models.Asset).count() == 1
    assert db.query(models.Application).count() == 1
    assert db.query(models.Finding).count() == 1


def test_invalid_ip_is_rejected(db):
    result = import_csv(db, make_csv([make_row(ip="10.50.999.1")]))
    assert result["imported"] == 0
    assert result["rejected"] == [{"line": 2, "reason": "invalid IP"}]


def test_malformed_cve_is_rejected(db):
    result = import_csv(db, make_csv([make_row(cve_id="NOT-A-CVE")]))
    assert result["rejected"][0]["reason"] == "malformed CVE ID"


def test_unknown_cve_is_rejected(db):
    result = import_csv(db, make_csv([make_row(cve_id="CVE-9999-00000")]))
    assert result["rejected"][0]["reason"] == "unknown CVE"


def test_invalid_status_is_rejected(db):
    result = import_csv(db, make_csv([make_row(status="Fixed")]))
    assert result["rejected"][0]["reason"] == "invalid status"


def test_invalid_date_is_rejected(db):
    result = import_csv(db, make_csv([make_row(due_date="not-a-date")]))
    assert result["rejected"][0]["reason"] == "invalid port or date"


def test_duplicate_row_in_same_file(db):
    result = import_csv(db, make_csv([make_row(), make_row()]))
    assert result["imported"] == 1
    assert result["duplicates"] == 1


def test_reimporting_same_file_creates_no_new_rows(db):
    text = make_csv([make_row(), make_row(cve_id="CVE-2024-6387", port=22)])
    import_csv(db, text)
    second = import_csv(db, text)
    assert second["imported"] == 0
    assert second["duplicates"] == 2
    assert db.query(models.Finding).count() == 2


def test_same_host_is_not_duplicated(db):
    rows = [make_row(), make_row(cve_id="CVE-2024-6387", port=22)]
    import_csv(db, make_csv(rows))
    assert db.query(models.Asset).count() == 1
    assert db.query(models.Finding).count() == 2


def test_bad_rows_do_not_block_good_rows(db):
    rows = [make_row(ip="nope"), make_row(cve_id="CVE-2024-6387", port=22)]
    result = import_csv(db, make_csv(rows))
    assert result["imported"] == 1
    assert len(result["rejected"]) == 1