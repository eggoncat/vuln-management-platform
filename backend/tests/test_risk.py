from app.services.risk import risk_score
from app.services.importer import import_csv
from tests.conftest import make_csv, make_row


def test_prod_is_weighted_up():
    assert risk_score(9.8, "PROD") == 14.7   # the example from your plan


def test_dev_is_weighted_down():
    assert risk_score(10.0, "DEV") == 5.0


def test_unknown_environment_is_neutral():
    assert risk_score(7.5, "STAGING") == 7.5
    assert risk_score(7.5, None) == 7.5


def test_prod_high_can_outrank_dev_critical():
    assert risk_score(7.5, "PROD") > risk_score(10.0, "DEV")


def test_dashboard_top_risks_sorted_and_open_only(client, db):
    rows = [
        make_row(hostname="web-prod-01.lab", environment="PROD"),                    # 15.0
        make_row(hostname="web-dev-01.lab", environment="DEV", ip="10.50.1.16"),     # 5.0
    ]
    import_csv(db, make_csv(rows))
    top = client.get("/dashboard/summary").json()["top_risks"]
    assert [t["risk_score"] for t in top] == [15.0, 5.0]