import json
from unittest.mock import patch

from click.testing import CliRunner

from valtik_rwalerter.cli import main
from valtik_rwalerter.storage import Storage, alert_id_for


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "Monitor ransomware leak sites" in result.output
    for cmd in ["watch", "check-now", "report", "test-webhook", "list-groups", "stats"]:
        assert cmd in result.output


def test_cli_check_now_dry_run(watchlist_file, tmp_path, fixture_victims):
    runner = CliRunner()
    db = tmp_path / "db.sqlite3"
    state = tmp_path / "state.json"

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def recent_victims(self):
            return fixture_victims

        def all_victims(self):
            return fixture_victims

        def groups(self):
            return []

    with patch("valtik_rwalerter.cli.RansomwareLiveClient", FakeClient):
        result = runner.invoke(
            main,
            ["check-now",
             "--watchlist", str(watchlist_file),
             "--db", str(db),
             "--state", str(state),
             "--dry-run"],
        )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output.split("\n")[0] or "{}" if False else result.output[: result.output.rfind("}") + 1])
    assert data["fetched"] == 4
    assert data["new_victims"] == 4
    assert data["matches"] >= 2


def test_cli_report_empty(tmp_path):
    runner = CliRunner()
    db = tmp_path / "db.sqlite3"
    Storage(db).close()
    result = runner.invoke(main, ["report", "nobody.example", "--db", str(db)])
    assert result.exit_code == 0
    assert "No historical matches" in result.output


def test_cli_report_with_match(tmp_path, fixture_victims):
    from valtik_rwalerter.feed import normalize_victim

    runner = CliRunner()
    db = tmp_path / "db.sqlite3"
    storage = Storage(db)
    v = normalize_victim(fixture_victims[0])
    storage.upsert_victim(v)
    storage.record_alert({
        "alert_id": alert_id_for(v["id"], "acmedental.com"),
        "victim_id": v["id"],
        "customer_domain": "acmedental.com",
        "customer_company": "Acme Dental Partners",
        "confidence": "high",
        "match_type": "domain_exact",
        "matched_on": "acmedental.com",
    })
    result = runner.invoke(main, ["report", "acmedental.com", "--db", str(db)])
    assert result.exit_code == 0
    assert "acmedental.com" in result.output
    assert "LockBit" in result.output
