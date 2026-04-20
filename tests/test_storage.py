from valtik_rwalerter.feed import normalize_victim
from valtik_rwalerter.storage import Storage, alert_id_for


def test_upsert_dedupes(fixture_victims, db_path):
    storage = Storage(db_path)
    v = normalize_victim(fixture_victims[0])
    assert storage.upsert_victim(v) is True
    assert storage.upsert_victim(v) is False  # second time -> no insert
    assert storage.victim_count() == 1


def test_alert_id_deterministic():
    a = alert_id_for("v-0001", "acmedental.com")
    b = alert_id_for("v-0001", "acmedental.com")
    c = alert_id_for("v-0001", "other.com")
    assert a == b
    assert a != c


def test_record_alert_and_report(fixture_victims, db_path):
    storage = Storage(db_path)
    v = normalize_victim(fixture_victims[0])
    storage.upsert_victim(v)
    alert = {
        "alert_id": alert_id_for(v["id"], "acmedental.com"),
        "victim_id": v["id"],
        "customer_domain": "acmedental.com",
        "customer_company": "Acme Dental Partners",
        "confidence": "high",
        "match_type": "domain_exact",
        "matched_on": "acmedental.com",
    }
    assert storage.record_alert(alert) is True
    assert storage.record_alert(alert) is False  # dedupe
    rows = storage.alerts_for_domain("acmedental.com")
    assert len(rows) == 1
    assert rows[0]["group_name"] == "LockBit"
