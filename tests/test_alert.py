from valtik_rwalerter.alert import (
    build_payload,
    dispatch_alert,
    format_text,
    send_webhook,
)
from valtik_rwalerter.feed import normalize_victim
from valtik_rwalerter.match import Match


def _match_for(fixture_victims, idx=0):
    v = normalize_victim(fixture_victims[idx])
    return Match(
        customer_domain="acmedental.com",
        customer_company="Acme Dental Partners",
        victim=v,
        confidence="high",
        match_type="domain_exact",
        matched_on="acmedental.com",
    )


def test_build_payload_shape(fixture_victims):
    m = _match_for(fixture_victims)
    payload = build_payload(m)
    for key in [
        "alert_id", "severity", "customer_domain", "customer_company",
        "match_confidence", "match_type", "ransomware_group",
        "victim_name_on_leak", "post_url", "post_date",
        "description_preview", "recommended_actions",
    ]:
        assert key in payload
    assert payload["severity"] == "high"
    assert payload["ransomware_group"] == "LockBit"
    assert payload["customer_domain"] == "acmedental.com"
    assert len(payload["recommended_actions"]) == 3


def test_format_text_contains_key_fields(fixture_victims):
    payload = build_payload(_match_for(fixture_victims))
    text = format_text(payload)
    assert "Acme Dental Partners" in text
    assert "LockBit" in text
    assert "high" in text.lower()


def test_send_webhook_posts_json(fixture_victims, requests_mock):
    url = "https://hooks.example.com/test"
    requests_mock.post(url, status_code=200)
    payload = build_payload(_match_for(fixture_victims))
    ok, detail = send_webhook(url, payload)
    assert ok
    assert "200" in detail
    req = requests_mock.last_request
    body = req.json()
    assert "text" in body
    assert body["alert"]["ransomware_group"] == "LockBit"
    assert req.headers["Content-Type"].startswith("application/json")


def test_dispatch_alert_dry_run_fires_nothing(fixture_victims):
    m = _match_for(fixture_victims)
    customer = {"domain": "acmedental.com", "company": "Acme Dental Partners",
                "alert_webhook": "https://nope.example.com"}
    calls = []

    def fake_webhook(url, payload, **kw):
        calls.append(url)
        return True, "HTTP 200"

    result = dispatch_alert(m, customer, dry_run=True, webhook_fn=fake_webhook)
    assert result.dry_run is True
    assert calls == []


def test_dispatch_alert_webhook_fires(fixture_victims):
    m = _match_for(fixture_victims)
    customer = {"domain": "acmedental.com", "company": "Acme Dental Partners",
                "alert_webhook": "https://hooks.example.com/abc"}

    captured = {}

    def fake_webhook(url, payload, **kw):
        captured["url"] = url
        captured["payload"] = payload
        return True, "HTTP 200"

    def fake_log(payload, **kw):
        captured["logged"] = True
        return True, "logged"

    result = dispatch_alert(
        m, customer,
        channels=["slack", "log"],
        webhook_fn=fake_webhook,
        log_fn=fake_log,
    )
    assert captured["url"] == "https://hooks.example.com/abc"
    assert result.channel_results["webhook"]["ok"] is True
    assert result.channel_results["log"]["ok"] is True
