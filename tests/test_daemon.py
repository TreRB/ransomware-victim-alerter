from valtik_rwalerter.daemon import check_once
from valtik_rwalerter.storage import Storage
from valtik_rwalerter.watchlist import load_watchlist


class FakeClient:
    def __init__(self, recent, full=None):
        self._recent = recent
        self._full = full or recent

    def recent_victims(self):
        return list(self._recent)

    def all_victims(self):
        return list(self._full)


def test_one_tick_dedupes_and_fires(watchlist_file, db_path, fixture_victims):
    storage = Storage(db_path)
    wl = load_watchlist(watchlist_file)
    client = FakeClient(fixture_victims)

    fired = []

    def fake_dispatcher(match, customer, channels=None, dry_run=False):
        from valtik_rwalerter.alert import AlertResult, build_payload
        payload = build_payload(match)
        fired.append(payload)
        return AlertResult(payload=payload, channel_results={}, dry_run=dry_run)

    r = check_once(wl, storage, client, dispatcher=fake_dispatcher)
    assert r.fetched == 4
    assert r.new_victims == 4
    assert r.matches >= 2  # acme domain + acme company exact + sunlegal description
    assert r.alerts_fired >= 2

    # Second tick: no new victims, no new alerts
    r2 = check_once(wl, storage, client, dispatcher=fake_dispatcher)
    assert r2.fetched == 4
    assert r2.new_victims == 0
    assert r2.alerts_fired == 0


def test_dry_run_does_not_record_alert(watchlist_file, db_path, fixture_victims):
    storage = Storage(db_path)
    wl = load_watchlist(watchlist_file)
    client = FakeClient(fixture_victims)

    def fake_dispatcher(match, customer, channels=None, dry_run=False):
        from valtik_rwalerter.alert import AlertResult, build_payload
        return AlertResult(payload=build_payload(match), channel_results={"dry_run": True}, dry_run=True)

    r = check_once(wl, storage, client, dry_run=True, dispatcher=fake_dispatcher)
    assert r.alerts_fired >= 1
    # No alert rows recorded because dry_run is True
    assert storage.alerts_for_domain("acmedental.com") == []
