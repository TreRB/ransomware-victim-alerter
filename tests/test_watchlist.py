import pytest

from valtik_rwalerter.watchlist import WatchlistError, load_watchlist, validate_watchlist


def test_load_watchlist(watchlist_file):
    wl = load_watchlist(watchlist_file)
    assert len(wl.customers) == 2
    assert wl.customers[0]["domain"] == "acmedental.com"
    assert wl.check_interval_minutes == 15
    assert wl.keyword_matching is True
    assert wl.include_descriptions is True


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(WatchlistError):
        load_watchlist(tmp_path / "does-not-exist.yaml")


def test_validate_rejects_non_mapping():
    with pytest.raises(WatchlistError):
        validate_watchlist(["a", "b"])


def test_validate_rejects_customer_without_domain_or_company():
    with pytest.raises(WatchlistError):
        validate_watchlist({"customers": [{"synonyms": ["x"]}]})


def test_validate_rejects_bad_synonyms():
    with pytest.raises(WatchlistError):
        validate_watchlist({"customers": [{"domain": "x.com", "synonyms": "not-a-list"}]})


def test_for_domain_helper(watchlist_file):
    wl = load_watchlist(watchlist_file)
    hits = wl.for_domain("acmedental.com")
    assert len(hits) == 1
    assert hits[0]["company"] == "Acme Dental Partners"
