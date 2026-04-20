from valtik_rwalerter.feed import normalize_victim
from valtik_rwalerter.match import (
    match_victim,
    match_watchlist,
    normalize_company,
    normalize_domain,
)


CUSTOMER = {
    "domain": "acmedental.com",
    "company": "Acme Dental Partners",
    "synonyms": ["Acme Dental", "Acme DP"],
}


def test_normalize_company_strips_suffix_and_punctuation():
    assert normalize_company("Acme Dental Partners, LLC") == "acme dental partners"
    assert normalize_company("Sun Legal, Inc.") == "sun legal"
    assert normalize_company("  Globex Corporation  ") == "globex"
    assert normalize_company("") == ""


def test_normalize_domain_strips_scheme_and_www():
    assert normalize_domain("https://www.Acmedental.com/path") == "acmedental.com"
    assert normalize_domain("ACMEDENTAL.COM") == "acmedental.com"
    assert normalize_domain("") == ""


def test_high_confidence_exact_domain(fixture_victims):
    victim = normalize_victim(fixture_victims[0])  # acmedental.com
    m = match_victim(CUSTOMER, victim)
    assert m is not None
    assert m.confidence == "high"
    assert m.match_type in {"domain_exact", "domain_in_post"}


def test_high_confidence_exact_company_normalized(fixture_victims):
    victim = normalize_victim(fixture_victims[3])  # "ACME dental partners inc" no domain
    m = match_victim(CUSTOMER, victim)
    assert m is not None
    assert m.confidence == "high"
    assert m.match_type == "company_exact"


def test_high_confidence_domain_in_description(fixture_victims):
    victim = normalize_victim(fixture_victims[1])  # Sun Legal — domain mentioned in description
    customer = {"domain": "sunlegal.com", "company": "Sun Legal LLC", "synonyms": []}
    m = match_victim(customer, victim)
    assert m is not None
    assert m.confidence == "high"


def test_medium_confidence_substring():
    customer = {"domain": "acmedental.com", "company": "Acme Dental", "synonyms": []}
    victim = normalize_victim(
        {
            "id": "v-x",
            "post_title": "Acme Dental Partners International",
            "group_name": "Play",
            "description": "",
            "published": "",
        }
    )
    m = match_victim(customer, victim)
    assert m is not None
    assert m.confidence in {"high", "medium"}


def test_low_confidence_keyword_in_description_gated_by_flag():
    customer = {"domain": "widgets.co", "company": "Widgets Co", "synonyms": ["widgets"]}
    victim = normalize_victim(
        {
            "id": "v-y",
            "post_title": "SomeOther Corp",
            "group_name": "Play",
            "description": "They also breached widgets and other stuff",
            "published": "",
        }
    )
    # keyword_matching disabled — no match
    assert match_victim(customer, victim, keyword_matching=False) is None
    # keyword_matching enabled — LOW confidence match
    m = match_victim(customer, victim, keyword_matching=True)
    assert m is not None
    assert m.confidence == "low"


def test_no_match_for_unrelated_victim(fixture_victims):
    victim = normalize_victim(fixture_victims[2])  # Totally Unrelated Business GmbH
    m = match_victim(CUSTOMER, victim)
    assert m is None


def test_match_watchlist_runs_full_cartesian(fixture_victims):
    customers = [
        CUSTOMER,
        {"domain": "sunlegal.com", "company": "Sun Legal LLC", "synonyms": ["Sun Legal"]},
    ]
    victims = [normalize_victim(v) for v in fixture_victims]
    matches = match_watchlist(customers, victims, keyword_matching=True)
    # Expect at least: acme domain match, acme company match, sunlegal description/company match
    confidences = [m.confidence for m in matches]
    assert "high" in confidences
    assert len(matches) >= 3
