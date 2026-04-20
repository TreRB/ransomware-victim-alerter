import json
from pathlib import Path

import pytest
import yaml


FIXTURE_VICTIMS = [
    {
        "id": "v-0001",
        "post_title": "Acme Dental Partners",
        "group_name": "LockBit",
        "published": "2026-04-17T10:00:00Z",
        "discovered": "2026-04-17T10:00:00Z",
        "description": "Data exfiltrated from Acme Dental Partners, ~220GB.",
        "post_url": "https://ransomware.live/id/v-0001",
        "domain": "acmedental.com",
        "country": "US",
    },
    {
        "id": "v-0002",
        "post_title": "Sun Legal, LLC",
        "group_name": "BlackCat",
        "published": "2026-04-17T11:00:00Z",
        "description": "Sensitive files leaked. sunlegal.com affected.",
        "post_url": "https://ransomware.live/id/v-0002",
        "domain": "",
        "country": "US",
    },
    {
        "id": "v-0003",
        "post_title": "Totally Unrelated Business GmbH",
        "group_name": "Play",
        "published": "2026-04-17T12:00:00Z",
        "description": "100GB of files.",
        "post_url": "https://ransomware.live/id/v-0003",
        "domain": "unrelated.example",
        "country": "DE",
    },
    {
        "id": "v-0004",
        "post_title": "ACME dental partners inc",
        "group_name": "Akira",
        "published": "2026-04-17T13:00:00Z",
        "description": "Another reference.",
        "post_url": "https://ransomware.live/id/v-0004",
        "domain": "",
        "country": "US",
    },
]


WATCHLIST_YAML = """
customers:
  - domain: acmedental.com
    company: "Acme Dental Partners"
    synonyms: ["Acme Dental", "Acme DP"]
    alert_webhook: https://hooks.example.com/acme
    alert_email: soc@valtikstudios.com
    contact: "pb@valtikstudios.com"

  - domain: sunlegal.com
    company: "Sun Legal LLC"
    synonyms: ["Sun Legal", "Sun & Partners"]
    alert_email: soc@valtikstudios.com

global:
  check_interval_minutes: 15
  include_descriptions: true
  keyword_matching: true
"""


@pytest.fixture
def fixture_victims():
    return [dict(v) for v in FIXTURE_VICTIMS]


@pytest.fixture
def watchlist_file(tmp_path: Path) -> Path:
    p = tmp_path / "watchlist.yaml"
    p.write_text(WATCHLIST_YAML)
    return p


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "alerter.sqlite3"


@pytest.fixture
def state_path(tmp_path: Path) -> Path:
    return tmp_path / "state.json"
