"""Watchlist YAML loader + validator."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import yaml


class WatchlistError(ValueError):
    """Raised when a watchlist file is invalid."""


@dataclass
class Watchlist:
    customers: List[Dict[str, Any]]
    global_config: Dict[str, Any]

    @property
    def check_interval_minutes(self) -> int:
        return int(self.global_config.get("check_interval_minutes", 15))

    @property
    def include_descriptions(self) -> bool:
        return bool(self.global_config.get("include_descriptions", True))

    @property
    def keyword_matching(self) -> bool:
        return bool(self.global_config.get("keyword_matching", False))

    def for_domain(self, domain: str) -> List[Dict[str, Any]]:
        domain = (domain or "").lower().strip()
        return [c for c in self.customers if (c.get("domain") or "").lower().strip() == domain]


def load_watchlist(path: str | Path) -> Watchlist:
    p = Path(path)
    if not p.exists():
        raise WatchlistError(f"watchlist file not found: {p}")
    try:
        data = yaml.safe_load(p.read_text()) or {}
    except yaml.YAMLError as e:
        raise WatchlistError(f"invalid YAML: {e}") from e
    return validate_watchlist(data)


def validate_watchlist(data: Dict[str, Any]) -> Watchlist:
    if not isinstance(data, dict):
        raise WatchlistError("top-level watchlist must be a mapping")
    customers = data.get("customers") or []
    if not isinstance(customers, list):
        raise WatchlistError("customers must be a list")
    normalized: List[Dict[str, Any]] = []
    for i, entry in enumerate(customers):
        if not isinstance(entry, dict):
            raise WatchlistError(f"customer #{i} must be a mapping")
        domain = entry.get("domain")
        company = entry.get("company")
        if not domain and not company:
            raise WatchlistError(f"customer #{i} needs at least a 'domain' or 'company'")
        synonyms = entry.get("synonyms") or []
        if not isinstance(synonyms, list):
            raise WatchlistError(f"customer #{i} synonyms must be a list")
        normalized.append(
            {
                "domain": (domain or "").strip(),
                "company": (company or "").strip(),
                "synonyms": [str(s).strip() for s in synonyms if s],
                "alert_webhook": entry.get("alert_webhook", ""),
                "alert_email": entry.get("alert_email", ""),
                "alert_sms": entry.get("alert_sms", ""),
                "contact": entry.get("contact", ""),
            }
        )
    global_config = data.get("global") or {}
    if not isinstance(global_config, dict):
        raise WatchlistError("'global' must be a mapping")
    return Watchlist(customers=normalized, global_config=global_config)
