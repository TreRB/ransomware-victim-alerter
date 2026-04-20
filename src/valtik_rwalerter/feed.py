"""ransomware.live public JSON API wrapper.

https://api.ransomware.live/
Rate-limit-aware: minimum 5s between requests, sets User-Agent header.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, Iterable, List, Optional

import requests

from . import __user_agent__

log = logging.getLogger(__name__)

BASE_URL = "https://api.ransomware.live"
MIN_REQUEST_INTERVAL_SEC = 5.0
DEFAULT_TIMEOUT = 20


class RansomwareLiveClient:
    """Tiny throttled client for ransomware.live."""

    def __init__(
        self,
        base_url: str = BASE_URL,
        session: Optional[requests.Session] = None,
        min_interval: float = MIN_REQUEST_INTERVAL_SEC,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": __user_agent__, "Accept": "application/json"})
        self.min_interval = min_interval
        self.timeout = timeout
        self._last_request_ts = 0.0
        self._lock = threading.Lock()

    def _throttle(self) -> None:
        with self._lock:
            elapsed = time.monotonic() - self._last_request_ts
            wait = self.min_interval - elapsed
            if wait > 0:
                log.debug("Throttling ransomware.live request for %.2fs", wait)
                time.sleep(wait)
            self._last_request_ts = time.monotonic()

    def _get(self, path: str) -> Any:
        self._throttle()
        url = f"{self.base_url}{path}"
        log.debug("GET %s", url)
        resp = self.session.get(url, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    # Endpoints -----------------------------------------------------------
    def recent_victims(self) -> List[Dict[str, Any]]:
        """Victims disclosed in the last ~24 hours."""
        data = self._get("/recentvictims")
        return list(_as_victim_list(data))

    def all_victims(self) -> List[Dict[str, Any]]:
        """Full historical victims corpus."""
        data = self._get("/allvictims")
        return list(_as_victim_list(data))

    def groups(self) -> List[Dict[str, Any]]:
        """Active ransomware groups."""
        data = self._get("/groups")
        if isinstance(data, dict) and "groups" in data:
            data = data["groups"]
        return list(data) if isinstance(data, list) else []


def _as_victim_list(data: Any) -> Iterable[Dict[str, Any]]:
    """Defensive coercion — API sometimes returns list, sometimes {'victims': [...]}."""
    if isinstance(data, list):
        yield from data
        return
    if isinstance(data, dict):
        for key in ("victims", "items", "data"):
            val = data.get(key)
            if isinstance(val, list):
                yield from val
                return


def normalize_victim(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a ransomware.live victim record to our internal shape.

    ransomware.live fields (observed): post_title, victim, group_name, discovered,
    published, description, post_url, country, activity.
    """
    victim_name = (
        raw.get("post_title")
        or raw.get("victim")
        or raw.get("name")
        or raw.get("victim_name")
        or ""
    )
    group = raw.get("group_name") or raw.get("group") or raw.get("ransomware_group") or ""
    post_date = (
        raw.get("published")
        or raw.get("discovered")
        or raw.get("date")
        or raw.get("post_date")
        or ""
    )
    description = raw.get("description") or raw.get("summary") or ""
    post_url = raw.get("post_url") or raw.get("url") or ""
    victim_id = (
        raw.get("id")
        or raw.get("uuid")
        or f"{group}:{victim_name}:{post_date}"
    )
    domain = raw.get("domain") or raw.get("website") or ""
    return {
        "id": str(victim_id),
        "group": str(group).strip(),
        "victim_name": str(victim_name).strip(),
        "victim_domain": str(domain).strip(),
        "post_date": str(post_date),
        "description": str(description),
        "post_url": str(post_url),
        "country": raw.get("country", ""),
        "raw": raw,
    }
