"""Polling loop — runs check_once() every N minutes."""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .alert import AlertResult, dispatch_alert
from .feed import RansomwareLiveClient, normalize_victim
from .match import match_watchlist
from .storage import Storage, alert_id_for
from .watchlist import Watchlist

log = logging.getLogger(__name__)


@dataclass
class TickResult:
    fetched: int
    new_victims: int
    matches: int
    alerts_fired: int
    alerts: List[AlertResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fetched": self.fetched,
            "new_victims": self.new_victims,
            "matches": self.matches,
            "alerts_fired": self.alerts_fired,
        }


def load_state(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"last_tick_at": 0, "seen_victim_ids": []}
    try:
        return json.loads(p.read_text() or "{}")
    except json.JSONDecodeError:
        return {"last_tick_at": 0, "seen_victim_ids": []}


def save_state(path: str | Path, state: Dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, default=str))


def check_once(
    watchlist: Watchlist,
    storage: Storage,
    client: RansomwareLiveClient,
    *,
    state: Optional[Dict[str, Any]] = None,
    dry_run: bool = False,
    channels: Optional[List[str]] = None,
    use_full_corpus: bool = False,
    dispatcher=dispatch_alert,
) -> TickResult:
    """One poll cycle: fetch → dedupe → match → dispatch alerts."""
    if state is None:
        state = {"seen_victim_ids": []}
    raw = client.all_victims() if use_full_corpus else client.recent_victims()
    victims = [normalize_victim(r) for r in raw]

    new_victims: List[Dict[str, Any]] = []
    for v in victims:
        if storage.upsert_victim(v):
            new_victims.append(v)

    matches = match_watchlist(
        watchlist.customers,
        new_victims,
        keyword_matching=watchlist.keyword_matching,
    )

    alerts_fired: List[AlertResult] = []
    for m in matches:
        # LOW confidence: operator must opt-in via keyword_matching, and even
        # then we still gate real-alerts on MEDIUM+. Log-only for LOW.
        effective_channels = list(channels) if channels is not None else None
        if m.confidence == "low":
            effective_channels = ["log"]
        customer = _find_customer(watchlist.customers, m.customer_domain, m.customer_company)
        result = dispatcher(
            m,
            customer,
            channels=effective_channels,
            dry_run=dry_run,
        )
        vid = m.victim.get("id", "")
        aid = alert_id_for(vid, m.customer_domain)
        if not dry_run and not storage.alert_exists(aid):
            storage.record_alert(
                {
                    "alert_id": aid,
                    "victim_id": vid,
                    "customer_domain": m.customer_domain,
                    "customer_company": m.customer_company,
                    "confidence": m.confidence,
                    "match_type": m.match_type,
                    "matched_on": m.matched_on,
                    **result.payload,
                }
            )
        alerts_fired.append(result)

    state["last_tick_at"] = int(time.time())
    state["last_fetched"] = len(victims)
    state["last_new"] = len(new_victims)

    return TickResult(
        fetched=len(victims),
        new_victims=len(new_victims),
        matches=len(matches),
        alerts_fired=len(alerts_fired),
        alerts=alerts_fired,
    )


def _find_customer(customers: List[Dict[str, Any]], domain: str, company: str) -> Dict[str, Any]:
    for c in customers:
        if (c.get("domain") or "") == domain and (c.get("company") or "") == company:
            return c
    for c in customers:
        if (c.get("domain") or "") == domain:
            return c
    return {"domain": domain, "company": company}


def run_forever(
    watchlist_path: str,
    state_path: str,
    storage: Storage,
    client: RansomwareLiveClient,
    *,
    interval_minutes: Optional[int] = None,
    dry_run: bool = False,
    channels: Optional[List[str]] = None,
    reload_watchlist: bool = True,
    stop_after: Optional[int] = None,
) -> None:
    """Blocking watch loop."""
    from .watchlist import load_watchlist

    ticks = 0
    while True:
        try:
            wl = load_watchlist(watchlist_path) if reload_watchlist else watchlist_path  # type: ignore
            state = load_state(state_path)
            result = check_once(
                wl, storage, client, state=state, dry_run=dry_run, channels=channels
            )
            save_state(state_path, state)
            log.info(
                "tick fetched=%d new=%d matches=%d alerts=%d",
                result.fetched, result.new_victims, result.matches, result.alerts_fired,
            )
        except Exception as e:  # noqa: BLE001 — keep the daemon alive
            log.exception("tick failed: %s", e)
        ticks += 1
        if stop_after is not None and ticks >= stop_after:
            return
        interval = interval_minutes or wl.check_interval_minutes
        time.sleep(max(interval, 1) * 60)
