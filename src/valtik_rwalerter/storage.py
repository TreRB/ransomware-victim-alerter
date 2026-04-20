"""SQLite persistence — victims corpus + alert history.

WAL mode, short busy_timeout, single writer via serialized Connection.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


SCHEMA = """
CREATE TABLE IF NOT EXISTS victims (
    id TEXT PRIMARY KEY,
    group_name TEXT NOT NULL,
    victim_name TEXT NOT NULL,
    victim_domain TEXT,
    post_date TEXT,
    description TEXT,
    post_url TEXT,
    country TEXT,
    raw_json TEXT,
    first_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_victims_domain ON victims(victim_domain);
CREATE INDEX IF NOT EXISTS idx_victims_name ON victims(victim_name);
CREATE INDEX IF NOT EXISTS idx_victims_group ON victims(group_name);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    victim_id TEXT NOT NULL,
    customer_domain TEXT,
    customer_company TEXT,
    confidence TEXT,
    match_type TEXT,
    matched_on TEXT,
    payload_json TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_customer ON alerts(customer_domain);
CREATE INDEX IF NOT EXISTS idx_alerts_victim ON alerts(victim_id);
"""


def alert_id_for(victim_id: str, customer_domain: str) -> str:
    key = f"{victim_id}|{customer_domain}".encode("utf-8", "replace")
    return hashlib.sha1(key).hexdigest()


class Storage:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=1)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=100")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # Victims ------------------------------------------------------------
    def upsert_victim(self, victim: Dict[str, Any]) -> bool:
        """Insert victim if new. Returns True if inserted, False if already present."""
        vid = victim["id"]
        now = int(time.time())
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM victims WHERE id = ?", (vid,))
            if cur.fetchone():
                return False
            self._conn.execute(
                "INSERT INTO victims (id, group_name, victim_name, victim_domain, post_date, "
                "description, post_url, country, raw_json, first_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    vid,
                    victim.get("group", ""),
                    victim.get("victim_name", ""),
                    victim.get("victim_domain", ""),
                    victim.get("post_date", ""),
                    victim.get("description", ""),
                    victim.get("post_url", ""),
                    victim.get("country", ""),
                    json.dumps(victim.get("raw", {}), default=str),
                    now,
                ),
            )
            self._conn.commit()
            return True

    def get_victim(self, victim_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM victims WHERE id = ?", (victim_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def victim_exists(self, victim_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM victims WHERE id = ?", (victim_id,))
            return cur.fetchone() is not None

    def victim_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM victims").fetchone()[0]

    def group_counts(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT group_name, COUNT(*) AS n FROM victims GROUP BY group_name ORDER BY n DESC"
            ).fetchall()
            return [{"group": r["group_name"], "count": r["n"]} for r in rows]

    # Alerts -------------------------------------------------------------
    def record_alert(self, alert: Dict[str, Any]) -> bool:
        """Record a fired alert. Returns False if the alert_id was already present."""
        now = int(time.time())
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert["alert_id"],))
            if cur.fetchone():
                return False
            self._conn.execute(
                "INSERT INTO alerts (alert_id, victim_id, customer_domain, customer_company, "
                "confidence, match_type, matched_on, payload_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    alert["alert_id"],
                    alert.get("victim_id", ""),
                    alert.get("customer_domain", ""),
                    alert.get("customer_company", ""),
                    alert.get("confidence", ""),
                    alert.get("match_type", ""),
                    alert.get("matched_on", ""),
                    json.dumps(alert, default=str),
                    now,
                ),
            )
            self._conn.commit()
            return True

    def alert_exists(self, alert_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,))
            return cur.fetchone() is not None

    def alerts_for_domain(self, domain: str) -> List[Dict[str, Any]]:
        domain_l = (domain or "").lower().strip()
        with self._lock:
            rows = self._conn.execute(
                "SELECT a.*, v.group_name, v.victim_name, v.post_date, v.post_url "
                "FROM alerts a LEFT JOIN victims v ON v.id = a.victim_id "
                "WHERE LOWER(a.customer_domain) = ? ORDER BY a.created_at DESC",
                (domain_l,),
            ).fetchall()
            return [dict(r) for r in rows]

    def iter_victims(self) -> Iterable[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM victims").fetchall()
            return [dict(r) for r in rows]
