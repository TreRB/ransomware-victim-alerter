"""Alert channels — webhook (Slack/Discord/Teams), email (SMTP), SMS (Twilio), log."""
from __future__ import annotations

import json
import logging
import os
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Optional

import requests

from . import __user_agent__
from .match import Match
from .storage import alert_id_for

log = logging.getLogger(__name__)


RECOMMENDED_ACTIONS = [
    "Immediately contact customer primary contact",
    "Verify via customer's public channels",
    "Initiate incident response process per SOW",
]


def build_payload(match: Match) -> Dict[str, Any]:
    victim = match.victim
    victim_id = victim.get("id", "")
    severity_for = {"high": "high", "medium": "medium", "low": "low"}
    severity = severity_for.get(match.confidence, match.confidence)
    description = victim.get("description", "") or ""
    preview = description[:500] + ("..." if len(description) > 500 else "")
    post_url = victim.get("post_url") or f"https://ransomware.live/id/{victim_id}"
    return {
        "alert_id": alert_id_for(victim_id, match.customer_domain),
        "victim_id": victim_id,
        "severity": severity,
        "customer_domain": match.customer_domain,
        "customer_company": match.customer_company,
        "match_confidence": match.confidence,
        "match_type": match.match_type,
        "matched_on": match.matched_on,
        "ransomware_group": victim.get("group", ""),
        "victim_name_on_leak": victim.get("victim_name", ""),
        "post_url": post_url,
        "post_date": victim.get("post_date", ""),
        "description_preview": preview,
        "recommended_actions": RECOMMENDED_ACTIONS,
    }


def format_text(payload: Dict[str, Any]) -> str:
    """Human-readable alert body used by email / log / Slack fallback."""
    return (
        f"[{payload['severity'].upper()}] Ransomware victim match\n"
        f"Customer: {payload['customer_company']} ({payload['customer_domain']})\n"
        f"Victim on leak site: {payload['victim_name_on_leak']}\n"
        f"Group: {payload['ransomware_group']}\n"
        f"Confidence: {payload['match_confidence']} ({payload['match_type']})\n"
        f"Matched on: {payload['matched_on']}\n"
        f"Post date: {payload['post_date']}\n"
        f"Post URL: {payload['post_url']}\n"
        f"Alert ID: {payload['alert_id']}\n\n"
        f"Description preview:\n{payload['description_preview']}\n\n"
        f"Recommended actions:\n- " + "\n- ".join(payload["recommended_actions"])
    )


# ---------------------------------------------------------------------------
# Channel senders. Each returns (ok, detail).
# ---------------------------------------------------------------------------

def send_webhook(url: str, payload: Dict[str, Any], *, session: Optional[requests.Session] = None, timeout: int = 10):
    if not url:
        return False, "no webhook url"
    sess = session or requests.Session()
    headers = {"User-Agent": __user_agent__, "Content-Type": "application/json"}
    # Slack/Discord/Teams all accept a simple { "text": ... } as well; include
    # both text and raw payload so any of them render it.
    body = {
        "text": format_text(payload),
        "alert": payload,
    }
    try:
        resp = sess.post(url, data=json.dumps(body), headers=headers, timeout=timeout)
        return (200 <= resp.status_code < 300), f"HTTP {resp.status_code}"
    except requests.RequestException as e:
        return False, f"error: {e}"


def send_email(
    to_addr: str,
    payload: Dict[str, Any],
    *,
    smtp_host: Optional[str] = None,
    smtp_port: Optional[int] = None,
    smtp_user: Optional[str] = None,
    smtp_pass: Optional[str] = None,
    from_addr: Optional[str] = None,
    smtp_factory: Optional[Callable[..., Any]] = None,
):
    if not to_addr:
        return False, "no recipient"
    host = smtp_host or os.environ.get("SMTP_HOST", "")
    port = smtp_port or int(os.environ.get("SMTP_PORT", "587") or 587)
    user = smtp_user or os.environ.get("SMTP_USER", "")
    pw = smtp_pass or os.environ.get("SMTP_PASSWORD", "")
    sender = from_addr or os.environ.get("SMTP_FROM", user or "alerts@valtikstudios.com")
    if not host:
        return False, "SMTP_HOST not set"

    msg = EmailMessage()
    msg["Subject"] = f"[RANSOMWARE] {payload['customer_company']} — {payload['ransomware_group']}"
    msg["From"] = sender
    msg["To"] = to_addr
    msg.set_content(format_text(payload))

    try:
        factory = smtp_factory or smtplib.SMTP
        with factory(host, port) as s:
            try:
                s.starttls()
            except smtplib.SMTPException:
                pass
            if user and pw:
                s.login(user, pw)
            s.send_message(msg)
        return True, "sent"
    except Exception as e:  # noqa: BLE001 — we report whatever went wrong
        return False, f"smtp error: {e}"


def send_sms(to_number: str, payload: Dict[str, Any], *, client: Any = None):
    if not to_number:
        return False, "no recipient"
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "")
    token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    from_number = os.environ.get("TWILIO_FROM_NUMBER", "")
    if not all([sid, token, from_number]) and client is None:
        return False, "Twilio credentials missing"
    body = (
        f"[{payload['severity'].upper()}] {payload['customer_company']} named by "
        f"{payload['ransomware_group']}. {payload['post_url']}"
    )[:1600]
    try:
        if client is None:
            from twilio.rest import Client as TwilioClient  # type: ignore
            client = TwilioClient(sid, token)
        client.messages.create(to=to_number, from_=from_number, body=body)
        return True, "sent"
    except Exception as e:  # noqa: BLE001
        return False, f"twilio error: {e}"


def send_log(payload: Dict[str, Any], *, logger: Optional[logging.Logger] = None):
    (logger or log).warning("ALERT %s", json.dumps(payload, default=str))
    return True, "logged"


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

@dataclass
class AlertResult:
    payload: Dict[str, Any]
    channel_results: Dict[str, Any]
    dry_run: bool = False


def dispatch_alert(
    match: Match,
    customer: Dict[str, Any],
    *,
    channels: Optional[List[str]] = None,
    dry_run: bool = False,
    webhook_fn: Callable = send_webhook,
    email_fn: Callable = send_email,
    sms_fn: Callable = send_sms,
    log_fn: Callable = send_log,
) -> AlertResult:
    """Build the payload and fire configured channels."""
    payload = build_payload(match)
    active = set(channels) if channels else {"slack", "email", "sms", "log"}
    results: Dict[str, Any] = {}

    if dry_run:
        results["dry_run"] = True
        return AlertResult(payload=payload, channel_results=results, dry_run=True)

    # Webhook (Slack/Discord/Teams — one per customer, or env fallback)
    if "slack" in active or "webhook" in active:
        url = customer.get("alert_webhook") or os.environ.get("SLACK_WEBHOOK_URL", "")
        if url:
            ok, detail = webhook_fn(url, payload)
            results["webhook"] = {"ok": ok, "detail": detail}

    # Email
    if "email" in active:
        to_addr = customer.get("alert_email", "")
        if to_addr:
            ok, detail = email_fn(to_addr, payload)
            results["email"] = {"ok": ok, "detail": detail}

    # SMS
    if "sms" in active:
        to_number = customer.get("alert_sms", "")
        if to_number:
            ok, detail = sms_fn(to_number, payload)
            results["sms"] = {"ok": ok, "detail": detail}

    # Log always fires unless explicitly excluded
    if "log" in active:
        ok, detail = log_fn(payload)
        results["log"] = {"ok": ok, "detail": detail}

    return AlertResult(payload=payload, channel_results=results)
