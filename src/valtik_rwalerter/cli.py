"""valtik-ransomware-victim-alerter CLI."""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Optional

import click

from . import __version__
from .alert import build_payload, dispatch_alert, send_log, send_webhook
from .daemon import check_once, load_state, run_forever, save_state
from .feed import RansomwareLiveClient
from .match import Match
from .storage import Storage
from .watchlist import WatchlistError, load_watchlist


DEFAULT_WATCHLIST = "./watchlist.yaml"
DEFAULT_STATE = "./alerter_state.json"
DEFAULT_DB = "./alerter.sqlite3"


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )


@click.group(
    context_settings={"help_option_names": ["-h", "--help"]},
    help=(
        "Monitor ransomware leak sites (via ransomware.live) and alert when a "
        "watched customer domain or company is named."
    ),
)
@click.version_option(__version__, prog_name="valtik-ransomware-victim-alerter")
def main() -> None:
    pass


def _shared_options(func):
    func = click.option("--watchlist", "watchlist_path", default=DEFAULT_WATCHLIST, show_default=True,
                        help="Path to watchlist.yaml")(func)
    func = click.option("--state", "state_path", default=DEFAULT_STATE, show_default=True,
                        help="Path to state file")(func)
    func = click.option("--db", "db_path", default=DEFAULT_DB, show_default=True,
                        help="Path to SQLite DB")(func)
    func = click.option("--channel", "channels", multiple=True,
                        type=click.Choice(["slack", "email", "sms", "log", "webhook"]),
                        help="Restrict to one or more channels")(func)
    func = click.option("--dry-run", is_flag=True, help="Do not actually fire alerts")(func)
    func = click.option("--verbose", "-v", is_flag=True, help="Verbose logging")(func)
    return func


def _load_or_die(watchlist_path: str):
    try:
        return load_watchlist(watchlist_path)
    except WatchlistError as e:
        click.echo(f"ERROR: {e}", err=True)
        sys.exit(2)


# ---------------------------------------------------------------------------
# watch
# ---------------------------------------------------------------------------
@main.command("watch", help="Start the daemon that polls + alerts.")
@_shared_options
@click.option("--interval", "interval_minutes", type=int, default=None,
              help="Poll every N minutes (overrides watchlist config).")
def watch_cmd(watchlist_path, state_path, db_path, channels, dry_run, verbose, interval_minutes):
    _setup_logging(verbose)
    _load_or_die(watchlist_path)  # validate up front
    storage = Storage(db_path)
    client = RansomwareLiveClient()
    click.echo(f"Starting watcher. watchlist={watchlist_path} db={db_path}")
    run_forever(
        watchlist_path=watchlist_path,
        state_path=state_path,
        storage=storage,
        client=client,
        interval_minutes=interval_minutes,
        dry_run=dry_run,
        channels=list(channels) if channels else None,
    )


# ---------------------------------------------------------------------------
# check-now
# ---------------------------------------------------------------------------
@main.command("check-now", help="Run one poll against the live feed and exit.")
@_shared_options
@click.option("--full", is_flag=True, help="Use /allvictims instead of /recentvictims.")
def check_now_cmd(watchlist_path, state_path, db_path, channels, dry_run, verbose, full):
    _setup_logging(verbose)
    wl = _load_or_die(watchlist_path)
    storage = Storage(db_path)
    client = RansomwareLiveClient()
    state = load_state(state_path)
    try:
        result = check_once(
            wl, storage, client, state=state,
            dry_run=dry_run,
            channels=list(channels) if channels else None,
            use_full_corpus=full,
        )
    except Exception as e:  # noqa: BLE001
        click.echo(f"check-now failed: {e}", err=True)
        sys.exit(1)
    save_state(state_path, state)
    click.echo(json.dumps(result.to_dict(), indent=2))
    for a in result.alerts:
        click.echo(
            f"- [{a.payload['match_confidence']}] "
            f"{a.payload['customer_company']} <- {a.payload['victim_name_on_leak']} "
            f"({a.payload['ransomware_group']})"
        )


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
@main.command("report", help="Print all historical matches for DOMAIN.")
@click.argument("domain")
@click.option("--db", "db_path", default=DEFAULT_DB, show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON instead of text.")
def report_cmd(domain, db_path, as_json):
    storage = Storage(db_path)
    alerts = storage.alerts_for_domain(domain)
    if as_json:
        click.echo(json.dumps(alerts, indent=2, default=str))
        return
    if not alerts:
        click.echo(f"No historical matches for {domain}")
        return
    click.echo(f"{len(alerts)} historical match(es) for {domain}:\n")
    for a in alerts:
        click.echo(
            f"  {a.get('created_at', '')}  [{a.get('confidence', '')}] "
            f"{a.get('victim_name', '') or a.get('customer_company', '')} "
            f"by {a.get('group_name', '')} — {a.get('post_url', '')}"
        )


# ---------------------------------------------------------------------------
# test-webhook
# ---------------------------------------------------------------------------
@main.command("test-webhook", help="Fire a synthetic test alert at every configured webhook.")
@click.option("--watchlist", "watchlist_path", default=DEFAULT_WATCHLIST, show_default=True)
@click.option("--dry-run", is_flag=True)
def test_webhook_cmd(watchlist_path, dry_run):
    wl = _load_or_die(watchlist_path)
    synthetic_victim = {
        "id": "test-alert-0001",
        "group": "TESTGROUP",
        "victim_name": "Synthetic Victim LLC",
        "victim_domain": "",
        "post_date": "",
        "description": "This is a test alert from valtik-ransomware-victim-alerter.",
        "post_url": "https://ransomware.live/id/test-alert-0001",
        "raw": {},
    }
    any_fired = False
    for customer in wl.customers:
        match = Match(
            customer_domain=customer.get("domain", ""),
            customer_company=customer.get("company", ""),
            victim=synthetic_victim,
            confidence="high",
            match_type="test",
            matched_on="test",
        )
        payload = build_payload(match)
        url = customer.get("alert_webhook", "")
        if not url:
            continue
        any_fired = True
        if dry_run:
            click.echo(f"[dry-run] would POST to {url} for {customer.get('domain')}")
            continue
        ok, detail = send_webhook(url, payload)
        click.echo(f"{customer.get('domain')}: {'OK' if ok else 'FAIL'} ({detail})")
    if not any_fired:
        click.echo("No customers with alert_webhook configured.")


# ---------------------------------------------------------------------------
# list-groups
# ---------------------------------------------------------------------------
@main.command("list-groups", help="List all currently tracked ransomware groups.")
@click.option("--json", "as_json", is_flag=True)
def list_groups_cmd(as_json):
    client = RansomwareLiveClient()
    groups = client.groups()
    if as_json:
        click.echo(json.dumps(groups, indent=2, default=str))
        return
    click.echo(f"{len(groups)} groups tracked by ransomware.live:\n")
    for g in groups:
        if isinstance(g, dict):
            name = g.get("name") or g.get("group") or g.get("id") or "?"
            meta_bits = []
            if "last_seen" in g:
                meta_bits.append(f"last_seen={g['last_seen']}")
            if "victims" in g:
                meta_bits.append(f"victims={g['victims']}")
            suffix = f"  ({', '.join(meta_bits)})" if meta_bits else ""
            click.echo(f"  - {name}{suffix}")
        else:
            click.echo(f"  - {g}")


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------
@main.command("stats", help="Corpus stats from the local SQLite DB.")
@click.option("--db", "db_path", default=DEFAULT_DB, show_default=True)
def stats_cmd(db_path):
    storage = Storage(db_path)
    total = storage.victim_count()
    click.echo(f"Total victims in local corpus: {total}")
    groups = storage.group_counts()
    if not groups:
        click.echo("(no groups yet — run `check-now` first)")
        return
    click.echo("Per-group breakdown:")
    for g in groups[:50]:
        click.echo(f"  {g['count']:>5}  {g['group']}")


if __name__ == "__main__":
    main()
