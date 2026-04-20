# valtik-ransomware-victim-alerter

Per-customer ransomware victim alerting for SOCs, MSSPs, and bug-bounty / DFIR consultants.

`ransomwatch`, `ransomware.live`, and `RansomwareMonitor` do a great job of
tracking the **feed** of leak-site posts. None of them do **per-customer
alerting**: "page me the moment *this specific customer* or *their vendor*
gets named by any ransomware group."

Commercial CTI platforms (Flashpoint, DarkOwl, Recorded Future, SOCRadar) do
this. None of the OSS projects do. That gap is this tool.

> This is the tech Valtik Studios uses to deliver post-breach forensics
> (Package B). We need to know the moment a client or one of their vendors
> is named.

## How it works

1. You maintain a `watchlist.yaml` of customer domains + company names
   (optionally synonyms, contact info, and per-customer alert channels).
2. The daemon polls [`ransomware.live`](https://ransomware.live/)'s public JSON
   API (`/recentvictims`) on a configurable interval.
3. Each newly-observed victim post is fuzzy-matched against the watchlist.
4. Matches at **MEDIUM** confidence or higher trigger alerts through the
   channels you've configured: webhook (Slack/Discord/Teams), email (SMTP),
   SMS (Twilio), or log-to-file.

We build on ransomware.live's feed instead of maintaining our own Tor-based
.onion scrapers. Respect their project — the `User-Agent` is
`valtik-ransomware-victim-alerter/<version>` and requests are throttled to
one every five seconds.

## Install

```bash
git clone https://github.com/valtikstudios/valtik-ransomware-victim-alerter.git
cd valtik-ransomware-victim-alerter
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
# optional extras:
pip install -e ".[fuzz,twilio,dev]"
```

Python 3.10+.

## Configure

Create `watchlist.yaml`:

```yaml
customers:
  - domain: acmedental.com
    company: "Acme Dental Partners"
    synonyms: ["Acme Dental", "Acme DP"]
    alert_webhook: https://hooks.slack.com/services/T000/B000/XXX
    alert_email: soc@valtikstudios.com
    contact: "pb@valtikstudios.com"

  - domain: sunlegal.com
    company: "Sun Legal LLC"
    synonyms: ["Sun Legal", "Sun & Partners"]
    alert_email: soc@valtikstudios.com

global:
  check_interval_minutes: 15
  include_descriptions: true
  keyword_matching: true   # also match keywords in post descriptions (LOW confidence)
```

All alert credentials (SMTP, Twilio, fallback Slack webhook) are loaded from
environment variables. Never hardcoded.

| Variable              | Purpose                            |
|-----------------------|------------------------------------|
| `SLACK_WEBHOOK_URL`   | Fallback webhook if none per-customer |
| `SMTP_HOST`           | SMTP server                        |
| `SMTP_PORT`           | Default 587                        |
| `SMTP_USER`           | SMTP username                      |
| `SMTP_PASSWORD`       | SMTP password                      |
| `SMTP_FROM`           | `From:` address                    |
| `TWILIO_ACCOUNT_SID`  | Twilio SID                         |
| `TWILIO_AUTH_TOKEN`   | Twilio token                       |
| `TWILIO_FROM_NUMBER`  | Twilio sender                      |

## Usage

```
valtik-ransomware-victim-alerter --help
```

Commands:

- `watch` — run the polling daemon
- `check-now` — one poll cycle, exit
- `report DOMAIN` — print all historical matches for a customer domain
- `test-webhook` — synthetic alert to every configured `alert_webhook`
- `list-groups` — list ransomware groups tracked by ransomware.live
- `stats` — local corpus stats

### One-shot dry run against the live feed

```bash
valtik-ransomware-victim-alerter check-now --watchlist watchlist.yaml --dry-run
```

### Cron every 15 minutes

```cron
*/15 * * * *  /opt/rwa/.venv/bin/valtik-ransomware-victim-alerter check-now \
                --watchlist /etc/rwa/watchlist.yaml \
                --db /var/lib/rwa/alerter.sqlite3 \
                --state /var/lib/rwa/state.json >> /var/log/rwa.log 2>&1
```

### systemd unit

```ini
# /etc/systemd/system/rwa.service
[Unit]
Description=Valtik Ransomware Victim Alerter
After=network-online.target

[Service]
Type=simple
User=rwa
Group=rwa
EnvironmentFile=/etc/rwa/rwa.env
ExecStart=/opt/rwa/.venv/bin/valtik-ransomware-victim-alerter watch \
          --watchlist /etc/rwa/watchlist.yaml \
          --db /var/lib/rwa/alerter.sqlite3 \
          --state /var/lib/rwa/state.json
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
```

## Match tiers

| Tier   | Trigger                                                            | Alerts? |
|--------|--------------------------------------------------------------------|---------|
| HIGH   | Exact domain match, exact company/synonym name match, domain found inside a post's description | Yes |
| MEDIUM | Substring or high-ratio fuzzy match of name                         | Yes |
| LOW    | Name/domain appears only as a keyword in the description            | Log-only, requires `keyword_matching: true` |

LOW is intentionally never dispatched to webhooks/email/SMS — too noisy.
Opt in to logging them with `keyword_matching: true`.

## Alert payload

Webhook bodies include a Slack/Discord/Teams-friendly `text` field plus the
full structured `alert` object:

```json
{
  "alert_id": "sha1-of-victim-and-customer",
  "severity": "high",
  "customer_domain": "acmedental.com",
  "customer_company": "Acme Dental Partners",
  "match_confidence": "high",
  "match_type": "domain_exact",
  "ransomware_group": "LockBit",
  "victim_name_on_leak": "Acme Dental Partners",
  "post_url": "https://ransomware.live/id/<uuid>",
  "post_date": "2026-04-20T03:22:00Z",
  "description_preview": "...",
  "recommended_actions": [
    "Immediately contact customer primary contact",
    "Verify via customer's public channels",
    "Initiate incident response process per SOW"
  ]
}
```

## Development

```bash
pip install -e ".[dev]"
pytest -v
```

## Disclaimer

This tool polls a **public threat-intel feed** published by
[ransomware.live](https://ransomware.live/). It does not connect to Tor or any
leak site directly, and it does not download stolen data. Use of this tool
should be coupled with legal review; alerting a customer that they appear on
a leak site is a sensitive conversation.

The authors are not affiliated with ransomware.live. Please donate to or
contribute to that project if you find this useful — without their feed, this
tool doesn't exist.

## License

MIT © 2026 Valtik Studios LLC
