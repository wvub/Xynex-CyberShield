# Xynex CyberShield

Real Time Cybersecurity Threat Intelligence Platform

CyberShield pulls public threat feeds into one place, scores what it finds, and alerts you when
something you care about appears. It is one Python service with a SQLite database and a built-in
dashboard. There is no front-end build, and only one
feed (URLhaus) needs a key, which is free.

## Run it

Needs Python 3.11 or newer.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cybershield            # http://127.0.0.1:8000
pytest
```

With Docker: `XYNEX_PASSWORD=choose-one docker compose up --build`

## What it does

- **Overview:** open alerts, live activity, vulnerability trends and feed health, updated as feeds change.
- **Vulnerabilities:** every flaw CISA confirms is being exploited, with ransomware use and due dates.
- **Indicators:** searchable malicious IPs and URLs, plus a plain-text IP blocklist for firewalls.
- **Scan:** paste logs, an email or a report to check every IP, URL, domain and CVE in it. The text is
  not stored and never leaves the server. Defanged forms such as `hxxp://evil[.]com` work.
- **Watchlist:** watch IPs, network ranges, domains, CVEs or product names and get alerts on matches.

## Feeds

| Feed | Provides | Checked every |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploited vulnerabilities | 1 hour |
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/) | Malware URLs (needs a free [Auth-Key](https://auth.abuse.ch/)) | 10 minutes |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet control servers | 15 minutes |
| [IPsum](https://github.com/stamparm/ipsum) | IPs on several blacklists | 6 hours |

"Real time" means the dashboard updates the moment a poll finds a change; data is as fresh as the feed.
If a feed fails, its last good data is kept, the dashboard shows the error, and it is retried with
backoff. Check each provider's terms before commercial use.

## Scoring

Each source gives an indicator a confidence, and agreement between sources raises the 0 to 100 score:
`1 - (1 - a)(1 - b)...`. Critical is 85 and up, high 65, medium 40. Vulnerabilities are high, or
critical when used by ransomware.

Treat scores as a guide:

- IPsum is built from other blacklists, so its agreement with another feed is not fully independent.
- Blacklists include internet-wide research scanners. Review the blocklist before enforcing it.
- A domain that hosts malware URLs is reported as medium, because it may be a shared site.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `XYNEX_PASSWORD` | none | Password for the whole app (any username). Required to listen beyond localhost |
| `XYNEX_HOST`, `XYNEX_PORT` | `127.0.0.1`, `8000` | Listen address |
| `XYNEX_DB` | `data/cybershield.db` | Database file |
| `XYNEX_ABUSECH_KEY` | none | Turns on the URLhaus feed |
| `XYNEX_WEBHOOK_URL` | none | Receives new alerts from feed updates as JSON with a Slack-compatible `text` |
| `XYNEX_IPSUM_MIN_LEVEL` | `3` | Blacklists an IP must be on to be included |

The password is sent with HTTP Basic, so put an HTTPS reverse proxy in front for remote access. Run a
single process per database: the poller lives inside the web server.

## API

`GET /api/summary`, `/api/vulns`, `/api/indicators`, `/api/alerts`, `/api/events`, `/api/feeds`,
`/api/watchlist`, `/api/blocklist.txt?min_score=65`, `/api/stream` (server-sent events)
· `POST /api/scan`, `/api/watchlist`, `/api/alerts/{id}/ack`, `/api/feeds/{name}/refresh`
· `DELETE /api/watchlist/{id}`. The schema is at `/openapi.json`.
