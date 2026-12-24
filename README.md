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

## Put it online

The repository includes a [Render](https://render.com) Blueprint (`render.yaml`) for a public site:

1. In Render choose **New > Blueprint** and connect this repository.
2. Fill in `XYNEX_WATCHLIST` with what you want to watch, such as `Fortinet, example.com`, or leave it
   empty. Leave `XYNEX_ABUSECH_KEY` empty, or paste a free key from https://auth.abuse.ch for URLhaus.
3. Deploy. Your site gets an HTTPS address ending in `onrender.com`.
4. Copy the generated `XYNEX_PASSWORD` from the service's **Environment** page and use it to sign in.

The Blueprint uses the free plan, which has limits:

- The site sleeps after about 15 minutes without visitors. The next visit wakes it, which is slow, and
  feeds aren't checked while it sleeps.
- There is no disk. After a restart the threat data reloads from the feeds, but activity history,
  acknowledged alerts and watchlist edits made in the dashboard are gone. `XYNEX_WATCHLIST` is kept.

On a paid instance, attach a disk at `/data` and remove `XYNEX_EPHEMERAL` to keep everything.

With `XYNEX_PUBLIC=1` anyone can browse, search and scan (up to 1 MB). The watchlist, alerts and feed
controls need the admin password. Visitors are rate limited and see malware URLs in defanged form.
Any other Docker host works the same way: keep `/data` on a disk and put HTTPS in front.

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
| `XYNEX_PUBLIC` | off | `1` opens the site to everyone; the password (12+ characters) becomes the admin login |
| `XYNEX_WATCHLIST` | none | Comma-separated entries added to the watchlist at every start |
| `XYNEX_EPHEMERAL` | off | `1` warns the admin that dashboard changes are lost on restart |
| `XYNEX_CLIENT_IP_HEADER` | none | Header your proxy sets to the visitor's address, for rate limits |
| `XYNEX_HOST`, `XYNEX_PORT` | `127.0.0.1`, `8000` | Listen address (`PORT` also works) |
| `XYNEX_DB` | `data/cybershield.db` | Database file |
| `XYNEX_ABUSECH_KEY` | none | Turns on the URLhaus feed |
| `XYNEX_WEBHOOK_URL` | none | Receives new alerts as JSON (not those from a feed's first load) with a Slack-compatible `text` |
| `XYNEX_IPSUM_MIN_LEVEL` | `3` | Blacklists an IP must be on to be included |

The password is sent with HTTP Basic, so put an HTTPS reverse proxy in front for remote access. Run a
single process per database: the poller lives inside the web server.

## API

`GET /api/summary`, `/api/vulns`, `/api/indicators`, `/api/alerts`, `/api/events`, `/api/feeds`,
`/api/watchlist`, `/api/blocklist.txt?min_score=65`, `/api/stream` (server-sent events)
· `POST /api/scan`, `/api/watchlist`, `/api/alerts/{id}/ack`, `/api/feeds/{name}/refresh`
· `DELETE /api/watchlist/{id}`. The schema is at `/openapi.json`.
