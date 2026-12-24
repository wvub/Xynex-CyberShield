# Xynex CyberShield

Real Time Cybersecurity Threat Intelligence Platform

**Website: https://wvub.github.io/Xynex-CyberShield/**

CyberShield pulls public threat feeds into one place, scores what it finds, and alerts you when
something you care about appears. It runs in two ways:

- **Website (GitHub only):** GitHub Actions refreshes the data about once an hour and GitHub Pages
  hosts it. No server, no cost for a public repository.
- **Server:** a Python service that polls feeds every few minutes and pushes changes live.

## The website

To switch it on, open **Settings > Pages** and set **Source** to **GitHub Actions**. Then open
**Actions > Update site** and choose **Run workflow**. After that it updates itself.

- **Scan** runs in the visitor's browser. The text never leaves their device.
- **Watchlist** is saved in the visitor's browser, so it is private to them and to that browser.
- For malware URLs, get a free key at https://auth.abuse.ch and add it under **Settings > Secrets and
  variables > Actions** as `XYNEX_ABUSECH_KEY`. Check abuse.ch's terms on republishing first.
- Scheduled runs can start late, and GitHub pauses them after 60 days without repository activity.
  Turn them back on in the **Actions** tab.

To build it yourself: `cybershield-site _site && python3 -m http.server -d _site`

## Run the server

Needs Python 3.11 or newer.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cybershield            # http://127.0.0.1:8000
pytest
```

With Docker: `XYNEX_PASSWORD=choose-one docker compose up --build`

To open a server to the public, set `XYNEX_PUBLIC=1`. Anyone can then browse, search and scan (up to
1 MB); the watchlist, alerts and feed controls need the admin password. Put HTTPS in front, and keep
`/data` on a disk. If your host has no disk, set `XYNEX_EPHEMERAL=1` and list what you watch in
`XYNEX_WATCHLIST`.

## What it does

- **Globe:** a red 3D Earth to spin and zoom, with a column for every place that has listed addresses. The more
  there are, the taller it is. A button switches to the flat map, which older browsers get by default.
- **World map:** every listed IP address, lit up in the country where its network is registered. Click a
  country for its numbers, or open **Countries** for the full table with fair per-million rates.
- **Time machine:** a month-by-month race of the most attacked vendors since 2021, and a world replay that
  gains one day every day (the lists don't publish their past). The website keeps up to two years.
- **Predictions:** new flaws most likely to be attacked in the next 30 days, before CISA confirms them.
- **War room:** a full-screen tour of the world for a TV or wall monitor, with optional sound.
- **Threat arcade:** a space shooter where every invader is a real flaw. High scores stay in your browser.
- **Overview:** open alerts, live activity, vulnerability trends and feed health.
- **Vulnerabilities:** every flaw CISA confirms is being exploited, with ransomware use and due dates.
- **Indicators:** searchable malicious IPs and URLs, plus a plain-text IP blocklist for firewalls.
- **Scan:** paste logs, an email or a report to check every IP, URL, domain and CVE in it. The text is
  never stored. Defanged forms such as `hxxp://evil[.]com` work.
- **Watchlist:** watch IPs, network ranges, domains, CVEs or product names and get alerts on matches.

## Feeds

| Feed | Provides | Server checks every |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploited vulnerabilities | 1 hour |
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/) | Malware URLs (needs a free [Auth-Key](https://auth.abuse.ch/)) | 10 minutes |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet control servers | 15 minutes |
| [IPsum](https://github.com/stamparm/ipsum) | IPs on several blacklists | 6 hours |
| [FIRST EPSS](https://www.first.org/epss/) | Chance of attack for each flaw | 6 hours |

Names for predicted flaws come from the official [CVE list](https://github.com/CVEProject/cvelistV5).

The website checks every feed about once an hour. Data is only as fresh as the feed itself.
If a feed fails, its last good data is kept, the dashboard shows the error, and it is retried with
backoff. Check each provider's terms before commercial use.

## Countries

The country is where an address's network is registered. It is not where the attacker is: attacks often
come through rented or hacked machines. The map scatters addresses at random inside each country,
because their exact place is unknown. IPv6 addresses and website names have no country.

The lookup and the map ship with the code, so no address is ever sent to a location service. To
refresh them, run `python tools/build_world.py` and commit the result.

- Country data: [NRO](https://www.nro.net/), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/),
  through [ip-location-db](https://github.com/sapics/ip-location-db). Converted to a compact format.
- Map shapes: [Natural Earth](https://www.naturalearthdata.com/), through
  [world-atlas](https://github.com/topojson/world-atlas).
- Typeface: [Familjen Grotesk](https://github.com/Familjen/Familjen-Grotesk), SIL Open Font License.

## Scoring

Each source gives an indicator a confidence, and agreement between sources raises the 0 to 100 score:
`1 - (1 - a)(1 - b)...`. Critical is 85 and up, high 65, medium 40. Vulnerabilities are high, or
critical when used by ransomware.

Treat scores as a guide:

- IPsum is built from other blacklists, so its agreement with another feed is not fully independent.
- Blacklists include internet-wide research scanners. Review the blocklist before enforcing it.
- A domain that hosts malware URLs is reported as medium, because it may be a shared site.

## Server settings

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

## Server API

`GET /api/summary`, `/api/world`, `/api/predictions`, `/api/history`, `/api/vulns`, `/api/indicators`, `/api/alerts`, `/api/events`, `/api/feeds`,
`/api/watchlist`, `/api/blocklist.txt?min_score=65`, `/api/stream` (server-sent events)
· `POST /api/scan`, `/api/watchlist`, `/api/alerts/{id}/ack`, `/api/feeds/{name}/refresh`
· `DELETE /api/watchlist/{id}`. The schema is at `/openapi.json`.
