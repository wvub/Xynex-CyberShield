"""SQLite storage: ingest, scoring, watchlist matching and queries."""
import ipaddress
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from . import geo
from .extract import classify, extract
from .feeds import FEEDS, Feed, Indicator, Vulnerability

SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, host TEXT NOT NULL,
  score INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT 'low',
  first_seen TEXT NOT NULL, country TEXT, UNIQUE (type, value));
CREATE INDEX IF NOT EXISTS indicators_score ON indicators (score DESC, first_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS indicators_host ON indicators (host) WHERE host != '';
CREATE TABLE IF NOT EXISTS sightings (
  indicator_id INTEGER NOT NULL REFERENCES indicators ON DELETE CASCADE, source TEXT NOT NULL,
  confidence REAL NOT NULL, threat TEXT NOT NULL, detail TEXT NOT NULL,
  PRIMARY KEY (indicator_id, source)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS vulns (
  cve TEXT PRIMARY KEY, vendor TEXT NOT NULL, product TEXT NOT NULL, name TEXT NOT NULL,
  description TEXT NOT NULL, action TEXT NOT NULL, date_added TEXT NOT NULL, due_date TEXT NOT NULL,
  ransomware INTEGER NOT NULL, severity TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS vulns_added ON vulns (date_added DESC);
CREATE TABLE IF NOT EXISTS feeds (
  name TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending', last_run TEXT, last_success TEXT,
  error TEXT NOT NULL DEFAULT '', items INTEGER NOT NULL DEFAULT 0,
  url TEXT NOT NULL DEFAULT '', etag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, detail TEXT NOT NULL, ref TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS watchlist (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL,
  created TEXT NOT NULL, UNIQUE (kind, value));
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, watch_id INTEGER NOT NULL REFERENCES watchlist ON DELETE CASCADE,
  severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, ref TEXT NOT NULL,
  acked INTEGER NOT NULL DEFAULT 0, UNIQUE (watch_id, ref));
CREATE TABLE IF NOT EXISTS history (
  day TEXT NOT NULL, country TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (day, country)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scores (cve TEXT PRIMARY KEY, chance REAL NOT NULL, date TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS scores_chance ON scores (chance DESC);
CREATE TABLE IF NOT EXISTS scores_before (cve TEXT PRIMARY KEY, chance REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS reports (day TEXT PRIMARY KEY, report TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cve_info (cve TEXT PRIMARY KEY, info TEXT NOT NULL) WITHOUT ROWID;
"""

SEVERITIES = ("critical", "high", "medium", "low")
MAX_ITEM_EVENTS = 25  # per feed run, so one big update can't flood the activity stream
KEEP_EVENTS = 5000
KEEP_HISTORY_DAYS = 730
MIN_CHANCE = 0.1  # lower scores are only kept for recent or known-exploited flaws
KEEP_REPORTS = 60
MIN_JUMP = 0.05  # a smaller rise in attack chance is not news
BACKFILL_DAYS = 90  # how far back a new keyword watch looks for vulnerabilities


def severity_for(score: int) -> str:
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


def _headline(report: dict) -> str:
    """One sentence that sums up the day, for the page and the feed."""
    flaws, gang = len(report["flaws"]), sum(1 for f in report["flaws"] if f["ransomware"])
    parts = []
    if flaws:
        parts.append(f"{flaws} new {'flaw' if flaws == 1 else 'flaws'} under attack"
                     + (f", {gang} used by ransomware" if gang else ""))
    if report["since"] and report["total"] != report["before"]:
        change = report["total"] - report["before"]
        parts.append(f"{abs(change):,} {'more' if change > 0 else 'fewer'} hostile {'address' if abs(change) == 1 else 'addresses'}")
    if report["jumps"]:
        parts.append(f"{len(report['jumps'])} {'flaw' if len(report['jumps']) == 1 else 'flaws'} suddenly more likely to be attacked")
    text = "; ".join(parts) or "A quiet day: nothing new so far"
    return text[0].upper() + text[1:]


class _Combine:
    """Noisy-OR: each source independently raises the score, which never exceeds 100."""

    def __init__(self):
        self.miss = 1.0

    def step(self, confidence):
        self.miss *= 1 - confidence

    def finalize(self):
        return round(100 * (1 - self.miss))


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def today() -> date:
    return datetime.now(UTC).date()


def _like(text: str) -> str:
    return "%" + re.sub(r"([\\%_])", r"\\\1", text) + "%"


class Watch:
    """A watchlist entry compiled for matching."""

    def __init__(self, row):
        self.id, self.kind, self.value = row["id"], row["kind"], row["value"]
        if self.kind in ("ip", "cidr"):
            self.network = ipaddress.ip_network(self.value)
        elif self.kind in ("keyword", "cve"):
            self.pattern = re.compile(rf"(?<!\w){re.escape(self.value)}(?!\w)", re.I)

    def matches_indicator(self, type_: str, value: str, host: str) -> bool:
        if self.kind == "url":
            return type_ == "url" and value == self.value
        if self.kind == "domain":
            return host == self.value or host.endswith("." + self.value)
        if self.kind in ("ip", "cidr"):
            try:
                return ipaddress.ip_address(value if type_ == "ip" else host) in self.network
            except ValueError:
                return False
        return False

    def matches_vuln(self, v) -> bool:
        return self.kind in ("keyword", "cve") and bool(
            self.pattern.search(f"{v['cve']} | {v['vendor']} {v['product']} | {v['name']}"))


class Store:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            if "country" not in {c["name"] for c in db.execute("PRAGMA table_info(indicators)")}:
                db.execute("ALTER TABLE indicators ADD COLUMN country TEXT")
            # Look every address up again when the country data has been updated.
            version = int(geo.data_date().replace("-", ""))
            if db.execute("PRAGMA user_version").fetchone()[0] != version:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE indicators SET country=NULL")
                self._locate(db)
                db.execute(f"PRAGMA user_version={version}")
                db.execute("COMMIT")
            db.executemany("INSERT OR IGNORE INTO feeds (name) VALUES (?)", [(n,) for n in FEEDS])

    @contextmanager
    def _connect(self, write: bool = False):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=NORMAL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.execute("COMMIT")
        finally:
            db.close()  # rolls back if we never committed

    @staticmethod
    def _locate(db) -> None:
        db.create_function("country_of", 1, geo.country, deterministic=True)
        db.execute("UPDATE indicators SET country=country_of(CASE type WHEN 'ip' THEN value ELSE host END)"
                   " WHERE country IS NULL")

    # ---- ingest ----------------------------------------------------------------

    def ingest(self, feed: Feed, items: list, cache: dict) -> dict:
        """Replace this feed's snapshot. Returns the new events and alerts."""
        with self._connect(write=True) as db:
            first = db.execute("SELECT last_success FROM feeds WHERE name=?", (feed.name,)).fetchone()[0] is None
            if feed.kind == "vulns":
                total, new, vanished = self._put_vulns(db, items)
            elif feed.kind == "scores":
                total, new, vanished = self._put_scores(db, items)
            else:
                total, new, vanished = self._put_indicators(db, feed.name, items)
                self._record_day(db)

            events = []
            if first:
                # The initial load is history, not news: one line rather than thousands.
                events.append(("feed", "info", f"{feed.label} connected", f"{total:,} entries loaded", feed.name))
            elif new or vanished:
                notable = [n for n in new if n["severity"] in ("critical", "high")]
                notable.sort(key=lambda n: SEVERITIES.index(n["severity"]))
                events += [(feed.kind, n["severity"], n["title"], n["detail"], n["ref"])
                           for n in reversed(notable[:MAX_ITEM_EVENTS])]
                events.append(("feed", "info", f"{feed.label} updated",
                               f"{len(new):,} new, {vanished:,} removed", feed.name))
            watches = [Watch(r) for r in db.execute("SELECT * FROM watchlist")]
            if first:
                new = [n for n in new if feed.kind == "indicators" or self._recent(n["row"])]
            alerts = self._raise_alerts(db, watches, new)
            stamp = now()
            db.execute("UPDATE feeds SET status='ok', error='', last_run=?, last_success=?, items=?, url=?, etag=?"
                       " WHERE name=?", (stamp, stamp, total, cache.get("url", ""), cache.get("etag", ""), feed.name))
            saved = self._log(db, events)
        return {"events": saved, "alerts": alerts, "first": first}

    def _put_vulns(self, db, items: list[Vulnerability]):
        known = {r[0] for r in db.execute("SELECT cve FROM vulns")}
        rows = {v.cve: dict(cve=v.cve, vendor=v.vendor, product=v.product, name=v.name,
                            description=v.description, action=v.action, date_added=v.date_added,
                            due_date=v.due_date, ransomware=int(v.ransomware),
                            severity="critical" if v.ransomware else "high") for v in items}
        db.executemany(
            "INSERT OR REPLACE INTO vulns VALUES (:cve,:vendor,:product,:name,:description,:action,"
            ":date_added,:due_date,:ransomware,:severity)", rows.values())
        gone = known - rows.keys()
        db.executemany("DELETE FROM vulns WHERE cve=?", [(c,) for c in gone])
        return len(rows), [self._vuln_hit(r) for c, r in rows.items() if c not in known], len(gone)

    @staticmethod
    def _put_scores(db, items):
        """Keep the scores we can show: known-exploited flaws, recent ones, and anything likely."""
        known = {r[0] for r in db.execute("SELECT cve FROM vulns")}
        recent = Store._recent_cves()
        before = db.execute("SELECT date FROM scores LIMIT 1").fetchone()
        if before and items and items[0].date > before["date"]:  # a new forecast: remember the last one to compare
            db.execute("DELETE FROM scores_before")
            db.execute("INSERT INTO scores_before SELECT cve, chance FROM scores")
        db.execute("DELETE FROM scores")
        db.executemany("INSERT OR REPLACE INTO scores VALUES (?,?,?)", (
            (s.cve, s.chance, s.date) for s in items
            if s.chance >= MIN_CHANCE or s.cve >= recent or s.cve in known or not known))
        return len(items), [], 0

    @staticmethod
    def _recent_cves() -> str:
        """Every CVE from last year or this year sorts at or after this."""
        return f"CVE-{today().year - 1}-"

    @staticmethod
    def _record_day(db) -> None:
        """Today's totals per country, replaced on every check, for the time machine."""
        day = today().isoformat()
        db.execute("DELETE FROM history WHERE day=? OR day < ?",
                   (day, (today() - timedelta(days=KEEP_HISTORY_DAYS)).isoformat()))
        db.execute("INSERT INTO history SELECT ?, country, COUNT(*) FROM indicators WHERE type='ip' GROUP BY country", (day,))

    def _put_indicators(self, db, source: str, items: list[Indicator]):
        db.execute("CREATE TEMP TABLE incoming (type, value, host, confidence, threat, detail,"
                   " PRIMARY KEY (type, value))")
        # Keep the most confident row if a feed repeats an indicator.
        db.executemany("INSERT OR REPLACE INTO incoming VALUES (?,?,?,?,?,?)",
                       [(i.type, i.value, i.host, i.confidence, i.threat, i.detail)
                        for i in sorted(items, key=lambda i: i.confidence)])
        last_id = db.execute("SELECT COALESCE(MAX(id), 0) FROM indicators").fetchone()[0]
        db.execute("INSERT OR IGNORE INTO indicators (type, value, host, first_seen)"
                   " SELECT type, value, host, ? FROM incoming", (now(),))
        self._locate(db)
        db.execute("INSERT OR REPLACE INTO sightings SELECT i.id, ?, n.confidence, n.threat, n.detail"
                   " FROM incoming n JOIN indicators i USING (type, value)", (source,))
        db.execute("DELETE FROM sightings WHERE source=? AND indicator_id NOT IN"
                   " (SELECT i.id FROM incoming n JOIN indicators i USING (type, value))", (source,))
        vanished = db.execute("DELETE FROM indicators WHERE id NOT IN"
                              " (SELECT indicator_id FROM sightings)").rowcount
        db.create_aggregate("combine", 1, _Combine)
        db.create_function("severity_for", 1, severity_for, deterministic=True)
        db.execute("UPDATE indicators SET score=s.score, severity=severity_for(s.score) FROM"
                   " (SELECT indicator_id, combine(confidence) score FROM sightings GROUP BY 1) s"
                   " WHERE s.indicator_id=indicators.id AND s.score != indicators.score")
        new = [self._indicator_hit(r) for r in db.execute(
            "SELECT i.*, s.threat, s.detail FROM indicators i JOIN sightings s ON s.indicator_id=i.id"
            " WHERE i.id > ? AND s.source=?", (last_id, source))]
        total = db.execute("SELECT COUNT(*) FROM incoming").fetchone()[0]
        db.execute("DROP TABLE incoming")
        return total, new, vanished

    @staticmethod
    def _vuln_hit(row) -> dict:
        return {"row": row, "ref": row["cve"], "severity": row["severity"],
                "title": f"{row['cve']} exploited in the wild", "detail": row["name"]}

    @staticmethod
    def _indicator_hit(row) -> dict:
        return {"row": row, "ref": row["value"], "severity": row["severity"],
                "title": row["value"], "detail": f"{row['threat']} · {row['detail']}"}

    @staticmethod
    def _recent(row) -> bool:
        return row["date_added"] >= (today() - timedelta(days=BACKFILL_DAYS)).isoformat()

    def _raise_alerts(self, db, watches: list[Watch], hits: list[dict]) -> list[dict]:
        out = []
        for hit in hits if watches else ():
            row = hit["row"]
            is_vuln = "cve" in row.keys()
            for watch in watches:
                if not (watch.matches_vuln(row) if is_vuln
                        else watch.matches_indicator(row["type"], row["value"], row["host"])):
                    continue
                alert = {"ts": now(), "watch_id": watch.id, "severity": hit["severity"],
                         "title": f"{watch.value}: {hit['title']}", "detail": hit["detail"], "ref": hit["ref"]}
                cursor = db.execute("INSERT OR IGNORE INTO alerts (ts, watch_id, severity, title, detail, ref)"
                                    " VALUES (:ts,:watch_id,:severity,:title,:detail,:ref)", alert)
                if cursor.rowcount:
                    out.append({"id": cursor.lastrowid, "acked": 0, **alert})
        return out

    def _log(self, db, events: list[tuple]) -> list[dict]:
        out = []
        for kind, severity, title, detail, ref in events:
            event = {"ts": now(), "kind": kind, "severity": severity, "title": title, "detail": detail, "ref": ref}
            event["id"] = db.execute("INSERT INTO events (ts, kind, severity, title, detail, ref) VALUES"
                                     " (:ts,:kind,:severity,:title,:detail,:ref)", event).lastrowid
            out.append(event)
        db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (KEEP_EVENTS,))
        return out

    # ---- feed state ------------------------------------------------------------

    def feed_unchanged(self, name: str) -> None:
        with self._connect(write=True) as db:
            db.execute("UPDATE feeds SET status='ok', error='', last_run=?, last_success=? WHERE name=?",
                       (now(), now(), name))
            if FEEDS[name].kind == "indicators":
                self._record_day(db)

    def feed_failed(self, name: str, error: str) -> list[dict]:
        """Record a failure; existing data is kept. Logs an event only when a feed first breaks."""
        with self._connect(write=True) as db:
            was = db.execute("SELECT status FROM feeds WHERE name=?", (name,)).fetchone()[0]
            db.execute("UPDATE feeds SET status='error', error=?, last_run=? WHERE name=?", (error, now(), name))
            if was == "error":
                return []
            return self._log(db, [("feed", "warning", f"{FEEDS[name].label} unavailable", error, name)])

    def feeds(self) -> list[dict]:
        with self._connect() as db:
            rows = {r["name"]: dict(r) for r in db.execute("SELECT * FROM feeds")}
        return [{**rows[f.name], "label": f.label, "interval": f.interval} for f in FEEDS.values()]

    # ---- queries ---------------------------------------------------------------

    def summary(self, period: str) -> dict:
        end = today()
        if period == "12m":
            starts = [date(end.year + (end.month - 1 - back) // 12, (end.month - 1 - back) % 12 + 1, 1)
                      for back in range(11, -1, -1)]
        elif period == "90d":
            starts = [end - timedelta(days=7 * n - 1) for n in range(13, 0, -1)]
        else:
            starts = [end - timedelta(days=n) for n in range(29, -1, -1)]
        since = starts[0].isoformat()
        buckets = [{"start": s.isoformat(), "count": 0} for s in starts]
        with self._connect() as db:
            for added, count in db.execute(
                    "SELECT date_added, COUNT(*) FROM vulns WHERE date_added >= ? GROUP BY 1", (since,)):
                next(b for b in reversed(buckets) if b["start"] <= added)["count"] += count
            severity = dict(db.execute("SELECT severity, COUNT(*) FROM indicators GROUP BY 1").fetchall())
            alerts = dict(db.execute("SELECT severity, COUNT(*) FROM alerts WHERE acked=0 GROUP BY 1").fetchall())
            return {
                "indicators": sum(severity.values()),
                "indicators_by_severity": [{"severity": s, "count": severity.get(s, 0)} for s in SEVERITIES],
                "open_alerts": sum(alerts.values()),
                "critical_alerts": alerts.get("critical", 0),
                "vulns_total": db.execute("SELECT COUNT(*) FROM vulns").fetchone()[0],
                "vulns_7d": db.execute("SELECT COUNT(*) FROM vulns WHERE date_added >= ?",
                                       ((end - timedelta(days=6)).isoformat(),)).fetchone()[0],
                "ransomware_total": db.execute("SELECT COUNT(*) FROM vulns WHERE ransomware").fetchone()[0],
                "period": {
                    "since": since,
                    "vulns": sum(b["count"] for b in buckets),
                    "trend": buckets,
                    "vendors": [dict(r) for r in db.execute(
                        "SELECT vendor, COUNT(*) count FROM vulns WHERE date_added >= ? GROUP BY 1"
                        " ORDER BY 2 DESC, 1 LIMIT 8", (since,))],
                },
            }

    def _with_sources(self, db, rows) -> list[dict]:
        out = [dict(r) for r in rows]
        for item in out:
            item["sources"] = [dict(r) for r in db.execute(
                "SELECT source, confidence, threat, detail FROM sightings WHERE indicator_id=?"
                " ORDER BY confidence DESC", (item["id"],))]
        return out

    def world(self) -> dict:
        """Malicious IP addresses by country, for every country, plus the most dangerous ones."""
        countries = {code: {"code": code, "total": 0, **dict.fromkeys(SEVERITIES, 0), "addresses": size}
                     for code, size in geo.address_counts().items()}
        unknown = critical = 0
        with self._connect() as db:
            for code, severity, count in db.execute(
                    "SELECT country, severity, COUNT(*) FROM indicators WHERE type='ip' GROUP BY 1, 2"):
                critical += count if severity == "critical" else 0
                if code in countries:
                    countries[code][severity] = count
                    countries[code]["total"] += count
                else:
                    unknown += count
            worst = [dict(r) for r in db.execute(
                "SELECT value, country, score FROM indicators WHERE type='ip' AND severity='critical'"
                " ORDER BY score DESC, first_seen DESC, id DESC LIMIT 200")]
        return {"countries": sorted(countries.values(), key=lambda c: (-c["total"], c["code"])),
                "unknown": unknown, "critical": critical, "worst": worst, "located": geo.data_date()}

    def indicators(self, q="", type_="", severity="", source="", country="", limit=50, offset=0) -> dict:
        where, args = ["1"], []
        if q:
            where.append("value LIKE ? ESCAPE '\\'")
            args.append(_like(q))
        if type_:
            where.append("type=?")
            args.append(type_)
        if severity:
            where.append("severity=?")
            args.append(severity)
        if source:
            where.append("id IN (SELECT indicator_id FROM sightings WHERE source=?)")
            args.append(source)
        if country:
            where.append("country=?")
            args.append(country)
        clause = " AND ".join(where)
        with self._connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM indicators WHERE {clause}", args).fetchone()[0]
            rows = db.execute(f"SELECT * FROM indicators WHERE {clause}"
                              " ORDER BY score DESC, first_seen DESC, id DESC LIMIT ? OFFSET ?",
                              (*args, limit, offset)).fetchall()
            return {"total": total, "items": self._with_sources(db, rows)}

    def history(self) -> dict:
        """Addresses per country for each recorded day, and exploited flaws added per month and vendor."""
        with self._connect() as db:
            days = [r[0] for r in db.execute("SELECT DISTINCT day FROM history ORDER BY day")]
            at = {day: i for i, day in enumerate(days)}
            countries: dict[str, list[int]] = {}
            for day, country, count in db.execute("SELECT day, country, count FROM history"):
                countries.setdefault(country, [0] * len(days))[at[day]] = count
            flaws = [list(r) for r in db.execute(
                "SELECT substr(date_added, 1, 7), vendor, COUNT(*) FROM vulns GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2")]
        return {"days": days, "countries": countries, "flaws": flaws, "reports": self.reports()}

    def _jumps(self, db, limit: int = 6) -> list[dict]:
        return [dict(r) for r in db.execute(
            "SELECT s.cve, s.chance, b.chance AS before FROM scores s JOIN scores_before b USING (cve)"
            " WHERE s.chance - b.chance >= ? ORDER BY s.chance - b.chance DESC, s.cve DESC LIMIT ?", (MIN_JUMP, limit))]

    def write_report(self) -> dict:
        """What changed today. Rewritten on every check until the day (in UTC) is over, then left alone."""
        day = today().isoformat()
        with self._connect(write=True) as db:
            earlier = [json.loads(r[0]) for r in db.execute("SELECT report FROM reports WHERE day < ?", (day,))]
            # CISA can add a flaw late in the day, after our last check, so look back and skip what was reported.
            told = {f["cve"] for r in earlier for f in r["flaws"]}
            flaws = [{k: r[k] for k in ("cve", "vendor", "product", "name", "action", "ransomware")} for r in db.execute(
                "SELECT * FROM vulns WHERE date_added >= ? ORDER BY ransomware DESC, date_added DESC, cve DESC",
                ((today() - timedelta(days=3 if earlier else 1)).isoformat(),)) if r["cve"] not in told]

            scored = (db.execute("SELECT date FROM scores LIMIT 1").fetchone() or {"date": ""})["date"]
            jumps = []
            if scored and scored not in {r["scored"] for r in earlier}:
                for jump in self._jumps(db):
                    known = db.execute("SELECT vendor, product, name AS title FROM vulns WHERE cve=?", (jump["cve"],)).fetchone()
                    info = db.execute("SELECT info FROM cve_info WHERE cve=?", (jump["cve"],)).fetchone()
                    info = dict(known) if known else json.loads(info["info"]) if info else {}
                    if not info.get("rejected"):
                        jumps.append({**jump, **{k: info.get(k, "") for k in ("vendor", "product", "title")}})

            counts: dict[str, dict[str, int]] = {}
            days = [r[0] for r in db.execute("SELECT DISTINCT day FROM history WHERE day <= ? ORDER BY day DESC LIMIT 2", (day,))]
            for r in db.execute(f"SELECT * FROM history WHERE day IN ({','.join('?' * len(days))})", days):
                counts.setdefault(r["day"], {})[r["country"]] = r["count"]
            new, old = counts.get(day, {}), counts.get(days[1], {}) if len(days) == 2 and days[0] == day else {}
            moves = sorted(((code, old.get(code, 0), new.get(code, 0)) for code in new.keys() | old.keys() if code) if old else (),
                           key=lambda m: (-abs(m[2] - m[1]), m[0]))
            moved = lambda way: [{"code": c, "before": b, "total": t} for c, b, t in moves if (t - b) * way > 0][:5]
            report = {"day": day, "since": days[1] if old else "", "total": sum(new.values()), "before": sum(old.values()),
                      "flaws": flaws, "up": moved(1), "down": moved(-1), "jumps": jumps,
                      "scored": scored if scored not in {r["scored"] for r in earlier} else ""}
            report["headline"] = _headline(report)
            db.execute("INSERT OR REPLACE INTO reports VALUES (?,?)", (day, json.dumps(report)))
            db.execute("DELETE FROM reports WHERE day NOT IN (SELECT day FROM reports ORDER BY day DESC LIMIT ?)", (KEEP_REPORTS,))
        return report

    def reports(self) -> list[dict]:
        """Newest first."""
        with self._connect() as db:
            return [json.loads(r[0]) for r in db.execute("SELECT report FROM reports ORDER BY day DESC")]

    def import_history(self, saved: dict) -> int:
        """Fill in days we have no record of. Returns how many were added. Raises ValueError if malformed."""
        try:
            days, countries = saved["days"], saved["countries"]
            rows = [(date.fromisoformat(day).isoformat(), country, int(counts[i]))
                    for country, counts in countries.items() for i, day in enumerate(days)]
            if any(not re.fullmatch("([A-Z]{2})?", c) or n < 0 or day > today().isoformat() for day, c, n in rows):
                raise ValueError("bad value")
            reports = [(date.fromisoformat(r["day"]).isoformat(), json.dumps(r)) for r in saved.get("reports", [])
                       if {"since", "total", "before", "flaws", "up", "down", "jumps", "scored", "headline"} <= r.keys()
                       and r["day"] < today().isoformat()]
        except (KeyError, TypeError, IndexError, AttributeError, ValueError) as exc:
            raise ValueError(f"Unusable history: {exc!r}") from None
        with self._connect(write=True) as db:
            have = {r[0] for r in db.execute("SELECT DISTINCT day FROM history")}
            db.executemany("INSERT INTO history VALUES (?,?,?)", [r for r in rows if r[0] not in have and r[2]])
            db.executemany("INSERT OR IGNORE INTO reports VALUES (?,?)", reports)
        return len(set(days) - have)

    def predictions(self, limit: int = 30) -> dict:
        """Recent flaws most likely to be attacked soon that CISA has not confirmed yet."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT s.cve, s.chance, s.date, i.info FROM scores s LEFT JOIN cve_info i USING (cve)"
                " WHERE s.cve >= ? AND s.cve NOT IN (SELECT cve FROM vulns)"
                " AND COALESCE(json_extract(i.info, '$.rejected'), 0) = 0"
                " ORDER BY s.chance DESC, s.cve DESC LIMIT ?", (self._recent_cves(), limit)).fetchall()
        blank = {"title": "", "vendor": "", "product": "", "published": ""}
        return {"date": rows[0]["date"] if rows else "",
                "items": [{"cve": r["cve"], "chance": r["chance"], **blank, **json.loads(r["info"] or "{}")} for r in rows]}

    def undescribed(self) -> list[str]:
        with self._connect() as db:
            known = {r[0] for r in db.execute("SELECT cve FROM cve_info")}
            known |= {r[0] for r in db.execute("SELECT cve FROM vulns")}
            jumps = [j["cve"] for j in self._jumps(db)]
        wanted = dict.fromkeys([p["cve"] for p in self.predictions(40)["items"]] + jumps)
        return [cve for cve in wanted if cve not in known]

    def describe(self, cve: str, info: dict) -> None:
        with self._connect(write=True) as db:
            db.execute("INSERT OR REPLACE INTO cve_info VALUES (?,?)", (cve, json.dumps(info)))

    def vulns(self, q="", ransomware=False, sort="new", limit=50, offset=0) -> dict:
        where, args = ["1"], []
        if q:
            where.append("(cve || ' ' || vendor || ' ' || product || ' ' || name) LIKE ? ESCAPE '\\'")
            args.append(_like(q))
        if ransomware:
            where.append("ransomware=1")
        clause = " AND ".join(where)
        with self._connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM vulns WHERE {clause}", args).fetchone()[0]
            order = "s.chance DESC, " if sort == "chance" else ""
            rows = db.execute("SELECT v.*, s.chance FROM (SELECT * FROM vulns"
                              f" WHERE {clause}) v LEFT JOIN scores s USING (cve) ORDER BY {order}date_added DESC, cve DESC"
                              " LIMIT ? OFFSET ?", (*args, limit, offset))
            return {"total": total, "items": [dict(r) for r in rows]}

    def blocklist(self, min_score: int) -> list[str]:
        with self._connect() as db:
            return [r[0] for r in db.execute(
                "SELECT value FROM indicators WHERE type='ip' AND score >= ? ORDER BY score DESC, value",
                (min_score,))]

    def scan(self, text: str) -> dict:
        """Check every indicator in some text. A domain is reported when it hosts known malware URLs,
        which for shared hosting does not mean the whole domain is malicious."""
        found = extract(text)
        hits = []
        with self._connect() as db:
            for (kind, value), seen in found.items():
                base = {"kind": kind, "value": value, **seen}
                if kind == "cve":
                    row = db.execute("SELECT * FROM vulns WHERE cve=?", (value,)).fetchone()
                    if row:
                        hits.append({**base, "severity": row["severity"], "reason": row["name"]})
                    continue
                if kind != "domain":
                    row = db.execute("SELECT * FROM indicators WHERE type=? AND value=?", (kind, value)).fetchone()
                    if row:
                        item = self._with_sources(db, [row])[0]
                        reason = "; ".join(f"{s['threat']} ({s['source']}: {s['detail']})" for s in item["sources"])
                        hits.append({**base, "severity": row["severity"], "score": row["score"], "reason": reason})
                        continue
                if kind != "url":
                    urls = db.execute("SELECT COUNT(*) FROM indicators WHERE host=?", (value,)).fetchone()[0]
                    if urls:
                        hits.append({**base, "severity": "medium",
                                     "reason": f"Hosts {urls} known malware URL{'s' * (urls != 1)}"})
        hits.sort(key=lambda h: (SEVERITIES.index(h["severity"]), -h["count"]))
        return {"checked": len(found), "hits": hits}

    def events(self, limit: int) -> list[dict]:
        with self._connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]

    # ---- watchlist and alerts --------------------------------------------------

    def watchlist(self) -> list[dict]:
        with self._connect() as db:
            return [dict(r) for r in db.execute(
                "SELECT w.*, (SELECT COUNT(*) FROM alerts WHERE watch_id=w.id) alerts"
                " FROM watchlist w ORDER BY id DESC")]

    def add_watch(self, value: str, note: str) -> dict:
        """Add an entry and match it against what is already known. Raises ValueError if present."""
        kind, value = classify(value)
        with self._connect(write=True) as db:
            try:
                watch_id = db.execute("INSERT INTO watchlist (kind, value, note, created) VALUES (?,?,?,?)",
                                      (kind, value, note, now())).lastrowid
            except sqlite3.IntegrityError:
                raise ValueError(f"{value} is already on the watchlist") from None
            watch = Watch({"id": watch_id, "kind": kind, "value": value})
            if kind in ("keyword", "cve"):
                hits = [self._vuln_hit(r) for r in db.execute("SELECT * FROM vulns")
                        if kind == "cve" or self._recent(r)]
            else:
                hits = [self._indicator_hit(r) for r in db.execute(
                    "SELECT i.*, s.threat, s.detail FROM indicators i JOIN sightings s ON s.indicator_id=i.id"
                    " GROUP BY i.id HAVING s.confidence = MAX(s.confidence)")]
            alerts = self._raise_alerts(db, [watch], hits)
        return {"id": watch_id, "kind": kind, "value": value, "note": note, "alerts": alerts}

    def remove_watch(self, watch_id: int) -> bool:
        with self._connect(write=True) as db:
            return db.execute("DELETE FROM watchlist WHERE id=?", (watch_id,)).rowcount > 0

    def alerts(self, include_acked: bool, limit: int) -> list[dict]:
        with self._connect() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM alerts WHERE acked <= ? ORDER BY acked, id DESC LIMIT ?", (int(include_acked), limit))]

    def ack(self, alert_id: int | None) -> int:
        with self._connect(write=True) as db:
            if alert_id is None:
                return db.execute("UPDATE alerts SET acked=1 WHERE acked=0").rowcount
            return db.execute("UPDATE alerts SET acked=1 WHERE id=?", (alert_id,)).rowcount
