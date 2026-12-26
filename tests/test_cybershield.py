import asyncio
import gzip
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from cybershield.__main__ import is_loopback
from cybershield.access import RateLimiter, Sessions
from cybershield.app import create_app
from cybershield.config import Settings
from cybershield import geo
from cybershield.engine import Broker, Engine
from cybershield.extract import classify, extract, normalize_url
from cybershield.feeds import (FEEDS, FeedError, Indicator, Score, cve_record_url, parse_cve_record, parse_epss,
                               parse_feodo, parse_ipsum, parse_kev, parse_urlhaus)
from cybershield.newsfeed import atom
from cybershield.site import poll, write_site
from cybershield.store import Store

TODAY = datetime.now(UTC).date()


def ago(days):
    return (TODAY - timedelta(days=days)).isoformat()


def kev(*rows):
    return json.dumps({"vulnerabilities": [
        {"cveID": cve, "vendorProject": vendor, "product": "Thing", "vulnerabilityName": f"{vendor} flaw",
         "dateAdded": added, "dueDate": "", "knownRansomwareCampaignUse": ransom}
        for cve, vendor, added, ransom in rows]}).encode()


def ip(value, confidence=0.9):
    return Indicator("ip", value, confidence, "Bad", "why")


def url(value, confidence=0.9):
    normal, host = normalize_url(value)
    return Indicator("url", normal, confidence, "Malware", "Online", host)


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=str(tmp_path / "t.db"), poll=False, password="", webhook_url="", abusech_key="", public=False, client_ip_header="", watchlist="", ephemeral=False, ipsum_min_level=3)


@pytest.fixture
def store(settings):
    return Store(settings.db_path)


@pytest.fixture
def client(settings, store):
    with TestClient(create_app(settings), base_url="http://localhost") as c:
        yield c


# ---- extraction

@pytest.mark.parametrize("text,expected", [
    ("1.2.3.4", ("ip", "1.2.3.4")),
    ("1.2.3[.]4", ("ip", "1.2.3.4")),
    ("2001:DB8::1", ("ip", "2001:db8::1")),
    ("10.0.0.7/8", ("cidr", "10.0.0.0/8")),
    ("Evil[.]Example.com", ("domain", "evil.example.com")),
    ("hxxps://Evil.com:443/A?b=C", ("url", "https://evil.com/A?b=C")),
    ("cve-2024-12345", ("cve", "CVE-2024-12345")),
    ("Fortinet", ("keyword", "Fortinet")),
])
def test_classify(text, expected):
    assert classify(text) == expected


def test_extract_finds_indicators_with_counts_and_lines():
    found = extract("12:30:01 src=1.2.3.4:443 ok\n1.2.3.4 hit hxxp://bad[.]test/x.exe, CVE-2024-1234\n"
                    "v 1.2.3.4.5 999.1.1.1 [2001:db8::9]")
    assert found[("ip", "1.2.3.4")] == {"count": 2, "line": 1}
    assert found[("url", "http://bad.test/x.exe")]["line"] == 2
    assert ("domain", "bad.test") in found and ("cve", "CVE-2024-1234") in found
    assert {v for k, v in found if k == "ip"} == {"1.2.3.4", "2001:db8::9"}


def test_extract_stays_fast_on_hostile_input():
    start = datetime.now()
    for chunk in ("a.", "1.", "a:", "-a", "http://", "CVE-"):
        extract(chunk * 200_000)
    assert (datetime.now() - start).total_seconds() < 15


# ---- parsing

def test_parse_ipsum_applies_minimum_level(settings):
    items = parse_ipsum(b"# comment\n1.1.1.1\t2\n2.2.2.2\t3\n3.3.3.3\t11\njunk\t9\n", settings)
    assert [(i.value, i.confidence) for i in items] == [("2.2.2.2", 0.4), ("3.3.3.3", 0.9)]


def test_parse_ipsum_rejects_error_page(settings):
    with pytest.raises(FeedError):
        parse_ipsum(b"<html>Down for maintenance</html>", settings)


def test_parse_feodo(settings):
    body = json.dumps([{"ip_address": "5.5.5.5", "port": 443, "status": "online", "malware": "Emotet", "country": "DE"}])
    item, = parse_feodo(body.encode(), settings)
    assert (item.value, item.threat, item.confidence) == ("5.5.5.5", "Emotet C2", 0.95)
    assert parse_feodo(b"[]", settings) == []


URLHAUS_CSV = (b'# URLhaus Database Dump\r\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n'
               b'"1","2026-12-24 10:00:00","http://Bad.test/a,b","online","","malware_download","elf,Mozi","https://x.test","me"\r\n'
               b'"2","2026-12-24 10:00:00","http://old.test/","offline","","malware_download","None","https://x.test","me"\r\n')


def test_parse_urlhaus(settings):
    first, second = parse_urlhaus(URLHAUS_CSV, settings)
    assert (first.value, first.host, first.confidence) == ("http://bad.test/a,b", "bad.test", 0.9)
    assert first.detail == "Online \u00b7 elf, Mozi" and second.detail == "Offline"


# ---- storage

def test_agreement_raises_score_and_removal_lowers_it(store):
    store.ingest(FEEDS["ipsum"], [ip("1.1.1.1", 0.6)], {})
    store.ingest(FEEDS["feodo"], [ip("1.1.1.1", 0.6), ip("2.2.2.2", 0.6)], {})
    item = store.indicators(q="1.1.1.1")["items"][0]
    assert (item["score"], item["severity"], len(item["sources"])) == (84, "high", 2)

    store.ingest(FEEDS["feodo"], [], {})
    items = store.indicators()["items"]
    assert [(i["value"], i["score"]) for i in items] == [("1.1.1.1", 60)]


def test_first_load_is_one_event_then_changes_are_itemised(store):
    first = store.ingest(FEEDS["ipsum"], [ip("1.1.1.1")], {})
    assert [e["kind"] for e in first["events"]] == ["feed"]
    second = store.ingest(FEEDS["ipsum"], [ip("1.1.1.1"), ip("2.2.2.2"), ip("3.3.3.3", 0.4)], {})
    assert [e["title"] for e in second["events"]] == ["2.2.2.2", "IPsum aggregated blacklists updated"]
    assert store.ingest(FEEDS["ipsum"], [ip("1.1.1.1"), ip("2.2.2.2"), ip("3.3.3.3", 0.4)], {})["events"] == []


def test_watchlist_backfills_and_alerts_once(store, settings):
    store.ingest(FEEDS["ipsum"], [ip("10.1.2.3")], {})
    assert [a["ref"] for a in store.add_watch("10.1.0.0/16", "")["alerts"]] == ["10.1.2.3"]
    items = [ip("10.1.2.3"), ip("10.1.9.9"), ip("10.2.0.1")]
    assert [a["ref"] for a in store.ingest(FEEDS["ipsum"], items, {})["alerts"]] == ["10.1.9.9"]
    assert store.ingest(FEEDS["ipsum"], items, {})["alerts"] == []
    with pytest.raises(ValueError):
        store.add_watch("10.1.5.5/16", "same network")


def test_domain_watch_matches_subdomains_only(store):
    store.ingest(FEEDS["urlhaus"], [url("http://a.corp.test/x"), url("http://notcorp.test/x")], {})
    assert [a["ref"] for a in store.add_watch("corp.test", "")["alerts"]] == ["http://a.corp.test/x"]


def test_keyword_watch_matches_whole_words_and_recent_only(store, settings):
    rows = parse_kev(kev(("CVE-2024-0001", "SAP", ago(5), "Known"), ("CVE-2024-0002", "Sapphire", ago(5), "Unknown"),
                         ("CVE-2020-0003", "SAP", ago(400), "Unknown")), settings)
    store.ingest(FEEDS["kev"], rows, {})
    alert, = store.add_watch("sap", "")["alerts"]
    assert (alert["ref"], alert["severity"]) == ("CVE-2024-0001", "critical")
    assert len(store.add_watch("CVE-2020-0003", "")["alerts"]) == 1


@pytest.mark.parametrize("period,buckets", [("30d", 30), ("90d", 13), ("12m", 12)])
def test_summary_counts_every_vuln_in_period(store, settings, period, buckets):
    rows = [(f"CVE-2024-{1000 + n}", "V", ago(n), "Unknown") for n in (0, 6, 7, 29)] + [("CVE-2001-0001", "V", "2001-01-01", "Known")]
    store.ingest(FEEDS["kev"], parse_kev(kev(*rows), settings), {})
    result = store.summary(period)["period"]
    assert len(result["trend"]) == buckets
    assert result["vulns"] == sum(v["count"] for v in result["vendors"]) == 4


def test_scan_does_not_condemn_shared_hosts(store):
    store.ingest(FEEDS["urlhaus"], [url("https://github.com/evil/x.exe")], {})
    assert store.scan("https://github.com/evil/x.exe")["hits"][0]["severity"] == "critical"
    hit, = store.scan("see github.com for docs")["hits"]
    assert hit["severity"] == "medium" and "Hosts 1 known" in hit["reason"]


# ---- engine

def run_engine(settings, store, handler, *feeds):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            engine = Engine(settings, store, http)
            return [await engine.run(FEEDS[f]) for f in feeds]
    return asyncio.run(go())


def test_failure_keeps_data_and_logs_once(store, settings):
    store.ingest(FEEDS["ipsum"], [ip("1.1.1.1")], {})
    for body in (httpx.Response(500), httpx.Response(200, text="<html>")):
        assert run_engine(settings, store, lambda _: body, "ipsum") == [False]
    assert store.indicators()["total"] == 1
    assert sum(e["title"].endswith("unavailable") for e in store.events(50)) == 1


@pytest.mark.parametrize("body", [b"{}", b"[]", b"[1]", b"null", b"not json", b'{"vulnerabilities":[{}]}'])
@pytest.mark.parametrize("feed", ["kev", "feodo", "urlhaus"])
def test_malformed_responses_never_escape(store, settings, feed, body):
    ok, = run_engine(settings, store, lambda _: httpx.Response(200, content=body), feed)
    assert ok is (feed == "feodo" and body == b"[]")


def test_mirror_and_etag(store, settings):
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.host == "www.cisa.gov":
            return httpx.Response(403)
        if request.headers.get("if-none-match") == "v1":
            return httpx.Response(304)
        return httpx.Response(200, content=kev(("CVE-2024-0001", "SAP", ago(1), "Known")), headers={"etag": "v1"})

    assert run_engine(settings, store, handler, "kev", "kev") == [True, True]
    assert "if-none-match" not in seen[2].headers  # an etag belongs to the host that issued it
    assert store.vulns()["total"] == 1


def test_webhook_gets_a_digest(store, settings):
    posts = []

    def handler(request):
        if request.method == "POST":
            posts.append(json.loads(request.content))
            return httpx.Response(500)  # must not break ingest
        return httpx.Response(200, text="9.9.9.9\t8\n")

    store.add_watch("9.9.9.9", "")
    store.ingest(FEEDS["ipsum"], [ip("1.1.1.1")], {})
    hooked = Settings(db_path=settings.db_path, webhook_url="http://hook.test/x", ipsum_min_level=3)
    assert run_engine(hooked, store, handler, "ipsum") == [True]
    assert len(posts) == 1 and "9.9.9.9" in posts[0]["text"]


def test_broker_delivers_and_drops_stalled_clients():
    async def go():
        broker = Broker()
        stream = broker.subscribe()
        await anext(stream)
        broker.publish("feed", {"name": "kev"})
        assert await anext(stream) == 'event: feed\ndata: {"name": "kev"}\n\n'
        for n in range(300):
            broker.publish("feed", n)
        assert not broker.queues
        assert len([m async for m in stream]) == 199
    asyncio.run(go())


def test_key_is_used_but_never_stored_or_reported(store, settings):
    keyed = Settings(db_path=settings.db_path, abusech_key="sekret/1", webhook_url="")
    seen = []

    def handler(request):
        seen.append(request.url.raw_path)
        return httpx.Response(200, content=URLHAUS_CSV) if len(seen) == 1 else httpx.Response(403)

    assert run_engine(keyed, store, handler, "urlhaus", "urlhaus") == [True, False]
    assert seen[0] == b"/v2/files/exports/sekret%2F1/recent.csv"
    assert "sekret" not in json.dumps([store.feeds(), store.events(50)])


# ---- API

def test_api_round_trip(client, store):
    store.ingest(FEEDS["ipsum"], [ip("1.1.1.1"), ip("2.2.2.2", 0.4)], {})
    assert client.get("/api/blocklist.txt").text == "1.1.1.1\n"
    assert client.get("/api/indicators", params={"q": "%"}).json()["total"] == 0
    assert client.get("/api/indicators", params={"severity": "critical", "source": "ipsum"}).json()["total"] == 1
    watch = client.post("/api/watchlist", json={"value": " 1.1.1.1 "}).json()
    assert client.post("/api/watchlist", json={"value": "1.1.1.1"}).status_code == 409
    alert, = client.get("/api/alerts").json()
    assert client.post(f"/api/alerts/{alert['id']}/ack").status_code == 200
    assert client.get("/api/alerts").json() == []
    assert client.delete(f"/api/watchlist/{watch['id']}").status_code == 204
    assert client.get("/api/alerts", params={"include_acked": True}).json() == []
    assert [f["name"] for f in client.get("/api/feeds").json() if f["needs_key"]] == ["urlhaus"]
    assert client.post("/api/feeds/urlhaus/refresh").status_code == 409
    assert client.post("/api/feeds/nope/refresh").status_code == 404
    assert client.post("/api/feeds/ipsum/refresh").status_code == 429
    assert client.get("/").headers["content-security-policy"].startswith("default-src 'self'")


def test_no_password_serves_local_names_only(client):
    assert client.get("/api/feeds", headers={"Host": "127.0.0.1:8000"}).status_code == 200
    assert client.get("/api/feeds", headers={"Host": "[::1]:8000"}).status_code == 200
    assert client.get("/api/feeds", headers={"Host": "attacker.test"}).status_code == 403


def test_cross_site_writes_refused(client):
    assert client.post("/api/alerts/ack", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_password(settings):
    app = create_app(Settings(db_path=settings.db_path, poll=False, password="s3crét"))
    with TestClient(app, base_url="http://shield.example") as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/").status_code == c.get("/static/app.js").status_code == 401
        assert c.get("/", auth=("x", "wrong")).status_code == 401
        assert c.get("/", headers={"Authorization": "Basic !"}).status_code == 401
        assert c.get("/", auth=("anyone", "s3crét".encode())).status_code == 200


def test_loopback_check():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("shield.example")


# ---- public site

PASSWORD = "correct horse battery"


@pytest.fixture
def public(settings, store):
    store.ingest(FEEDS["ipsum"], [ip("1.1.1.1")], {})
    store.add_watch("1.1.1.1", "secret asset")
    app = create_app(Settings(db_path=settings.db_path, poll=False, public=True, password=PASSWORD,
                              abusech_key="", client_ip_header="X-Real", watchlist="", ephemeral=False))
    with TestClient(app, base_url="https://shield.example") as c:
        yield c


def test_visitors_can_read_but_not_see_or_change_admin_data(public):
    open_routes = {"/", "/healthz", "/openapi.json", "/api/session", "/api/login", "/api/logout", "/api/summary",
                   "/api/indicators", "/api/vulns", "/api/blocklist.txt", "/api/scan", "/api/events",
                   "/api/stream", "/api/feeds", "/api/world",
                   "/api/predictions", "/api/history", "/api/reports", "/report.xml"}
    for path, methods in public.get("/openapi.json").json()["paths"].items():
        for method in methods:
            if path not in open_routes:  # a new route is private unless listed above
                url_ = path.replace("{name}", "ipsum").replace("{alert_id}", "1").replace("{watch_id}", "1")
                body = {"json": {"value": "x.test"}} if (method, path) == ("post", "/api/watchlist") else {}
                assert public.request(method, url_, **body).status_code == 401, (method, path)
    assert public.get("/").status_code == 200
    assert public.get("/api/indicators").json()["total"] == 1
    assert public.post("/api/scan", json={"text": "1.1.1.1"}).json()["hits"]
    assert "open_alerts" not in public.get("/api/summary").json()
    everything = "".join(public.get(p).text for p in ("/api/summary", "/api/events", "/api/feeds", "/api/world", "/api/history", "/api/reports", "/report.xml"))
    assert "secret asset" not in everything


def test_admin_login_and_logout(public):
    assert public.post("/api/login", json={"password": "nope"}).status_code == 401
    response = public.post("/api/login", json={"password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=strict"))
    assert public.get("/api/session").json() == {"public": True, "admin": True, "ephemeral": False}
    assert public.get("/api/summary").json()["open_alerts"] == 1
    assert len(public.get("/api/watchlist").json()) == 1
    public.post("/api/logout")
    assert public.get("/api/watchlist").status_code == 401


def test_forged_and_expired_sessions(monkeypatch):
    sessions = Sessions(PASSWORD)
    token = sessions.login(PASSWORD)
    assert sessions.valid(token)
    assert not Sessions("another password").valid(token)
    for bad in ("", ".", "9999999999.", "9999999999." + token.partition(".")[2], "x.y", "\u00e9.\u00e9"):
        assert not sessions.valid(bad)
    monkeypatch.setattr("cybershield.access.time.time", lambda: 9e9)
    assert not sessions.valid(token)


def test_rate_limit_is_per_visitor_with_a_shared_cap(public):
    codes = [public.post("/api/scan", json={"text": "x"}, headers={"X-Real": "a"}).status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]
    assert public.post("/api/scan", json={"text": "x"}, headers={"X-Real": "b"}).status_code == 200
    limiter = RateLimiter()
    assert sum(limiter.allow("scan", str(n)) for n in range(500)) == 120


def test_visitor_body_limit(public):
    assert public.post("/api/scan", json={"text": "x" * 1_000_001}).status_code == 413

    def chunks():  # no Content-Length
        for _ in range(30):
            yield b"x" * 100_000
    assert public.post("/api/scan", content=chunks(), headers={"Content-Type": "application/json"}).status_code in (400, 413)


def test_alert_details_only_stream_to_admin():
    async def go():
        broker = Broker()
        visitor, admin = broker.subscribe("a", False), broker.subscribe("b", True)
        await anext(visitor), await anext(admin)
        broker.publish("alerts", {"title": "secret"})
        broker.publish("feed", {})
        assert "alerts" in await anext(admin) and "feed" in await anext(visitor)
        for _ in range(9):
            await anext(broker.subscribe("a", False))
    asyncio.run(go())


def test_public_site_needs_a_real_password(settings):
    with pytest.raises(ValueError):
        create_app(Settings(db_path=settings.db_path, public=True, password="short"))


def test_defanged_search(public):
    assert public.get("/api/indicators", params={"q": "1.1[.]1.1"}).json()["total"] == 1


def test_watchlist_setting_survives_a_wiped_database(tmp_path):
    for db in ("a.db", "a.db", "b.db"):  # restart, then restart with the disk gone
        config = Settings(db_path=str(tmp_path / db), poll=False, watchlist="Fortinet, 10.0.0.0/8,\n,evil.test")
        create_app(config)
        assert {w["value"] for w in Store(config.db_path).watchlist()} == {"Fortinet", "10.0.0.0/8", "evil.test"}


# ---- countries

@pytest.mark.parametrize("host,country", [
    ("8.8.8.8", "US"), ("1.1.1.1", "AU"), ("0.0.0.0", ""), ("127.0.0.1", ""), ("10.1.2.3", ""), ("255.255.255.255", ""),
    ("2001:db8::1", ""), ("example.com", ""), ("", ""),
    ("2.58.197.14", "DE"), ("2.58.197.15", "BE"), ("2.58.197.16", "DE")])  # one Belgian address inside a German range
def test_country(host, country):
    assert geo.country(host) == country


def test_every_country_with_addresses_is_on_the_map():
    drawn = json.loads((Path(geo.__file__).parent / "static/world.json").read_text())
    assert geo.address_counts().keys() - set(drawn["codes"]) <= {"AQ"}
    assert {code for row in drawn["rows"] for code in row[1::3]} == set(range(len(drawn["codes"])))
    assert sum(geo.address_counts().values()) < 2 ** 32


def test_world_counts_addresses_by_country(client, store):
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8"), ip("8.8.4.4", 0.5), ip("1.1.1.1", 0.7), ip("10.0.0.1")], {})
    store.ingest(FEEDS["urlhaus"], [url("http://8.8.8.8/x"), url("http://bad.test/x")], {})
    world = client.get("/api/world").json()
    us, au = world["countries"][:2]
    assert (us["code"], us["total"], us["critical"], us["medium"]) == ("US", 2, 1, 1)
    assert (au["code"], au["total"], au["high"]) == ("AU", 1, 1)
    assert world["unknown"] == 1
    assert world["critical"] == 2  # counts the one without a country
    assert len(world["countries"]) > 240  # the quiet ones too
    assert {w["value"]: w["country"] for w in world["worst"]} == {"8.8.8.8": "US", "10.0.0.1": ""}
    assert client.get("/api/indicators?country=US").json()["total"] == 3  # including the URL hosted there
    assert client.get("/api/indicators?country=us").status_code == 422


def test_databases_from_before_countries_are_upgraded(store, settings):
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8")], {})
    with store._connect() as db:
        db.execute("ALTER TABLE indicators DROP COLUMN country")
        db.execute("PRAGMA user_version=0")
    assert Store(settings.db_path).indicators()["items"][0]["country"] == "US"


# ---- forecast and history

EPSS = b"#model_version:v2025.03.14,score_date:2026-12-24T00:00:00+0000\ncve,epss,percentile\n%s"


def test_parse_epss(settings):
    body = EPSS % b"CVE-2026-0001,0.94321,0.999\nnot-a-cve,0.5,0.5\n"
    for raw in (body, gzip.compress(body)):
        assert parse_epss(raw, settings) == [Score("CVE-2026-0001", 0.94321, "2026-12-24")]
    for bad in (b"", b"<html>", EPSS % b""):
        with pytest.raises(FeedError):
            parse_epss(bad, settings)


def record(title="", text="", **extra):
    return json.dumps({"cveMetadata": {"state": "PUBLISHED", "datePublished": "2026-12-01T10:00:00Z", **extra}, "containers": {
        "cna": {"title": title, "affected": [{"vendor": "n/a", "product": "Thing"}],
                "descriptions": [{"lang": "de", "value": "Nein"}, {"lang": "en-US", "value": text}]}}}).encode()


def test_cve_records():
    assert cve_record_url("CVE-2026-156442").endswith("/2026/156xxx/CVE-2026-156442.json")
    assert cve_record_url("CVE-2026-0042").endswith("/2026/0xxx/CVE-2026-0042.json")
    assert parse_cve_record(record("A title")) == {
        "title": "A title", "vendor": "", "product": "Thing", "published": "2026-12-01", "rejected": False}
    assert len(parse_cve_record(record(text="word " * 100))["title"]) <= 181
    assert parse_cve_record(record("x", state="REJECTED"))["rejected"]


def test_predictions_are_recent_unconfirmed_and_described(store, settings):
    year = TODAY.year
    known, likely, rejected, old, unlikely = (f"CVE-{y}-{n}" for y, n in (
        (year, "0001"), (year, "0002"), (year, "0003"), (year - 5, "0004"), (year, "0005")))

    def handler(request):
        if "known_exploited" in request.url.path:
            return httpx.Response(200, content=kev((known, "SAP", ago(1), "Known"), ("CVE-2010-0001", "Old", ago(9), "")))
        if "epss" in request.url.host:
            rows = "".join(f"{c},{s},0.5\n" for c, s in ((known, .99), (likely, .8), (rejected, .9), (old, .95), (unlikely, .01)))
            return httpx.Response(200, content=gzip.compress(EPSS % (rows + "CVE-2010-0001,0.02,0.5\nCVE-2011-0001,0.02,0.5\n").encode()))
        if request.url.path.endswith(rejected + ".json"):
            return httpx.Response(200, content=record("gone", state="REJECTED"))
        return httpx.Response(200, content=record("Bad thing")) if request.url.path.endswith(likely + ".json") else httpx.Response(404)

    asyncio.run(poll(settings, store, httpx.AsyncClient(transport=httpx.MockTransport(handler))))
    result = store.predictions()
    assert [(p["cve"], p["title"]) for p in result["items"]] == [(likely, "Bad thing"), (unlikely, "")]
    assert result["date"] == "2026-12-24"
    by_chance = store.vulns(sort="chance")["items"]
    assert [(v["cve"], v["chance"]) for v in by_chance] == [(known, .99), ("CVE-2010-0001", .02)]
    with store._connect() as db:
        assert not db.execute("SELECT 1 FROM scores WHERE cve='CVE-2011-0001'").fetchone()  # nothing would show it


def test_history_is_one_row_per_day_and_can_be_restored(store, settings):
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8"), ip("8.8.4.4")], {})
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8"), ip("1.1.1.1")], {})
    assert store.history()["days"] == [TODAY.isoformat()]
    assert store.history()["countries"] == {"US": [1], "AU": [1]}
    saved = {"days": [ago(2), ago(0)], "countries": {"US": [7, 99], "": [1, 0]}}
    assert store.import_history(saved) == 1  # today is already known and stays as it is
    assert store.history()["days"] == [ago(2), ago(0)]
    assert store.history()["countries"] == {"US": [7, 1], "AU": [0, 1], "": [1, 0]}
    assert store.import_history(saved) == 0
    for bad in ({}, [], {"days": ["x"], "countries": {"US": [1]}}, {"days": [ago(3)], "countries": {"<b>": [1]}},
                {"days": [ago(-2)], "countries": {"US": [1]}}, {"days": [ago(3)], "countries": {"US": []}}):
        with pytest.raises(ValueError):
            store.import_history(bad)


def on(monkeypatch, days_ago):
    monkeypatch.setattr("cybershield.store.today", lambda: TODAY - timedelta(days=days_ago))


def test_daily_reports(store, monkeypatch):
    epss = lambda day, **chances: [Score(f"CVE-{TODAY.year}-{n[1:]}", c, ago(day)) for n, c in chances.items()]
    on(monkeypatch, 2)
    store.ingest(FEEDS["kev"], parse_kev(kev(("CVE-1-1", "Old", ago(40), ""), ("CVE-1-2", "SAP", ago(2), "Known")), None), {})
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8"), ip("8.8.4.4"), ip("1.1.1.1")], {})
    store.ingest(FEEDS["epss"], epss(2, _0001=.10, _0002=.50, _0003=.20), {})
    first = store.write_report()
    assert [f["cve"] for f in first["flaws"]] == ["CVE-1-2"]
    assert (first["since"], first["up"], first["down"], first["jumps"]) == ("", [], [], [])
    assert first["headline"] == "1 new flaw under attack, 1 used by ransomware"

    on(monkeypatch, 1)
    # Added late the day before, after that day's last check
    store.ingest(FEEDS["kev"], parse_kev(kev(("CVE-1-1", "Old", ago(40), ""), ("CVE-1-2", "SAP", ago(2), "Known"), ("CVE-1-3", "Late", ago(2), "")), None), {})
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8"), ip("1.1.1.1"), ip("1.0.0.1"), ip("1.1.1.2")], {})
    store.ingest(FEEDS["epss"], epss(1, _0001=.90, _0002=.52, _0003=.30), {})
    assert set(store.undescribed()) >= {f"CVE-{TODAY.year}-0001", f"CVE-{TODAY.year}-0003"}
    store.describe(f"CVE-{TODAY.year}-0001", {"title": "Bad", "vendor": "V", "product": "P", "published": "", "rejected": False})
    second = store.write_report()
    assert store.write_report() == second  # checking again the same day changes nothing
    assert [f["cve"] for f in second["flaws"]] == ["CVE-1-3"]
    assert second["up"] == [{"code": "AU", "before": 1, "total": 3}]
    assert second["down"] == [{"code": "US", "before": 2, "total": 1}]
    assert [(j["cve"][-4:], j["before"], j["chance"], j["title"]) for j in second["jumps"]] == [("0001", .1, .9, "Bad"), ("0003", .2, .3, "")]
    assert second["headline"] == "1 new flaw under attack; 1 more hostile address; 2 flaws suddenly more likely to be attacked"

    on(monkeypatch, 0)
    store.feed_unchanged("ipsum")
    third = store.write_report()  # nothing new, and yesterday's news is not repeated
    assert (third["flaws"], third["jumps"], third["headline"]) == ([], [], "A quiet day: nothing new so far")
    assert [r["day"] for r in store.reports()] == [ago(0), ago(1), ago(2)]
    assert store.reports()[1] == second


def test_reports_survive_a_lost_database(store, settings, tmp_path, monkeypatch):
    on(monkeypatch, 1)
    store.ingest(FEEDS["ipsum"], [ip("8.8.8.8")], {})
    store.write_report()
    on(monkeypatch, 0)
    saved = json.loads(json.dumps(store.history()))
    fresh = Store(str(tmp_path / "fresh.db"))
    fresh.import_history(saved)
    assert fresh.reports() == store.reports()
    fresh.import_history({**saved, "reports": [{"day": ago(3)}]})  # incomplete: left out
    assert fresh.reports() == store.reports()


def test_report_feed():
    report = {"day": "2026-12-24", "headline": "1 new flaw & more", "jumps": [{"cve": "CVE-1-9", "vendor": "", "product": "", "before": .1, "chance": .5}],
              "flaws": [{"cve": "CVE-1-2", "vendor": "<b>", "product": "X"}]}
    root = ET.fromstring(atom([report], "https://x.example/"))
    ns = {"a": "http://www.w3.org/2005/Atom"}
    assert root.find("a:entry/a:id", ns).text == "https://x.example/#report/2026-12-24"
    assert "1 new flaw & more" in root.find("a:entry/a:title", ns).text
    assert "<b> X (CVE-1-2)" in root.find("a:entry/a:content", ns).text
    assert "CVE-1-9 (CVE-1-9), 10% to 50%" in root.find("a:entry/a:content", ns).text
    assert ET.fromstring(atom([], "https://x.example/")).findall("a:entry", ns) == []


def test_history_counts_flaws_by_month(store):
    store.ingest(FEEDS["kev"], parse_kev(kev(("CVE-1-1", "SAP", "2024-01-02", ""), ("CVE-1-2", "SAP", "2024-01-30", ""),
                                              ("CVE-1-3", "Acme", "2024-03-01", "")), None), {})
    assert store.history()["flaws"] == [["2024-01", "SAP", 2], ["2024-03", "Acme", 1]]


# ---- static site

def feed_server(request):
    if "known_exploited" in request.url.path:
        return httpx.Response(200, content=kev(("CVE-2024-0001", "SAP", ago(1), "Known")))
    if "ipsum" in request.url.path:
        return httpx.Response(200, text="9.9.9.9\t8\n2.2.2.2\t3\n")
    if "urlhaus" in request.url.host:
        return httpx.Response(200, content=URLHAUS_CSV)
    return httpx.Response(200, text="[]")


def build(settings, out, handler=feed_server):
    store = Store(settings.db_path)
    asyncio.run(poll(settings, store, httpx.AsyncClient(transport=httpx.MockTransport(handler))))
    write_site(settings, store, out)


def test_static_site_contents(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), abusech_key="sekret", webhook_url="", ipsum_min_level=3)
    out = tmp_path / "out"
    build(settings, out)
    assert (out / "blocklist.txt").read_text() == "9.9.9.9\n"
    assert len(json.loads((out / "data/indicators.json").read_text())) == 4
    assert json.loads((out / "data/site.json").read_text())["summary"]["30d"]["vulns_total"] == 1
    assert len(json.loads((out / "data/site.json").read_text())["world"]["countries"]) > 240
    assert (out / "static/world.json").exists()
    assert json.loads((out / "data/history.json").read_text())["days"] == [ago(0)]
    assert "report.xml" not in (out / "index.html").read_text().split("<body")[0]  # no feed without an address for it
    page = (out / "index.html").read_text()
    assert page.index("static-api.js") < page.index("static/app.js")
    assert 'src="/' not in page and 'href="/' not in page  # the site lives under /<repo>/
    everything = "".join(f.read_text("utf-8", "replace") for f in out.rglob("*") if f.is_file())
    assert "sekret" not in everything and "http://bad.test" not in everything


def test_shared_links_show_a_picture(tmp_path, monkeypatch):
    settings = Settings(db_path=str(tmp_path / "s.db"), abusech_key="", webhook_url="", ipsum_min_level=3)
    out = tmp_path / "out"
    build(settings, out)
    assert "og:image" not in (out / "index.html").read_text()  # it only works with a full address
    monkeypatch.setenv("XYNEX_SITE_URL", "https://me.test/shield")
    build(settings, out)
    page = (out / "index.html").read_text()
    assert 'property="og:image" content="https://me.test/shield/static/share.jpg"' in page
    for name in re.findall(r'(?:src|href)="(static/[^"]+)"', page) + ["static/share.jpg"]:
        assert (out / name).exists(), name
    # A page name that is also an element's id would make the browser scroll down to that element.
    assert not set(re.findall(r'href="#(\w+)"', page)) & set(re.findall(r'id="([\w-]+)"', page))


def test_static_site_survives_a_feed_outage_but_never_publishes_empty(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), abusech_key="", webhook_url="", ipsum_min_level=3)
    down = lambda _: httpx.Response(503)
    with pytest.raises(SystemExit):
        build(settings, tmp_path / "out", down)
    assert not (tmp_path / "out").exists()
    build(settings, tmp_path / "out")
    build(settings, tmp_path / "out", down)
    assert len(json.loads((tmp_path / "out/data/vulns.json").read_text())) == 1


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_browser_matching_agrees_with_python():
    text = ("12:30:01 src=1.2.3.4:443 ok 01.2.3.4 999.1.1.1 1.2.3.4.5\n1.2.3.4 hxxp://Bad[.]test:80/x.exe?a=B), CVE-2024-1234\n"
            "[2001:DB8:0:0::9] fe80::1. https://[2001:db8::1]:8443/ http://1.2.3.4 mail.example.co.uk, file.txt a_b.test\n"
            "http://bad..host/ http:// cve-2020-00001x 10:20:30 ::1 https://h.test./p https://x.test:443/a,b.\n")
    values = ["1.2.3[.]4", "10.0.0.7/8", "2001:db8::5/32", "10.0.0.0/33", "Evil[.]Example.com", "hxxps://Evil.com:443/A?b=C",
              "cve-2024-12345", "Fortinet", "C++", "Windows Server 2019", "1.2.3.4/x", "example.com."]
    code = ("const vm=require('vm'),fs=require('fs');const c=vm.createContext({URL,console});"
            "vm.runInContext(fs.readFileSync(process.argv[1],'utf8')+';globalThis.api=staticApi',c);"
            "const [t,v]=JSON.parse(process.argv[2]);"
            "console.log(JSON.stringify([[...c.api.extract(t).values()],v.map(c.api.classify)]))")
    script = Path(__file__).parent.parent / "cybershield/static/static-api.js"
    result = subprocess.run(["node", "-e", code, str(script), json.dumps([text, values])],
                            capture_output=True, text=True, check=True)
    found, kinds = json.loads(result.stdout)
    assert {(f["kind"], f["value"]): {"count": f["count"], "line": f["line"]} for f in found} == extract(text)
    assert [tuple(k) for k in kinds] == [classify(v) for v in values]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
@pytest.mark.parametrize("order", [["reports", "history", "reports"], ["history", "reports", "history"]])
def test_static_pages_that_share_a_file_do_not_break_each_other(order):
    code = """
      const files = { site: { generated: "now" }, history: { days: ["d"], countries: {}, flaws: [], reports: [{ day: "d" }] } };
      globalThis.fetch = async (path) => ({ ok: true, json: async () => structuredClone(files[/data\\/(\\w+)/.exec(path)[1]]) });
      const staticApi = new Function(require("fs").readFileSync(process.argv[1], "utf8") + "; return staticApi;")();
      (async () => {
        const seen = [];
        for (const route of JSON.parse(process.argv[2])) seen.push(await staticApi.request(route, {}));
        console.log(JSON.stringify(seen));
      })();
    """
    script = Path(__file__).parent.parent / "cybershield/static/static-api.js"
    result = subprocess.run(["node", "-e", code, str(script), json.dumps(order)], capture_output=True, text=True, check=True)
    for route, answer in zip(order, json.loads(result.stdout)):
        assert (answer["days"] if route == "history" else [r["day"] for r in answer]) == ["d"]
