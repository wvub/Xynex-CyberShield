"""Builds the static site: polls every feed once and writes the dashboard with its data as files.

    python -m cybershield.site OUT_DIR

The database (XYNEX_DB) carries history between runs: first-seen dates, recent changes, and the last
good data for any feed that is down.
"""
import asyncio
import html
import json
import os
import shutil
import sys
from pathlib import Path

import httpx

from .config import Settings
from .engine import Engine
from .feeds import FEEDS
from .newsfeed import atom
from .store import Store, now

STATIC = Path(__file__).parent / "static"
REQUIRED = ("kev", "ipsum")  # without these there is no site worth publishing
FEED_LINK = '<link rel="alternate" type="application/atom+xml" title="Daily report" href="report.xml">\n'
SHARE = ('<meta property="og:url" content="{0}">\n<meta property="og:image" content="{0}static/share.jpg">\n'
         '<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">\n'
         '<meta property="og:image:alt" content="A glowing red globe covered in hostile internet addresses">\n'
         '<meta name="twitter:card" content="summary_large_image">\n')
CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; base-uri 'none'; "
       "form-action 'self'\">\n<meta name=\"referrer\" content=\"no-referrer\">\n")


async def poll(settings: Settings, store: Store, client: httpx.AsyncClient | None = None) -> None:
    async with client or httpx.AsyncClient(timeout=60, follow_redirects=True,
                                           headers={"User-Agent": "CyberShield/0.1"}) as http:
        engine = Engine(settings, store, http)
        feeds = [f for f in FEEDS.values() if engine.enabled(f)]
        # The forecast goes last because which scores are worth keeping depends on the known flaws.
        await asyncio.gather(*(engine.run(f) for f in feeds if f.kind != "scores"))
        await asyncio.gather(*(engine.run(f) for f in feeds if f.kind == "scores"))
        await engine.describe_predictions()
        store.write_report()


def write_site(settings: Settings, store: Store, out: Path) -> None:
    feeds = [{**f, "needs_key": FEEDS[f["name"]].needs_key and not settings.abusech_key} for f in store.feeds()]
    missing = [f["label"] for f in feeds if f["name"] in REQUIRED and not f["items"]]
    if missing:
        raise SystemExit(f"Not publishing: no data for {', '.join(missing)}")

    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(STATIC, out / "static", ignore=shutil.ignore_patterns("index.html"))
    page = (STATIC / "index.html").read_text("utf-8")
    page = page.replace("<title>", CSP + "<title>", 1)
    page = page.replace('<script src="static/app.js"',
                        '<script src="static/static-api.js" defer></script>\n<script src="static/app.js"', 1)

    def dump(name: str, data) -> None:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        (out / "data" / name).write_text(text, "utf-8")

    (out / "data").mkdir()
    dump("vulns.json", store.vulns(limit=-1)["items"])
    # Rows are arrays and URLs are defanged, to keep the file small and free of live malware links.
    dump("indicators.json", [
        [i["type"], i["value"].replace("http", "hxxp", 1) if i["type"] == "url" else i["value"],
         i["score"], i["severity"], i["first_seen"],
         [[s["source"], s["threat"], s["detail"]] for s in i["sources"]], i["country"]]
        for i in store.indicators(limit=-1)["items"]])
    dump("site.json", {
        "generated": now(), "feeds": feeds, "events": store.events(50), "world": store.world(),
        "predictions": store.predictions(),
        "summary": {period: store.summary(period) for period in ("30d", "90d", "12m")}})
    dump("history.json", store.history())
    # A closed day never changes, but today's does, and news readers show an entry once. So the feed waits for closed days.
    closed = [r for r in store.reports() if r["day"] < now()[:10]]
    if address := os.environ.get("XYNEX_SITE_URL"):
        address = address.rstrip("/") + "/"
        (out / "report.xml").write_text(atom(closed, address), "utf-8")
        # Chat apps show this picture beside a shared link. They need its full address.
        page = page.replace("<title>", SHARE.format(html.escape(address)) + "<title>", 1)
    else:
        page = page.replace(FEED_LINK, "")
    (out / "index.html").write_text(page, "utf-8")
    (out / "blocklist.txt").write_text("".join(f"{ip}\n" for ip in store.blocklist(65)), "utf-8")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    settings = Settings()
    store = Store(settings.db_path)
    if saved := os.environ.get("XYNEX_SAVED_HISTORY"):  # the last published history, in case our copy was lost
        try:
            print(f"Days restored from the published history: {store.import_history(json.loads(Path(saved).read_text('utf-8')))}")
        except (OSError, ValueError) as exc:
            print(f"No published history to restore: {exc}")
    asyncio.run(poll(settings, store))
    write_site(settings, store, Path(sys.argv[1]))
    for feed in store.feeds():
        print(f"{feed['label']}: {feed['status']}, {feed['items']:,} entries {feed['error']}".rstrip())


if __name__ == "__main__":
    main()
