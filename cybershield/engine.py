"""Polls feeds on their own schedules and pushes what changed to connected dashboards."""
import asyncio
import json
import logging
from datetime import UTC, datetime

import httpx

from .config import Settings
from .feeds import FEEDS, Feed, FeedError, cve_record_url, fetch, parse_cve_record
from .store import Store

log = logging.getLogger("uvicorn.error")
MIN_MANUAL_GAP = 60  # be polite to feed providers


MAX_STREAMS = 500
MAX_STREAMS_PER_VISITOR = 10


class Broker:
    def __init__(self):
        self.queues: dict[asyncio.Queue, tuple[str, bool]] = {}  # queue -> (visitor, admin)

    def has_room(self, visitor: str) -> bool:
        return (len(self.queues) < MAX_STREAMS
                and sum(v == visitor for v, _ in self.queues.values()) < MAX_STREAMS_PER_VISITOR)

    def publish(self, kind: str, data) -> None:
        for queue, (_, admin) in list(self.queues.items()):
            if kind == "alerts" and not admin:
                continue  # alert titles reveal what is on the watchlist
            try:
                queue.put_nowait((kind, data))
            except asyncio.QueueFull:
                # A stalled client; ending its stream makes the browser reconnect and reload.
                self.queues.pop(queue, None)
                queue.get_nowait()
                queue.put_nowait(None)

    async def subscribe(self, visitor: str = "", admin: bool = True):
        queue: asyncio.Queue = asyncio.Queue(maxsize=200)
        self.queues[queue] = (visitor, admin)
        try:
            yield ": connected\n\n"
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=20)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if item is None:
                    return
                yield f"event: {item[0]}\ndata: {json.dumps(item[1])}\n\n"
        finally:
            self.queues.pop(queue, None)


def seconds_since(stamp: str | None) -> float:
    if not stamp:
        return float("inf")
    return (datetime.now(UTC) - datetime.fromisoformat(stamp)).total_seconds()


class Engine:
    def __init__(self, settings: Settings, store: Store, client: httpx.AsyncClient):
        self.settings, self.store, self.client = settings, store, client
        self.broker = Broker()
        self.locks = {name: asyncio.Lock() for name in FEEDS}
        self.tasks: list[asyncio.Task] = []

    def enabled(self, feed: Feed) -> bool:
        return bool(self.settings.abusech_key) or not feed.needs_key

    def start(self) -> None:
        self.tasks = [asyncio.create_task(self._loop(feed)) for feed in FEEDS.values() if self.enabled(feed)]

    async def stop(self) -> None:
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    async def _state(self, name: str) -> dict:
        return next(f for f in await asyncio.to_thread(self.store.feeds) if f["name"] == name)

    async def _loop(self, feed: Feed) -> None:
        state = await self._state(feed.name)
        if state["status"] == "ok":  # restarted recently: keep to the schedule
            await asyncio.sleep(max(0, feed.interval - seconds_since(state["last_run"])))
        failures = 0
        while True:
            try:
                ok = await self.run(feed)
            except Exception:
                log.exception("Feed %s crashed", feed.name)
                ok = False
            failures = 0 if ok else failures + 1
            await asyncio.sleep(feed.interval if ok else min(feed.interval, 60 * 2 ** min(failures - 1, 10)))

    async def refresh(self, feed: Feed) -> bool | None:
        """Run a feed on demand. None if it ran too recently."""
        if self.locks[feed.name].locked() or \
                seconds_since((await self._state(feed.name))["last_run"]) < MIN_MANUAL_GAP:
            return None
        return await self.run(feed)

    async def run(self, feed: Feed) -> bool:
        async with self.locks[feed.name]:
            try:
                state = await self._state(feed.name)
                body, cache = await fetch(self.client, feed, state, self.settings.abusech_key)
                if body is None:
                    await asyncio.to_thread(self.store.feed_unchanged, feed.name)
                    self.broker.publish("feed", {"name": feed.name})
                    return True
                items = await asyncio.to_thread(feed.parse, body, self.settings)
                result = await asyncio.to_thread(self.store.ingest, feed, items, cache)
            except (FeedError, ValueError, KeyError, TypeError, AttributeError) as exc:
                message = str(exc) if isinstance(exc, FeedError) else f"Could not parse feed: {exc!r}"
                log.warning("Feed %s failed: %s", feed.name, message)
                events = await asyncio.to_thread(self.store.feed_failed, feed.name, message[:500])
                self._announce(events, [])
                self.broker.publish("feed", {"name": feed.name})
                return False
        log.info("Feed %s ingested %d items", feed.name, len(items))
        if feed.kind in ("scores", "vulns"):
            await self.describe_predictions()
        if feed.kind != "indicators" or feed.name == "ipsum":  # the feeds that a report draws on
            await asyncio.to_thread(self.store.write_report)
        self._announce(result["events"], result["alerts"])
        self.broker.publish("feed", {"name": feed.name})
        if not result["first"]:  # the initial load is history; don't re-send it after every fresh start
            await self._notify(result["alerts"])
        return True

    async def describe_predictions(self) -> None:
        """The forecast is only CVE numbers, so look up what the top ones are. Best effort: retried next time."""
        async def describe(cve: str) -> None:
            try:
                response = await self.client.get(cve_record_url(cve))
                response.raise_for_status()
                await asyncio.to_thread(self.store.describe, cve, parse_cve_record(response.content))
            except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
                log.info("No description for %s: %s", cve, type(exc).__name__)
        await asyncio.gather(*(describe(cve) for cve in await asyncio.to_thread(self.store.undescribed)))

    def _announce(self, events: list[dict], alerts: list[dict]) -> None:
        for event in events:
            self.broker.publish("activity", event)
        if alerts:
            self.broker.publish("alerts", {"count": len(alerts), "title": alerts[0]["title"]})

    async def _notify(self, alerts: list[dict]) -> None:
        """Post one digest per feed run; `text` is what Slack-style webhooks display."""
        if not alerts or not self.settings.webhook_url:
            return
        lines = [f"[{a['severity'].upper()}] {a['title']} - {a['detail']}" for a in alerts[:10]]
        if len(alerts) > 10:
            lines.append(f"...and {len(alerts) - 10} more")
        try:
            response = await self.client.post(self.settings.webhook_url, json={
                "text": f"CyberShield: {len(alerts)} new alert(s)\n" + "\n".join(lines), "alerts": alerts[:100]})
            response.raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("Alert webhook failed: %s", type(exc).__name__)  # the URL itself is a secret
