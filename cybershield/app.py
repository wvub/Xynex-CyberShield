import base64
import binascii
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StringConstraints
from starlette.datastructures import Headers, MutableHeaders

from .config import Settings
from .engine import Engine
from .feeds import FEEDS
from .store import Store

STATIC = Path(__file__).parent / "static"
MAX_SCAN = 5_000_000
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class Guard:
    """Authentication, cross-site protection and security headers for every request."""

    def __init__(self, app, password: str):
        self.app, self.password = app, password

    def _reject(self, scope) -> PlainTextResponse | None:
        headers = Headers(scope=scope)
        if scope["method"] not in ("GET", "HEAD") and \
                headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            return PlainTextResponse("Cross-site request refused", 403)
        if scope["path"] == "/healthz":
            return None
        if not self.password:
            # Without a password we only serve this machine; checking Host stops DNS rebinding.
            host = headers.get("host", "").lower()
            name = host.split("]")[0] + "]" if host.startswith("[") else host.split(":")[0]
            if name not in ("localhost", "127.0.0.1", "[::1]"):
                return PlainTextResponse("Unknown host. Set XYNEX_PASSWORD to allow remote access.", 403)
            return None
        scheme, _, token = headers.get("authorization", "").partition(" ")
        try:
            given = base64.b64decode(token).partition(b":")[2] if scheme.lower() == "basic" else b""
        except binascii.Error:
            given = b""
        if secrets.compare_digest(given, self.password.encode()):
            return None
        return PlainTextResponse("Password required", 401,
                                 {"WWW-Authenticate": 'Basic realm="CyberShield", charset="UTF-8"'})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_secured(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(SECURITY_HEADERS)
            await send(message)

        await (self._reject(scope) or self.app)(scope, receive, send_secured)


class WatchIn(BaseModel):
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=500)]
    note: str = Field("", max_length=500)


class ScanIn(BaseModel):
    text: str = Field(max_length=MAX_SCAN)


Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0, le=10_000_000)]
Severity = Literal["", "critical", "high", "medium", "low"]


def create_app(settings: Settings | None = None, client: httpx.AsyncClient | None = None) -> FastAPI:
    settings = settings or Settings()
    store = Store(settings.db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        http = client or httpx.AsyncClient(timeout=60, follow_redirects=True,
                                           headers={"User-Agent": "CyberShield/0.1"})
        async with http:
            app.state.engine = Engine(settings, store, http)
            if settings.poll:
                app.state.engine.start()
            yield
            await app.state.engine.stop()

    app = FastAPI(title="Xynex CyberShield", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(Guard, password=settings.password)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.get("/api/summary")
    def summary(period: Literal["30d", "90d", "12m"] = "90d"):
        return store.summary(period)

    @app.get("/api/indicators")
    def indicators(q: str = "", type: Literal["", "ip", "url"] = "", severity: Severity = "",
                   source: str = "", limit: Limit = 50, offset: Offset = 0):
        return store.indicators(q.strip(), type, severity, source, limit, offset)

    @app.get("/api/vulns")
    def vulns(q: str = "", ransomware: bool = False, limit: Limit = 50, offset: Offset = 0):
        return store.vulns(q.strip(), ransomware, limit, offset)

    @app.get("/api/blocklist.txt", response_class=PlainTextResponse)
    def blocklist(min_score: Annotated[int, Query(ge=0, le=100)] = 65):
        return "".join(f"{ip}\n" for ip in store.blocklist(min_score))

    @app.post("/api/scan")
    def scan(body: ScanIn):
        return store.scan(body.text)

    @app.get("/api/events")
    def events(limit: Limit = 50):
        return store.events(limit)

    @app.get("/api/stream")
    async def stream():
        return StreamingResponse(app.state.engine.broker.subscribe(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/feeds")
    def feeds():
        engine = app.state.engine
        return [{**f, "needs_key": not engine.enabled(FEEDS[f["name"]])} for f in store.feeds()]

    @app.post("/api/feeds/{name}/refresh")
    async def refresh(name: str):
        if name not in FEEDS:
            raise HTTPException(404, "No such feed")
        if not app.state.engine.enabled(FEEDS[name]):
            raise HTTPException(409, "This feed needs an abuse.ch key. Set XYNEX_ABUSECH_KEY.")
        result = await app.state.engine.refresh(FEEDS[name])
        if result is None:
            raise HTTPException(429, "This feed was checked less than a minute ago")
        return {"ok": result}

    @app.get("/api/watchlist")
    def watchlist():
        return store.watchlist()

    @app.post("/api/watchlist", status_code=201)
    def add_watch(body: WatchIn):
        try:
            return store.add_watch(body.value, body.note.strip())
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.delete("/api/watchlist/{watch_id}", status_code=204)
    def remove_watch(watch_id: int):
        if not store.remove_watch(watch_id):
            raise HTTPException(404, "No such watchlist entry")

    @app.get("/api/alerts")
    def alerts(include_acked: bool = False, limit: Limit = 100):
        return store.alerts(include_acked, limit)

    @app.post("/api/alerts/ack")
    def ack_all():
        return {"acknowledged": store.ack(None)}

    @app.post("/api/alerts/{alert_id}/ack")
    def ack(alert_id: int):
        if not store.ack(alert_id):
            raise HTTPException(404, "No such alert")
        return {"acknowledged": 1}

    return app
