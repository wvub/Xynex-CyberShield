import base64
import binascii
import re
import secrets
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StringConstraints
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import HTTPConnection

from .access import COOKIE, SESSION_SECONDS, RateLimiter, Sessions, check_settings
from .config import Settings
from .engine import Engine
from .extract import refang
from .feeds import FEEDS
from .newsfeed import atom
from .store import Store, now

STATIC = Path(__file__).parent / "static"
MAX_SCAN = 5_000_000
MAX_BODY = 20_000_000
MAX_VISITOR_BODY = 1_000_000
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class Guard:
    """Authentication, cross-site protection, limits and security headers for every request.

    Sets request.state.admin and request.state.visitor. On a public site most routes are open and
    the private ones ask for `admin`; otherwise nobody gets past here without being an admin.
    """

    def __init__(self, app, settings: Settings):
        self.app, self.settings = app, settings
        self.sessions, self.limiter = Sessions(settings.password), RateLimiter()

    def _basic_auth(self, headers: Headers) -> bool:
        scheme, _, token = headers.get("authorization", "").partition(" ")
        try:
            given = base64.b64decode(token).partition(b":")[2] if scheme.lower() == "basic" else b""
        except binascii.Error:
            given = b""
        return secrets.compare_digest(given, self.settings.password.encode())

    def _check(self, scope, headers: Headers) -> JSONResponse | None:
        def reject(status: int, detail: str, **extra) -> JSONResponse:
            return JSONResponse({"detail": detail}, status, extra)

        path, state = scope["path"], scope.setdefault("state", {})
        peer = scope["client"][0] if scope.get("client") else ""
        state["visitor"] = headers.get(self.settings.client_ip_header or "-", peer)
        state["admin"] = False
        if scope["method"] not in ("GET", "HEAD") and \
                headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            return reject(403, "Cross-site request refused")
        if path == "/healthz":
            return None

        if self.settings.public:
            state["admin"] = self.sessions.valid(HTTPConnection(scope).cookies.get(COOKIE, "."))
            if not state["admin"] and path.startswith("/api/"):
                bucket = {"/api/login": "login", "/api/scan": "scan"}.get(path, "api")
                if not self.limiter.allow(bucket, state["visitor"]):
                    return reject(429, "Too many requests. Wait a minute and try again.", **{"Retry-After": "60"})
        elif self.settings.password:
            if not self._basic_auth(headers):
                return reject(401, "Password required",
                              **{"WWW-Authenticate": 'Basic realm="CyberShield", charset="UTF-8"'})
            state["admin"] = True
        else:
            # Without a password we only serve this machine; checking Host stops DNS rebinding.
            if not is_local(headers.get("host", "")):
                return reject(403, "Unknown host. Set XYNEX_PASSWORD to allow remote access.")
            state["admin"] = True
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        rejection = self._check(scope, headers)
        most = MAX_BODY if scope["state"]["admin"] else MAX_VISITOR_BODY
        length = headers.get("content-length", "0")
        if not rejection and (not length.isdigit() or int(length) > most):
            rejection = JSONResponse({"detail": f"That is too large. The limit is {most // 1_000_000} MB."}, 413)
        received = 0

        async def receive_limited():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > most:  # sent without a truthful Content-Length
                raise HTTPException(413, "Request too large")
            return message

        async def send_secured(message):
            if message["type"] == "http.response.start":
                out = MutableHeaders(scope=message)
                out.update(SECURITY_HEADERS)
                if scope["path"].startswith("/api/"):
                    out["Cache-Control"] = "no-store"  # answers differ between visitors and the admin
            await send(message)

        await (rejection or self.app)(scope, receive_limited, send_secured)


def is_local(host: str) -> bool:
    host = host.lower()
    name = host.split("]")[0] + "]" if host.startswith("[") else host.split(":")[0]
    return name in ("localhost", "127.0.0.1", "[::1]")


def require_admin(request: Request) -> None:
    if not request.state.admin:
        raise HTTPException(401, "Sign in as admin to do that")


class LoginIn(BaseModel):
    password: str = Field(max_length=500)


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
    check_settings(settings)
    store = Store(settings.db_path)
    for value in re.split(r"[,\n]", settings.watchlist):
        if len(value.strip()) >= 2:
            try:
                store.add_watch(value, "From XYNEX_WATCHLIST")
            except ValueError:
                pass  # already there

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
    app.add_middleware(Guard, settings=settings)
    admin = [Depends(require_admin)]
    sessions, scans = Sessions(settings.password), threading.BoundedSemaphore(3)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.get("/api/session")
    def session(request: Request):
        return {"public": settings.public, "admin": request.state.admin,
                "ephemeral": settings.ephemeral}

    @app.post("/api/login")
    def login(body: LoginIn, request: Request, response: Response):
        token = sessions.login(body.password) if settings.public else None
        if not token:
            raise HTTPException(401, "That password isn't right")
        response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict",
                            secure=not is_local(request.headers.get("host", "")))
        return {"ok": True}

    @app.post("/api/logout")
    def logout(response: Response):
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/summary")
    def summary(request: Request, period: Literal["30d", "90d", "12m"] = "90d"):
        result = store.summary(period)
        if not request.state.admin:
            del result["open_alerts"], result["critical_alerts"]
        return result

    @app.get("/api/indicators")
    def indicators(q: str = "", type: Literal["", "ip", "url"] = "", severity: Severity = "",
                   source: str = "", country: Annotated[str, Query(pattern="^([A-Z]{2})?$")] = "",
                   limit: Limit = 50, offset: Offset = 0):
        return store.indicators(refang(q.strip()), type, severity, source, country, limit, offset)

    @app.get("/api/world")
    def world():
        return store.world()

    @app.get("/api/vulns")
    def vulns(q: str = "", ransomware: bool = False, sort: Literal["new", "chance"] = "new",
              limit: Limit = 50, offset: Offset = 0):
        return store.vulns(q.strip(), ransomware, sort, limit, offset)

    @app.get("/api/predictions")
    def predictions():
        return store.predictions()

    @app.get("/api/history")
    def history():
        return store.history()

    @app.get("/api/reports")
    def reports():
        return store.reports()

    @app.get("/report.xml")
    def report_feed(request: Request):
        closed = [r for r in store.reports() if r["day"] < now()[:10]]
        return Response(atom(closed, str(request.base_url)), media_type="application/atom+xml")

    @app.get("/api/blocklist.txt", response_class=PlainTextResponse)
    def blocklist(min_score: Annotated[int, Query(ge=0, le=100)] = 65):
        return "".join(f"{ip}\n" for ip in store.blocklist(min_score))

    @app.post("/api/scan")
    def scan(body: ScanIn):
        if not scans.acquire(blocking=False):  # large scans are CPU-bound; don't let them pile up
            raise HTTPException(503, "The scanner is busy. Try again in a few seconds.")
        try:
            return store.scan(body.text)
        finally:
            scans.release()

    @app.get("/api/events")
    def events(limit: Limit = 50):
        return store.events(limit)

    @app.get("/api/stream")
    async def stream(request: Request):
        broker, visitor = app.state.engine.broker, request.state.visitor
        if not broker.has_room(visitor):
            raise HTTPException(503, "Too many live connections")
        return StreamingResponse(broker.subscribe(visitor, request.state.admin), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/feeds")
    def feeds():
        engine = app.state.engine
        return [{**f, "needs_key": not engine.enabled(FEEDS[f["name"]])} for f in store.feeds()]

    @app.post("/api/feeds/{name}/refresh", dependencies=admin)
    async def refresh(name: str):
        if name not in FEEDS:
            raise HTTPException(404, "No such feed")
        if not app.state.engine.enabled(FEEDS[name]):
            raise HTTPException(409, "This feed needs an abuse.ch key. Set XYNEX_ABUSECH_KEY.")
        result = await app.state.engine.refresh(FEEDS[name])
        if result is None:
            raise HTTPException(429, "This feed was checked less than a minute ago")
        return {"ok": result}

    @app.get("/api/watchlist", dependencies=admin)
    def watchlist():
        return store.watchlist()

    @app.post("/api/watchlist", status_code=201, dependencies=admin)
    def add_watch(body: WatchIn):
        try:
            return store.add_watch(body.value, body.note.strip())
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.delete("/api/watchlist/{watch_id}", status_code=204, dependencies=admin)
    def remove_watch(watch_id: int):
        if not store.remove_watch(watch_id):
            raise HTTPException(404, "No such watchlist entry")

    @app.get("/api/alerts", dependencies=admin)
    def alerts(include_acked: bool = False, limit: Limit = 100):
        return store.alerts(include_acked, limit)

    @app.post("/api/alerts/ack", dependencies=admin)
    def ack_all():
        return {"acknowledged": store.ack(None)}

    @app.post("/api/alerts/{alert_id}/ack", dependencies=admin)
    def ack(alert_id: int):
        if not store.ack(alert_id):
            raise HTTPException(404, "No such alert")
        return {"acknowledged": 1}

    return app
