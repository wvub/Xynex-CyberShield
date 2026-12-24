"""Threat feed definitions: where each one lives, how often to poll it, how to parse it."""
import csv
import json
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import httpx

from .config import Settings
from .extract import normalize_ip, normalize_url

MAX_BYTES = 64 * 1024 * 1024


class FeedError(Exception):
    pass


@dataclass(frozen=True)
class Indicator:
    type: str  # "ip" or "url"
    value: str
    confidence: float  # 0..1, how sure this one source is
    threat: str
    detail: str = ""
    host: str = ""


@dataclass(frozen=True)
class Vulnerability:
    cve: str
    vendor: str
    product: str
    name: str
    description: str
    action: str
    date_added: str
    due_date: str
    ransomware: bool


@dataclass(frozen=True)
class Feed:
    name: str
    label: str
    kind: str  # "indicators" or "vulns"
    urls: tuple[str, ...]  # tried in order; later ones are official mirrors
    interval: int  # seconds
    parse: Callable[[bytes, Settings], list]

    @property
    def needs_key(self) -> bool:
        return "{key}" in self.urls[0]


def parse_kev(body: bytes, _: Settings) -> list[Vulnerability]:
    rows = json.loads(body)["vulnerabilities"]
    if not rows:
        raise FeedError("catalog is empty")
    return [
        Vulnerability(
            cve=r["cveID"].upper(), vendor=r["vendorProject"].strip(), product=r["product"].strip(),
            name=r["vulnerabilityName"].strip(), description=r.get("shortDescription", ""),
            action=r.get("requiredAction", ""), date_added=r["dateAdded"],
            due_date=r.get("dueDate", ""),
            ransomware=r.get("knownRansomwareCampaignUse", "").lower() == "known",
        )
        for r in rows
    ]


def parse_ipsum(body: bytes, settings: Settings) -> list[Indicator]:
    out = []
    for line in body.decode("utf-8", "replace").splitlines():
        if not line or line.startswith("#"):
            continue
        address, _, level = line.partition("\t")
        ip = normalize_ip(address)
        if not ip or not level.strip().isdigit():
            continue
        count = int(level)
        if count >= settings.ipsum_min_level:
            # 3 lists -> 0.40, 5 -> 0.60, 8 or more -> 0.90
            out.append(Indicator("ip", ip, round(min(0.9, 0.1 + 0.1 * count), 2),
                                 "Blacklisted IP", f"On {count} blacklists"))
    if not out:
        raise FeedError("no usable rows in response")
    return out


def parse_feodo(body: bytes, _: Settings) -> list[Indicator]:
    rows = json.loads(body)
    if not isinstance(rows, list):
        raise FeedError("unexpected response shape")
    out = []
    for r in rows:  # legitimately empty when no botnet servers are tracked
        if ip := normalize_ip(r.get("ip_address", "")):
            online = r.get("status") == "online"
            place = " · ".join(str(x) for x in (r.get("as_name"), r.get("country")) if x)
            out.append(Indicator("ip", ip, 0.95 if online else 0.6,
                                 f"{r.get('malware') or 'Botnet'} C2",
                                 f"Port {r.get('port')}, {r.get('status')}" + (f" · {place}" if place else "")))
    return out


def parse_urlhaus(body: bytes, _: Settings) -> list[Indicator]:
    fields = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]
    lines = []
    for line in body.decode("utf-8", "replace").splitlines():
        if line.startswith("#"):
            if "url_status" in line:  # the column header is itself a comment
                fields = [f.strip(' "') for f in line.lstrip("# ").split(",")]
        elif line:
            lines.append(line)
    out = []
    for r in csv.DictReader(lines, fieldnames=fields, skipinitialspace=True):
        if not (url := normalize_url(r.get("url") or "")):
            continue
        online = r.get("url_status") == "online"
        tags = r.get("tags") or ""
        out.append(Indicator("url", url[0], 0.9 if online else 0.5,
                             (r.get("threat") or "malware").replace("_", " ").capitalize(),
                             ("Online" if online else "Offline")
                             + (f" · {tags.replace(',', ', ')}" if tags not in ("", "None") else ""),
                             url[1]))
    if not out:
        raise FeedError("no usable rows in response")
    return out


FEEDS = {f.name: f for f in (
    Feed("kev", "CISA Known Exploited Vulnerabilities", "vulns", (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ), 3600, parse_kev),
    Feed("urlhaus", "abuse.ch URLhaus", "indicators",
         ("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",), 600, parse_urlhaus),
    Feed("feodo", "abuse.ch Feodo Tracker", "indicators",
         ("https://feodotracker.abuse.ch/downloads/ipblocklist.json",), 900, parse_feodo),
    Feed("ipsum", "IPsum aggregated blacklists", "indicators",
         ("https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",), 6 * 3600, parse_ipsum),
)}


async def fetch(client: httpx.AsyncClient, feed: Feed, cached: dict, key: str = "") -> tuple[bytes | None, dict]:
    """Download a feed. Body is None if unchanged since `cached` ({"url", "etag"}).

    Only the {key} template is ever stored or reported, never the filled-in URL."""
    errors = []
    for url in feed.urls:
        headers = {}
        if cached.get("etag") and cached.get("url") == url:
            headers["If-None-Match"] = cached["etag"]
        try:
            async with client.stream("GET", url.replace("{key}", quote(key, safe="")), headers=headers) as response:
                if response.status_code == 304:
                    return None, cached
                response.raise_for_status()
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise FeedError("response too large")
                return bytes(body), {"url": url, "etag": response.headers.get("etag", "")}
        except httpx.HTTPStatusError as exc:
            errors.append(f"{urlsplit(url).hostname}: HTTP {exc.response.status_code}")
        except (httpx.HTTPError, FeedError) as exc:
            errors.append(f"{urlsplit(url).hostname}: {exc or type(exc).__name__}")
    raise FeedError("; ".join(errors))
