"""Normalising indicators, and pulling them out of free text such as logs."""
import ipaddress
import re
from urllib.parse import urlsplit

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>|\\^`{}]+", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]{3,45}(?![\w:])")
DOMAIN_RE = re.compile(r"(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}(?![\w-])", re.I)


def refang(text: str) -> str:
    """Undo the usual ways analysts make indicators unclickable."""
    text = re.sub(r"\bhxxp(s?)(?=\[?:)", r"http\1", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")


def normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None


def normalize_url(value: str) -> tuple[str, str] | None:
    """Return (url, host) with scheme and host lowercased, or None if it isn't an http URL."""
    try:
        parts = urlsplit(value.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    host = normalize_ip(host) or host.rstrip(".").lower()
    scheme = parts.scheme.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port and port != {"http": 80, "https": 443}[scheme]:
        netloc += f":{port}"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{parts.path or '/'}{query}", host


def classify(value: str) -> tuple[str, str]:
    """Return (kind, normalised value); kind is url, cve, ip, cidr, domain or keyword."""
    value = refang(value.strip())
    if url := normalize_url(value):
        return "url", url[0]
    if CVE_RE.fullmatch(value):
        return "cve", value.upper()
    if ip := normalize_ip(value):
        return "ip", ip
    if "/" in value:
        try:
            return "cidr", str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            pass
    if DOMAIN_RE.fullmatch(value.rstrip(".")):
        return "domain", value.rstrip(".").lower()
    return "keyword", value


def extract(text: str) -> dict[tuple[str, str], dict]:
    """Map each (kind, value) found in text to its hit count and first line number."""
    found: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str, line: int) -> None:
        entry = found.setdefault((kind, value), {"count": 0, "line": line})
        entry["count"] += 1

    for number, line in enumerate(text.splitlines(), 1):
        line = refang(line)
        for match in URL_RE.finditer(line):
            if url := normalize_url(match.group().rstrip(".,;:!?)]")):
                add("url", url[0], number)
                add("ip" if normalize_ip(url[1]) else "domain", url[1], number)
        line = URL_RE.sub(" ", line)
        for match in CVE_RE.finditer(line):
            add("cve", match.group().upper(), number)
        for match in IPV4_RE.finditer(line):
            if ip := normalize_ip(match.group()):
                add("ip", ip, number)
        for match in IPV6_RE.finditer(line):
            if match.group().count(":") >= 2 and (ip := normalize_ip(match.group().rstrip("."))):
                add("ip", ip, number)
        for match in DOMAIN_RE.finditer(line):
            add("domain", match.group().lower(), number)
    return found
