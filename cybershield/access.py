"""Who may do what on a public site: admin sessions and per-visitor rate limits."""
import hashlib
import hmac
import time

from .config import Settings

COOKIE = "cybershield_session"
SESSION_SECONDS = 7 * 24 * 3600
MIN_PUBLIC_PASSWORD = 12
WINDOW = 60  # seconds
# Requests per window: (per visitor, everyone together). The shared cap still holds
# if someone gets round the per-visitor one by faking their address.
LIMITS = {"login": (10, 200), "scan": (10, 120), "api": (300, 6000)}


class Sessions:
    """Stateless signed cookies. Changing the password signs everyone out."""

    def __init__(self, password: str):
        self.password = password.encode()
        self.key = hashlib.sha256(b"cybershield-session:" + self.password).digest()

    def _sign(self, expires: str) -> str:
        return hmac.new(self.key, expires.encode(), hashlib.sha256).hexdigest()

    def login(self, password: str) -> str | None:
        if not hmac.compare_digest(password.encode(), self.password):
            return None
        expires = str(int(time.time()) + SESSION_SECONDS)
        return f"{expires}.{self._sign(expires)}"

    def valid(self, token: str) -> bool:
        expires, _, signature = token.partition(".")
        return (hmac.compare_digest(signature.encode(), self._sign(expires).encode())
                and int(expires) > time.time())


class RateLimiter:
    def __init__(self):
        self.window, self.counts = 0, {}

    def allow(self, bucket: str, visitor: str) -> bool:
        window = int(time.monotonic() // WINDOW)
        if window != self.window:
            self.window, self.counts = window, {}
        each, everyone = LIMITS[bucket]
        for key, limit in (((bucket, visitor), each), ((bucket, None), everyone)):
            if self.counts.get(key, 0) >= limit:
                return False
            self.counts[key] = self.counts.get(key, 0) + 1
        return True


def check_settings(settings: Settings) -> None:
    if settings.public and len(settings.password) < MIN_PUBLIC_PASSWORD:
        raise ValueError(f"A public site needs XYNEX_PASSWORD set to at least {MIN_PUBLIC_PASSWORD} characters.")
