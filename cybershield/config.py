import os
from dataclasses import dataclass, field


def _env(name: str, default: str = ""):
    return field(default_factory=lambda: os.environ.get(name) or default)


@dataclass(frozen=True)
class Settings:
    db_path: str = _env("XYNEX_DB", "data/cybershield.db")
    host: str = _env("XYNEX_HOST", "127.0.0.1")
    port: int = field(default_factory=lambda: int(os.environ.get("XYNEX_PORT") or os.environ.get("PORT") or 8000))
    password: str = _env("XYNEX_PASSWORD")
    # Public site: anyone can read and scan; the password unlocks the watchlist and alerts.
    public: bool = field(default_factory=lambda: os.environ.get("XYNEX_PUBLIC", "").lower() in ("1", "true", "yes"))
    # Header your proxy sets to the visitor's address, used for rate limiting.
    client_ip_header: str = _env("XYNEX_CLIENT_IP_HEADER")
    # Entries (comma or newline separated) added to the watchlist at every start.
    watchlist: str = _env("XYNEX_WATCHLIST")
    # The database doesn't survive restarts, so warn the admin that dashboard edits won't either.
    ephemeral: bool = field(default_factory=lambda: os.environ.get("XYNEX_EPHEMERAL", "").lower() in ("1", "true", "yes"))
    webhook_url: str = _env("XYNEX_WEBHOOK_URL")
    abusech_key: str = _env("XYNEX_ABUSECH_KEY")
    # IPsum lists an IP with the number of blacklists it appears on; below 3 is mostly noise.
    ipsum_min_level: int = field(
        default_factory=lambda: int(os.environ.get("XYNEX_IPSUM_MIN_LEVEL") or 3)
    )
    poll: bool = True
