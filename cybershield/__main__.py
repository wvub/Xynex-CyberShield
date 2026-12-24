import ipaddress
import sys

import uvicorn

from .access import check_settings
from .app import create_app
from .config import Settings


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main() -> None:
    settings = Settings()
    if not is_loopback(settings.host) and not settings.password:
        sys.exit(f"Refusing to listen on {settings.host} without a password. Set XYNEX_PASSWORD.")
    try:
        check_settings(settings)
    except ValueError as exc:
        sys.exit(str(exc))
    # Dashboards hold an open event stream, so don't wait on them forever at shutdown.
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port,
                timeout_graceful_shutdown=2)


if __name__ == "__main__":
    main()
