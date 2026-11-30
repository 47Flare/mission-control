"""Private readiness probe for the separately supervised MCP process."""
from __future__ import annotations

import os
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .server import Settings


def probe(settings: Settings, *, attempts: int = 1, delay: float = 0.5) -> bool:
    """A 401 with OAuth discovery metadata proves transport and auth wiring."""
    url = f"http://{settings.host}:{settings.port}/mcp"
    headers = {
        "Host": os.environ.get("MCP_PUBLIC_HOST", "mc.47flare.com"),
        "Origin": settings.public_url,
    }
    for attempt in range(attempts):
        request = Request(url, method="GET", headers=headers)
        try:
            with urlopen(request, timeout=3.0) as response:
                status = response.status
                authenticate = response.headers.get("WWW-Authenticate", "")
        except HTTPError as exc:
            status = exc.code
            authenticate = exc.headers.get("WWW-Authenticate", "")
        except (OSError, URLError):
            status = 0
            authenticate = ""
        if status == 401 and "resource_metadata=" in authenticate:
            return True
        if attempt + 1 < attempts:
            time.sleep(delay)
    return False


def main() -> int:
    try:
        settings = Settings.from_environment()
    except Exception as exc:
        print(f"MCP_HEALTH_CONFIG_INVALID ({type(exc).__name__})", file=sys.stderr)
        return 2
    if not probe(settings, attempts=20, delay=0.5):
        print("MCP_HEALTH_FAILED", file=sys.stderr)
        return 1
    print("MCP_HEALTH_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
