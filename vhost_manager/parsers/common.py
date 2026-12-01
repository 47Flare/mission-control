from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

from ..models import Diagnostic, ObservedEndpoint, ObservedUpstream


def stable_id(*parts: object) -> str:
    raw = json.dumps(parts, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def safe_hostname(value: str) -> str | None:
    value = value.strip().rstrip(".").lower()
    if value.startswith("*."):
        suffix = safe_hostname(value[2:])
        return "*." + suffix if suffix else None
    if not value or len(value) > 253 or value == "_" or "$" in value:
        return None
    if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
        return value
    return None


def endpoint(value: str) -> ObservedEndpoint:
    text = value.strip()
    protocol = None
    if text.startswith("https://"):
        protocol, text = "https", text[8:]
    elif text.startswith("http://"):
        protocol, text = "http", text[7:]
    if text.startswith("unix:"):
        listener = "unix:" + _safe_pathish(text[5:])
    else:
        listener = text[:256]
    return ObservedEndpoint(listener, protocol)


def upstream(value: str, match: str | None, conditional: bool,
             source_file: str, line: int) -> ObservedUpstream | None:
    value = value.strip()
    if not value or any(char in value for char in "${}"):
        return None
    if value.startswith("unix:"):
        return ObservedUpstream("unix:" + _safe_pathish(value[5:]), None, None,
                                None, match, conditional, source_file, line)
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        if not host or parsed.username or parsed.password:
            return None
        host = safe_hostname(host) or host
        if len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9_.:\-\[\]]+", host):
            return None
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            return None
        scheme = parsed.scheme or None
        path = parsed.path if parsed.path and parsed.path != "/" else None
        return ObservedUpstream(host.lower(), scheme, port, path, match, conditional,
                                source_file, line)
    except ValueError:
        return None


def sanitize_redirect(value: str) -> str | None:
    value = value.strip()
    parsed = urlsplit(value)
    if parsed.scheme in {"http", "https"} and parsed.hostname and not parsed.username and not parsed.password:
        host = safe_hostname(parsed.hostname) or parsed.hostname
        if not re.fullmatch(r"[A-Za-z0-9_.:\-\[\]]+", host):
            return None
        try:
            port = parsed.port
        except ValueError:
            return None
        if port is not None and not 1 <= port <= 65535:
            return None
        authority = host + ((":" + str(port)) if port else "")
        # Query strings can carry tokens; keep only the configured path.
        return parsed.scheme + "://" + authority + (parsed.path or "/")
    if value.startswith("/") and ".." not in value.split("/") and len(value) <= 512:
        return value
    return None


def _safe_pathish(value: str) -> str:
    if "\x00" in value or ".." in value.split("/"):
        return "[unresolved]"
    return value[:512]


def add_syntax_diagnostics(errors: tuple[str, ...], diagnostics: list[Diagnostic], source: str) -> None:
    for code in errors:
        diagnostics.append(Diagnostic(code, "error", source))
