"""Bounded, fail-closed helpers for site log access and presentation."""

from __future__ import annotations

from datetime import datetime, timezone
from collections.abc import Mapping
import re
from urllib.parse import urlsplit, urlunsplit


MAX_LINES = 500
MAX_BYTES = 256 * 1024
MAX_QUERY = 160
ALLOWED_SOURCES = {"access", "error", "php_error", "additional"}
ALLOWED_SERVERS = {"apache", "nginx", "caddy", "php-fpm"}
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization|cookie|set-cookie|token|access_token|refresh_token|password|passwd|secret|api[_-]?key|session(?:id)?)\b\s*[:=]\s*)([^\s,;&]+)"
)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
BASIC = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]+")
URL = re.compile(r"https?://[^\s\]\[()<>\"']+", re.IGNORECASE)
AUTH_PARAM = re.compile(r"(?i)([?&](?:email|e-mail|user|username|password|passwd|token|key|code|auth|session|phone|mobile|address)=)[^&#\s]*")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")


def bounded_int(value, default, minimum, maximum):
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(minimum, min(maximum, parsed))


def valid_source_definition(item):
    """Accept only the administrator-side shape, never a path from a request."""
    if not isinstance(item, Mapping) or item.get("kind") not in ALLOWED_SOURCES:
        return False
    if item.get("server") not in ALLOWED_SERVERS:
        return False
    source_id = item.get("id")
    resource_id = item.get("resource_id")
    if not isinstance(source_id, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}", source_id):
        return False
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 192:
        return False
    # Physical paths are intentionally not part of this configuration contract.
    if any(key in item for key in ("path", "filename", "file", "command", "shell")):
        return False
    return True


def sanitize_message(value, *, hide_ip=True):
    text = str(value or "")[:8192]
    text = BEARER.sub("Bearer [REDACTED]", text)
    text = BASIC.sub("Basic [REDACTED]", text)
    text = SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = AUTH_PARAM.sub(r"\1[REDACTED]", text)

    def clean_url(match):
        raw = match.group(0)
        try:
            parts = urlsplit(raw)
            # URL userinfo and query values are not useful in a diagnostic view.
            hostname = parts.hostname or ""
            if parts.port:
                hostname += f":{parts.port}"
            query = "[REDACTED]" if parts.query else ""
            return urlunsplit((parts.scheme, hostname, parts.path, query, ""))
        except ValueError:
            return "[URL REDACTED]"

    text = URL.sub(clean_url, text)
    text = EMAIL.sub("[EMAIL REDACTED]", text)
    if hide_ip:
        text = IPV4.sub("[IP REDACTED]", text)
    return "".join(ch if ch in "\t" or ord(ch) >= 32 else " " for ch in text).strip()


def normalize_record(record, source):
    """Return only stable diagnostic fields; drop raw line, arbitrary keys and data."""
    if not isinstance(record, dict):
        return None
    raw_time = record.get("timestamp")
    try:
        stamp = datetime.fromisoformat(str(raw_time).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        timestamp = stamp.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        timestamp = None
    status = bounded_int(record.get("status_code"), 0, 0, 599) or None
    severity = str(record.get("severity", "info")).lower()
    if severity not in {"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"}:
        severity = "info"
    message = sanitize_message(record.get("message", ""))
    return {
        "timestamp": timestamp,
        "source": str(source.get("label") or source["kind"])[:48],
        "severity": severity,
        "status_code": status,
        "message": message,
    }


def filter_records(records, *, since=None, until=None, severity="", status_code="", query=""):
    """Filter normalized records without accepting file/location selectors."""
    query = sanitize_message(str(query)[:MAX_QUERY]).casefold()
    try:
        start = datetime.fromisoformat(since.replace("Z", "+00:00")) if since else None
        end = datetime.fromisoformat(until.replace("Z", "+00:00")) if until else None
        if start is not None and start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end is not None and end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
    except (AttributeError, TypeError, ValueError):
        return []
    if start is not None and end is not None and start > end:
        return []
    selected_severity = str(severity or "").lower()
    selected_status = bounded_int(status_code, 0, 0, 599) if status_code else 0
    result = []
    for item in records:
        if selected_severity and item.get("severity") != selected_severity:
            continue
        if selected_status and item.get("status_code") != selected_status:
            continue
        if query and query not in item.get("message", "").casefold():
            continue
        stamp = item.get("timestamp")
        if stamp and (start or end):
            try:
                moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                if start and moment < start:
                    continue
                if end and moment > end:
                    continue
            except ValueError:
                continue
        result.append(item)
    return result
