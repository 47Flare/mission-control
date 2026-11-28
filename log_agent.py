"""Read-only, mTLS protected log agent for explicitly configured sources.

The HTTP request contains Registry identifiers only. Physical paths, rotation
rules and tenant filters are private agent configuration and are never returned.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import threading
import time
from urllib.parse import urlsplit
import hashlib


ENDPOINT = "/v1/logs/read"
MAX_BODY = 64 * 1024
MAX_LINES = 500
MAX_BYTES = 256 * 1024
MAX_HISTORY_DAYS = 90
MAX_LINE_BYTES = 8192
MAX_CURSORS = 4
CURSOR_TTL_SECONDS = 600
REQUEST_SECONDS = 5.0
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")
_ROOT_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_SEVERITY = {"trace": "debug", "debug": "debug", "info": "info",
             "notice": "info", "warn": "warning", "warning": "warning",
             "error": "error", "err": "error", "critical": "critical",
             "fatal": "critical", "alert": "critical", "emergency": "critical"}
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_AUTH = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_SECRET = re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key|client[_-]?secret|authorization|cookie)(?:=|:)([^\s,;]+)")
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
_FS_PATH = re.compile(r"(?i)(?<![\w])(?:[a-z]:\\(?:[^\\\s]+\\)*[^\\\s]*|/(?:home|root|var/www|srv|opt|etc|run|mnt|media)/[^\s,;\]\[()]+)")
_URL_QUERY = re.compile(r"(https?://[^\s\"']+)\?[^\s\"']*", re.I)
_BARE_QUERY = re.compile(r"([?])[A-Za-z0-9_.~%+-]+=[^\s\"']*(?=[\s\"']|$)")
_ISO_TS = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?\b")
_APACHE_TS = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
_APACHE_ERROR_TS = re.compile(r"\[([A-Za-z]{3} [A-Za-z]{3}\s+\d{1,2} \d\d:\d\d:\d\d(?:\.\d+)? \d{4})\]")
_NGINX_ERROR_TS = re.compile(r"\b(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)\b")
_PHP_TS = re.compile(r"\b(\d{2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d)(?: UTC)?\b")


class LogAgentError(RuntimeError):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code = code
        self.status = status


def _regular(path_value: object, *, private: bool = False, directory: bool = False) -> str:
    if not isinstance(path_value, str) or not os.path.isabs(path_value):
        raise LogAgentError("agent_configuration_invalid", 503)
    path = Path(path_value)
    try:
        meta = path.lstat()
    except OSError:
        raise LogAgentError("agent_configuration_invalid", 503) from None
    if stat.S_ISLNK(meta.st_mode) or (stat.S_ISDIR(meta.st_mode) != directory):
        raise LogAgentError("agent_configuration_invalid", 503)
    if not directory and not stat.S_ISREG(meta.st_mode):
        raise LogAgentError("agent_configuration_invalid", 503)
    if os.name != "nt":
        mode = stat.S_IMODE(meta.st_mode)
        if private:
            service_owned = meta.st_uid == os.geteuid() and not mode & 0o077
            service_group_readonly = (
                meta.st_uid == 0
                and meta.st_gid in {os.getegid(), *os.getgroups()}
                and mode == 0o440
            )
            if not (service_owned or service_group_readonly):
                raise LogAgentError("agent_configuration_permissions_invalid", 503)
        if directory and mode & 0o002:
            raise LogAgentError("agent_configuration_permissions_invalid", 503)
    return str(path.resolve(strict=True))


def _safe_relative_path(value: object) -> tuple[str, ...]:
    if (not isinstance(value, str) or not value or len(value) > 512
            or value.startswith(("/", "\\")) or "\\" in value or "\x00" in value):
        raise LogAgentError("agent_source_configuration_invalid", 503)
    parts = tuple(value.split("/"))
    if (len(parts) > 16 or any(part in {"", ".", ".."}
                              or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", part)
                              for part in parts)):
        raise LogAgentError("agent_source_configuration_invalid", 503)
    return parts


def validate_log_agent_config(value: object) -> dict:
    top = {"format", "listener", "client_fingerprints", "log_roots", "sources"}
    if (not isinstance(value, dict) or set(value) != top
            or type(value.get("format")) is not int or value["format"] != 1):
        raise LogAgentError("agent_configuration_invalid", 503)
    listener = value["listener"]
    listener_keys = {"host", "port", "certificate", "private_key", "client_ca"}
    if not isinstance(listener, dict) or set(listener) != listener_keys:
        raise LogAgentError("agent_listener_configuration_invalid", 503)
    try:
        bind_ip = ipaddress.ip_address(listener["host"])
        port = listener["port"]
        if (not (bind_ip.is_private or bind_ip.is_loopback)
                or type(port) is not int or not 1024 <= port <= 65535):
            raise ValueError
    except (ValueError, TypeError):
        raise LogAgentError("agent_listener_configuration_invalid", 503) from None
    roots_raw = value["log_roots"]
    if (not isinstance(roots_raw, dict) or not roots_raw or len(roots_raw) > 32):
        raise LogAgentError("agent_roots_configuration_invalid", 503)
    roots = {}
    for root_id, root_path in roots_raw.items():
        if not isinstance(root_id, str) or not _ROOT_ID.fullmatch(root_id) or root_id in roots:
            raise LogAgentError("agent_roots_configuration_invalid", 503)
        roots[root_id] = _regular(root_path, directory=True)
    fps = value["client_fingerprints"]
    if (not isinstance(fps, list) or not 1 <= len(fps) <= 32
            or any(not isinstance(fp, str) or not _FINGERPRINT.fullmatch(fp) for fp in fps)
            or len(set(fps)) != len(fps)):
        raise LogAgentError("agent_client_identity_configuration_invalid", 503)
    sources_raw = value["sources"]
    if not isinstance(sources_raw, list) or not 1 <= len(sources_raw) <= 10000:
        raise LogAgentError("agent_sources_configuration_invalid", 503)
    sources = {}
    for raw in sources_raw:
        expected = {"id", "account_id", "resource_id", "server_resource_id", "kind",
                    "server", "root_id", "relative_path", "rotation_count",
                    "compressed_rotations", "isolation", "status"}
        if not isinstance(raw, dict) or set(raw) != expected:
            raise LogAgentError("agent_source_configuration_invalid", 503)
        source_id, account, resource, server_resource = (
            raw["id"], raw["account_id"], raw["resource_id"], raw["server_resource_id"])
        kind, server = raw["kind"], raw["server"]
        relative = _safe_relative_path(raw["relative_path"])
        if (not isinstance(source_id, str) or not _SOURCE_ID.fullmatch(source_id)
                or any(not isinstance(x, str) or not _ID.fullmatch(x)
                       for x in (account, resource, server_resource))
                or raw["root_id"] not in roots
                or kind not in {"access", "error", "php_error", "additional"}
                or server not in {"apache", "nginx", "caddy", "php-fpm"}
                or (server == "php-fpm" and kind not in {"php_error", "error"})
                or type(raw["rotation_count"]) is not int
                or not 0 <= raw["rotation_count"] <= 12
                or type(raw["compressed_rotations"]) is not bool
                or raw["status"] not in {"active", "disabled"}):
            raise LogAgentError("agent_source_configuration_invalid", 503)
        isolation = raw["isolation"]
        if not isinstance(isolation, dict) or "mode" not in isolation:
            raise LogAgentError("agent_source_isolation_invalid", 503)
        if isolation["mode"] == "dedicated" and set(isolation) == {"mode"}:
            normalized_isolation = {"mode": "dedicated"}
        elif (isolation["mode"] == "json_field"
              and set(isolation) == {"mode", "field", "value"}
              and isinstance(isolation["field"], str) and _FIELD.fullmatch(isolation["field"])
              and isinstance(isolation["value"], str) and 1 <= len(isolation["value"]) <= 255
              and not any(ord(char) < 32 for char in isolation["value"])):
            normalized_isolation = dict(isolation)
        else:
            raise LogAgentError("agent_source_isolation_invalid", 503)
        key = (account, resource, source_id)
        if key in sources:
            raise LogAgentError("agent_source_ambiguous", 503)
        sources[key] = {
            "id": source_id, "account_id": account, "resource_id": resource,
            "server_resource_id": server_resource, "kind": kind, "server": server,
            "root_id": raw["root_id"], "relative_path": relative,
            "rotation_count": raw["rotation_count"],
            "compressed_rotations": raw["compressed_rotations"],
            "isolation": normalized_isolation, "status": raw["status"],
        }
    return {
        "listener": {"host": str(bind_ip), "port": port,
                     "certificate": _regular(listener["certificate"]),
                     "private_key": _regular(listener["private_key"], private=True),
                     "client_ca": _regular(listener["client_ca"])},
        "client_fingerprints": frozenset(fps),
        "log_roots": roots,
        "sources": sources,
    }


def load_log_agent_config(path: str | Path) -> dict:
    config_path = Path(path)
    _regular(str(config_path), private=True)
    try:
        if config_path.stat().st_size > 4 * 1024 * 1024:
            raise LogAgentError("agent_configuration_too_large", 503)
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except LogAgentError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise LogAgentError("agent_configuration_invalid", 503) from None
    return validate_log_agent_config(raw)


@dataclass
class _OpenLog:
    stream: object
    eof: bool = False
    discard_line: bool = False

    def close(self):
        try:
            self.stream.close()
        except Exception:
            pass
        raw = getattr(self.stream, "fileobj", None)
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass


@dataclass
class _Snapshot:
    binding: tuple[str, str, str, str]
    client_fingerprint: str
    source_fingerprint: str
    files: list[_OpenLog]
    index: int
    expires_at: float
    isolation: dict
    pending: dict | None = None

    def close(self):
        for item in self.files:
            item.close()
        self.files.clear()


class LogAgent:
    """Bounded per-source log reader with one-use opaque pagination cursors."""
    def __init__(self, config_loader, *, monotonic=time.monotonic, now=lambda: datetime.now(timezone.utc),
                 request_seconds=REQUEST_SECONDS, max_cursors=MAX_CURSORS):
        self._config_loader = config_loader
        self._monotonic = monotonic
        self._now = now
        self._request_seconds = min(max(float(request_seconds), 0.1), REQUEST_SECONDS)
        self._max_cursors = min(max(int(max_cursors), 1), MAX_CURSORS)
        self._cursors: dict[str, _Snapshot] = {}
        self._lock = threading.Lock()

    def handle(self, request: object, *, client_fingerprint: str) -> dict:
        config = self._load_config()
        if (not isinstance(client_fingerprint, str)
                or client_fingerprint not in config["client_fingerprints"]):
            raise LogAgentError("client_identity_denied", 403)
        values = self._validate_request(request)
        key = (values["account_id"], values["resource_id"], values["source_id"])
        source = config["sources"].get(key)
        if (source is None or source["status"] != "active"
                or source["server_resource_id"] != values["server_resource_id"]):
            self._close_cursors_for_source(values["account_id"], values["resource_id"],
                                           values["source_id"])
            raise LogAgentError("source_binding_denied", 403)
        limits = values
        binding = (values["account_id"], values["resource_id"],
                   values["server_resource_id"], values["source_id"])
        spec_fingerprint = hashlib.sha256(json.dumps(
            source, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with self._lock:
            self._expire_cursors()
            cursor = values["cursor"]
            if cursor is None:
                snapshot = self._open_snapshot(config, source, binding, client_fingerprint,
                                               spec_fingerprint)
            else:
                snapshot = self._cursors.pop(cursor, None)
                if (snapshot is None or snapshot.binding != binding
                        or snapshot.client_fingerprint != client_fingerprint
                        or snapshot.source_fingerprint != spec_fingerprint):
                    if snapshot is not None:
                        snapshot.close()
                    raise LogAgentError("cursor_invalid", 403)
            try:
                result, has_more = self._page(snapshot, limits)
                if has_more:
                    self._expire_cursors()
                    if len(self._cursors) >= self._max_cursors:
                        raise LogAgentError("agent_busy", 503)
                    next_cursor = secrets.token_urlsafe(32)
                    snapshot.expires_at = self._monotonic() + CURSOR_TTL_SECONDS
                    self._cursors[next_cursor] = snapshot
                else:
                    next_cursor = None
                    snapshot.close()
                return {"entries": result, "next_cursor": next_cursor,
                        "has_more": has_more}
            except Exception:
                snapshot.close()
                raise

    def close(self):
        with self._lock:
            for state in self._cursors.values():
                state.close()
            self._cursors.clear()

    def _load_config(self):
        try:
            value = self._config_loader()
            if isinstance(value, dict) and set(value) == {
                    "listener", "client_fingerprints", "log_roots", "sources"}:
                return value
            return validate_log_agent_config(value)
        except LogAgentError:
            raise
        except Exception:
            raise LogAgentError("agent_configuration_unavailable", 503) from None

    @staticmethod
    def _validate_request(value):
        keys = {"account_id", "resource_id", "server_resource_id", "source_id",
                "cursor", "max_lines", "max_bytes", "max_history_days"}
        if not isinstance(value, dict) or set(value) != keys:
            raise LogAgentError("request_invalid", 400)
        for field_name in ("account_id", "resource_id", "server_resource_id"):
            if not isinstance(value[field_name], str) or not _ID.fullmatch(value[field_name]):
                raise LogAgentError("request_invalid", 400)
        if not isinstance(value["source_id"], str) or not _SOURCE_ID.fullmatch(value["source_id"]):
            raise LogAgentError("request_invalid", 400)
        cursor = value["cursor"]
        if cursor is not None and (not isinstance(cursor, str) or not 32 <= len(cursor) <= 128):
            raise LogAgentError("cursor_invalid", 400)
        for name, lower, upper in (("max_lines", 1, MAX_LINES),
                                   ("max_bytes", 1024, MAX_BYTES),
                                   ("max_history_days", 1, MAX_HISTORY_DAYS)):
            candidate = value[name]
            if type(candidate) is not int or not lower <= candidate <= upper:
                raise LogAgentError("request_limits_invalid", 400)
        return dict(value)

    def _open_snapshot(self, config, source, binding, client_fingerprint, spec_fingerprint):
        self._expire_cursors()
        if len(self._cursors) >= self._max_cursors:
            raise LogAgentError("agent_busy", 503)
        root = config["log_roots"][source["root_id"]]
        base_parts = source["relative_path"]
        candidates = []
        rotations = source["rotation_count"]
        for index in range(rotations, 0, -1):
            suffixes = (f".{index}.gz", f".{index}") if source["compressed_rotations"] else (f".{index}",)
            candidates.extend(base_parts[:-1] + (base_parts[-1] + suffix,) for suffix in suffixes)
        candidates.append(base_parts)
        files = []
        try:
            for relative in candidates:
                try:
                    stream = _open_log(root, relative, compressed=relative[-1].endswith(".gz"))
                except FileNotFoundError:
                    continue
                files.append(_OpenLog(stream))
            if not files:
                raise LogAgentError("source_unavailable", 503)
            return _Snapshot(binding, client_fingerprint, spec_fingerprint, files,
                             0, self._monotonic() + CURSOR_TTL_SECONDS,
                             dict(source["isolation"]))
        except Exception:
            for item in files:
                item.close()
            raise

    def _page(self, snapshot, values):
        deadline = self._monotonic() + self._request_seconds
        scan_budget = values["max_bytes"]
        scanned = 0
        output = []
        output_size = 32
        now = self._now().astimezone(timezone.utc)
        cutoff = now - timedelta(days=values["max_history_days"])
        if snapshot.pending is not None:
            output.append(snapshot.pending)
            output_size += len(json.dumps(snapshot.pending, separators=(",", ":")).encode()) + 1
            snapshot.pending = None
        while (snapshot.index < len(snapshot.files)
               and scanned < scan_budget and self._monotonic() < deadline):
            current = snapshot.files[snapshot.index]
            if current.discard_line:
                rest = current.stream.readline(min(4096, scan_budget - scanned + 1))
                scanned += len(rest)
                if not rest or rest.endswith(b"\n"):
                    current.discard_line = False
                if scanned >= scan_budget or self._monotonic() >= deadline:
                    break
                continue
            try:
                raw = current.stream.readline(min(MAX_LINE_BYTES + 1, scan_budget - scanned + 1))
            except (OSError, EOFError, gzip.BadGzipFile):
                current.eof = True
                snapshot.index += 1
                continue
            if not raw:
                current.eof = True
                snapshot.index += 1
                continue
            scanned += len(raw)
            if len(raw) > MAX_LINE_BYTES:
                current.discard_line = not raw.endswith(b"\n")
                continue
            entry = _parse_entry(raw, snapshot_source_isolation=snapshot.isolation,
                                 cutoff=cutoff)
            if entry is None:
                continue
            if len(output) >= values["max_lines"]:
                snapshot.pending = entry
                break
            encoded_size = len(json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            if output_size + encoded_size > values["max_bytes"]:
                snapshot.pending = entry
                break
            output.append(entry)
            output_size += encoded_size
        if self._monotonic() >= deadline:
            # Keep the already opened snapshot only if there is more to read;
            # the next call gets a new bounded time slice.
            pass
        has_more = (snapshot.pending is not None or snapshot.index < len(snapshot.files)
                    or any(not item.eof for item in snapshot.files[snapshot.index:]))
        return output, has_more

    def _expire_cursors(self):
        now = self._monotonic()
        expired = [key for key, value in self._cursors.items() if value.expires_at <= now]
        for key in expired:
            self._cursors.pop(key).close()

    def _close_cursors_for_source(self, account_id, resource_id, source_id):
        with self._lock:
            expired = [key for key, value in self._cursors.items()
                       if value.binding[0] == account_id and value.binding[1] == resource_id
                       and value.binding[3] == source_id]
            for key in expired:
                self._cursors.pop(key).close()


def _open_log(root_path: str, relative: tuple[str, ...], *, compressed: bool):
    root_fd = os.open(root_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                      | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    parent_fd = root_fd
    try:
        root_dev = os.fstat(root_fd).st_dev
        for component in relative[:-1]:
            child = os.open(component, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                            dir_fd=parent_fd)
            if os.fstat(child).st_dev != root_dev:
                os.close(child)
                raise LogAgentError("source_unavailable", 503)
            if parent_fd != root_fd:
                os.close(parent_fd)
            parent_fd = child
        fd = os.open(relative[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=parent_fd)
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_dev != root_dev:
            os.close(fd)
            raise LogAgentError("source_unavailable", 503)
        raw = os.fdopen(fd, "rb", buffering=0)
        return gzip.GzipFile(fileobj=raw, mode="rb") if compressed else raw
    finally:
        if parent_fd != root_fd:
            os.close(parent_fd)
        os.close(root_fd)


def _field_value(value, dotted):
    for name in dotted.split("."):
        if not isinstance(value, dict) or name not in value:
            return None
        value = value[name]
    return value


def _parse_datetime(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            parsed = datetime.fromtimestamp(value, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        candidate = value.strip()
        if not candidate:
            return None
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            try:
                parsed = datetime.strptime(value.strip(), "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                try:
                    parsed = datetime.strptime(value.strip(), "%d-%b-%Y %H:%M:%S UTC").replace(tzinfo=timezone.utc)
                except ValueError:
                    try:
                        parsed = datetime.strptime(value.strip(), "%d-%b-%Y %H:%M:%S").replace(tzinfo=timezone.utc)
                    except ValueError:
                        return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
    else:
        return None
    return parsed.astimezone(timezone.utc)


def _timestamp_from_text(text):
    for pattern in (_ISO_TS, _APACHE_TS, _APACHE_ERROR_TS, _NGINX_ERROR_TS, _PHP_TS):
        match = pattern.search(text)
        if match:
            raw = match.group(1) if pattern not in {_ISO_TS, _NGINX_ERROR_TS} else match.group(0)
            if pattern is _APACHE_ERROR_TS:
                try:
                    parsed = datetime.strptime(raw, "%a %b %d %H:%M:%S.%f %Y").replace(tzinfo=timezone.utc)
                except ValueError:
                    try:
                        parsed = datetime.strptime(raw, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                    except ValueError:
                        parsed = None
            elif pattern is _NGINX_ERROR_TS:
                try:
                    parsed = datetime.strptime(raw, "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
                except ValueError:
                    parsed = None
            else:
                parsed = _parse_datetime(raw)
            if parsed:
                return parsed
    return None


def _clean_message(value, limit=512):
    if not isinstance(value, str):
        value = str(value)
    value = _ANSI.sub("", value)
    value = "".join(char if char in "\t" or ord(char) >= 32 else " " for char in value)
    value = _URL_QUERY.sub(r"\1?[redacted]", value)
    value = _BARE_QUERY.sub(r"\1[redacted]", value)
    value = _AUTH.sub(r"\1 [redacted]", value)
    value = _SECRET.sub(r"\1=[redacted]", value)
    value = _FS_PATH.sub("[path]", value)
    value = _EMAIL.sub("[email]", value)
    value = _IPV4.sub("[ip]", value)
    value = _IPV6.sub("[ip]", value)
    return value.strip()[:limit]


def _parse_entry(raw: bytes, *, snapshot_source_isolation, cutoff: datetime):
    try:
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    except Exception:
        return None
    if not line:
        return None
    parsed = None
    record = None
    if line.lstrip().startswith("{"):
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            record = None
    isolation = snapshot_source_isolation
    if isolation.get("mode") == "json_field":
        if not isinstance(record, dict) or _field_value(record, isolation["field"]) != isolation["value"]:
            return None
    timestamp = None
    severity_value = None
    status_code = None
    message = None
    if isinstance(record, dict):
        for key in ("timestamp", "time", "ts", "@timestamp", "datetime"):
            timestamp = _parse_datetime(record.get(key))
            if timestamp:
                break
        for key in ("level", "severity", "log.level", "levelname"):
            severity_value = _field_value(record, key)
            if severity_value is not None:
                break
        for key in ("status", "status_code", "statusCode", "resp.status_code",
                    "http.response.status_code"):
            status_code = _field_value(record, key)
            if type(status_code) is int:
                break
            status_code = None
        for key in ("message", "msg", "error", "err", "text"):
            message = _field_value(record, key)
            if isinstance(message, str):
                break
        if not isinstance(message, str):
            request = record.get("request")
            if isinstance(request, dict):
                method = request.get("method", "")
                uri = request.get("uri", request.get("url", ""))
                message = f"{method} {uri}".strip()
    if timestamp is None:
        timestamp = _timestamp_from_text(line)
    if timestamp is None or timestamp < cutoff:
        return None
    if not isinstance(message, str):
        message = "[structured log entry]" if isinstance(record, dict) else line
    severity = _SEVERITY.get(str(severity_value).lower(), "error" if "error" in line.lower() else "info")
    if type(status_code) is not int:
        match = re.search(r"\s([1-5][0-9]{2})\s(?:[0-9]+|-)(?:\s|$)", line)
        status_code = int(match.group(1)) if match else None
    if type(status_code) is not int or not 100 <= status_code <= 599:
        status_code = None
    return {"timestamp": timestamp.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "severity": severity, "status_code": status_code,
            "message": _clean_message(message)}


def _status_json(status, body):
    payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
    phrase = {200: "OK", 400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed",
              413: "Payload Too Large", 415: "Unsupported Media Type", 503: "Service Unavailable"}.get(status, "Error")
    return status, phrase, payload


def make_handler(agent: LogAgent):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(REQUEST_SECONDS)

        def log_message(self, _format, *_args):
            # Do not log client-supplied paths, source identifiers or headers.
            return

        def do_GET(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_HEAD(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_PUT(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_DELETE(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_PATCH(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_OPTIONS(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_TRACE(self):
            self._reply(405, {"error": "method_not_allowed"})

        def do_POST(self):
            if self.path != ENDPOINT:
                self._reply(404, {"error": "not_found"})
                return
            if (self.headers.get_all("Transfer-Encoding")
                    or len(self.headers.get_all("Content-Length") or []) != 1
                    or len(self.headers.get_all("Content-Type") or []) != 1):
                self._reply(400, {"error": "request_invalid"})
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
            if content_type != "application/json":
                self._reply(415, {"error": "content_type_invalid"})
                return
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > MAX_BODY:
                self._reply(413, {"error": "request_too_large"})
                return
            peer = self.connection.getpeercert(binary_form=True)
            if not peer:
                self._reply(403, {"error": "client_identity_denied"})
                return
            try:
                fingerprint = hashlib.sha256(peer).hexdigest()
                raw = self.rfile.read(int(length))
                if len(raw) != int(length):
                    raise LogAgentError("request_invalid", 400)
                request = json.loads(raw.decode("utf-8"))
                result = agent.handle(request, client_fingerprint=fingerprint)
                self._reply(200, result)
            except LogAgentError as exc:
                logging.getLogger("47flare.log_agent").info(
                    "request_rejected code=%s", exc.code)
                self._reply(exc.status, {"error": exc.code})
            except (UnicodeError, json.JSONDecodeError, TypeError, ValueError):
                self._reply(400, {"error": "request_invalid"})
            except socket.timeout:
                self._reply(503, {"error": "request_timeout"})
            except Exception:
                logging.getLogger("47flare.log_agent").warning("request_failed")
                self._reply(503, {"error": "agent_unavailable"})

        def _reply(self, status, value):
            code, phrase, payload = _status_json(status, value)
            self.send_response(code, phrase)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass
            self.close_connection = True

    return Handler


def build_server_tls_context(listener: dict):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(listener["certificate"], listener["private_key"])
    context.load_verify_locations(listener["client_ca"])
    return context


def serve(config_path: str | Path):
    config = load_log_agent_config(config_path)
    agent = LogAgent(lambda: load_log_agent_config(config_path))
    tls = build_server_tls_context(config["listener"])
    server = HTTPServer((config["listener"]["host"], config["listener"]["port"]),
                        make_handler(agent), bind_and_activate=True)
    server.timeout = 1.0
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    try:
        logging.getLogger("47flare.log_agent").info("service_started")
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        agent.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="47Flare read-only log agent")
    parser.add_argument("--config", required=True)
    serve(parser.parse_args().config)
