"""Bounded HTTPS client for a fixed set of public security data publishers."""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import codecs
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (HTTPRedirectHandler, Request, build_opener,
                            HTTPSHandler, ProxyHandler)


class FeedError(RuntimeError):
    def __init__(self, source_id, code, *, records_seen=0, records_changed=0, cursor=None):
        super().__init__(f"{source_id}:{code}")
        self.source_id = source_id
        self.code = code
        self.records_seen = records_seen
        self.records_changed = records_changed
        self.cursor = cursor


@dataclass(frozen=True)
class Response:
    status: int
    headers: object
    body: bytes
    url: str


class JSONObjectStream:
    """Bounded incremental reader for a JSON object's top-level key/value pairs."""

    def __init__(self, response, *, source_id, max_bytes, max_item_bytes=16_000_000):
        self.response = response
        self.source_id = source_id
        self.max_bytes = max_bytes
        self.max_item_bytes = max_item_bytes
        self.bytes_received = 0
        self.top_level_items = 0
        self.matched_packages = set()
        self._decoder = codecs.getincrementaldecoder("utf-8")()
        self._json = json.JSONDecoder()
        self._buffer = ""
        self._position = 0
        self._eof = False

    @property
    def headers(self):
        return self.response.headers

    @property
    def url(self):
        return self.response.geturl()

    def _read_more(self):
        if self._position:
            self._buffer = self._buffer[self._position:]
            self._position = 0
        chunk = self.response.read(64 * 1024)
        if not chunk:
            try:
                self._buffer += self._decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                raise FeedError(self.source_id, "json_invalid_utf8") from None
            self._eof = True
            return False
        self.bytes_received += len(chunk)
        if self.bytes_received > self.max_bytes:
            raise FeedError(self.source_id, "response_too_large")
        try:
            self._buffer += self._decoder.decode(chunk, final=False)
        except UnicodeDecodeError:
            raise FeedError(self.source_id, "json_invalid_utf8") from None
        return True

    def _skip_space(self):
        while True:
            while self._position < len(self._buffer) and self._buffer[self._position] in " \t\r\n":
                self._position += 1
            if self._position < len(self._buffer) or self._eof:
                return
            self._read_more()

    def _expect(self, character):
        self._skip_space()
        if self._position >= len(self._buffer) or self._buffer[self._position] != character:
            raise FeedError(self.source_id, "json_invalid")
        self._position += 1

    def _parse_value(self, max_bytes):
        while True:
            try:
                value, end = self._json.raw_decode(self._buffer, self._position)
                consumed = len(self._buffer[self._position:end].encode("utf-8"))
                if consumed > max_bytes:
                    raise FeedError(self.source_id, "json_item_too_large")
                self._position = end
                return value
            except json.JSONDecodeError:
                buffered = len(self._buffer[self._position:].encode("utf-8"))
                if buffered > max_bytes:
                    raise FeedError(self.source_id, "json_item_too_large") from None
                if not self._read_more():
                    raise FeedError(self.source_id, "json_invalid") from None

    def _skip_value(self):
        """Skip an untracked JSON value structurally without building its object tree."""
        self._skip_space()
        if self._position >= len(self._buffer):
            raise FeedError(self.source_id, "json_invalid")
        first = self._buffer[self._position]
        if first not in "{[":
            self._parse_value(4096)
            return
        stack = []
        in_string = escaped = False
        while True:
            if self._position >= len(self._buffer):
                if not self._read_more():
                    raise FeedError(self.source_id, "json_invalid")
                continue
            character = self._buffer[self._position]
            self._position += 1
            if in_string:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    in_string = False
                continue
            if character == '"':
                in_string = True
            elif character in "[{":
                stack.append(character)
            elif character in "]}":
                if not stack:
                    raise FeedError(self.source_id, "json_invalid")
                opener = stack.pop()
                if (opener == "{" and character != "}") or (opener == "[" and character != "]"):
                    raise FeedError(self.source_id, "json_invalid")
                if not stack:
                    return

    def _next_object_separator(self, *, validate_trailing=False):
        self._skip_space()
        if self._position >= len(self._buffer):
            raise FeedError(self.source_id, "json_invalid")
        separator = self._buffer[self._position]
        self._position += 1
        if separator == ",":
            return True
        if separator != "}":
            raise FeedError(self.source_id, "json_invalid")
        if not validate_trailing:
            return False
        while not self._eof:
            self._skip_space()
            if self._position < len(self._buffer):
                raise FeedError(self.source_id, "json_invalid")
            self._read_more()
        if self._position != len(self._buffer):
            raise FeedError(self.source_id, "json_invalid")
        return False

    def iter_package_items(self, package_names):
        """Yield CVE records only for selected package keys in the top-level object."""
        selected = {name.casefold() for name in package_names if isinstance(name, str)}
        self._expect("{")
        self._skip_space()
        if self._position < len(self._buffer) and self._buffer[self._position] == "}":
            self._position += 1
            while not self._eof:
                self._skip_space()
                if self._position < len(self._buffer):
                    raise FeedError(self.source_id, "json_invalid")
                self._read_more()
            return
        while True:
            package = self._parse_value(4096)
            if not isinstance(package, str) or len(package) > 1024:
                raise FeedError(self.source_id, "json_key_invalid")
            self.top_level_items += 1
            self._expect(":")
            if package.casefold() not in selected:
                self._skip_value()
            else:
                self.matched_packages.add(package.casefold())
                self._expect("{")
                self._skip_space()
                if self._position < len(self._buffer) and self._buffer[self._position] == "}":
                    self._position += 1
                else:
                    while True:
                        cve_id = self._parse_value(4096)
                        if not isinstance(cve_id, str) or len(cve_id) > 128:
                            raise FeedError(self.source_id, "json_key_invalid")
                        self._expect(":")
                        record = self._parse_value(self.max_item_bytes)
                        yield package, cve_id, record
                        if not self._next_object_separator():
                            break
            if not self._next_object_separator(validate_trailing=True):
                return

    def iter_array_values(self):
        """Yield bounded values from a top-level JSON array without retaining it."""
        self._expect("[")
        self._skip_space()
        if self._position < len(self._buffer) and self._buffer[self._position] == "]":
            self._position += 1
        else:
            while True:
                self._skip_space()
                yield self._parse_value(self.max_item_bytes)
                self._skip_space()
                if self._position >= len(self._buffer):
                    raise FeedError(self.source_id, "json_invalid")
                separator = self._buffer[self._position]
                self._position += 1
                if separator == "]":
                    break
                if separator != ",":
                    raise FeedError(self.source_id, "json_invalid")
        while not self._eof:
            self._skip_space()
            if self._position < len(self._buffer):
                raise FeedError(self.source_id, "json_invalid")
            self._read_more()
        if self._position != len(self._buffer):
            raise FeedError(self.source_id, "json_invalid")

    def iter_items(self):
        self._expect("{")
        self._skip_space()
        if self._position < len(self._buffer) and self._buffer[self._position] == "}":
            self._position += 1
            while not self._eof:
                self._skip_space()
                if self._position < len(self._buffer):
                    raise FeedError(self.source_id, "json_invalid")
                self._read_more()
            if self._position != len(self._buffer):
                raise FeedError(self.source_id, "json_invalid")
            return
        while True:
            key = self._parse_value(4096)
            if not isinstance(key, str) or len(key) > 1024:
                raise FeedError(self.source_id, "json_key_invalid")
            self._expect(":")
            value = self._parse_value(self.max_item_bytes)
            yield key, value
            self._skip_space()
            if self._position >= len(self._buffer):
                raise FeedError(self.source_id, "json_invalid")
            separator = self._buffer[self._position]
            self._position += 1
            if separator == "}":
                while not self._eof:
                    self._skip_space()
                    if self._position < len(self._buffer):
                        raise FeedError(self.source_id, "json_invalid")
                    self._read_more()
                if self._position != len(self._buffer):
                    raise FeedError(self.source_id, "json_invalid")
                return
            if separator != ",":
                raise FeedError(self.source_id, "json_invalid")


class _BoundedRedirect(HTTPRedirectHandler):
    def __init__(self, hosts):
        super().__init__()
        self.hosts = hosts
        self.redirects = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirects += 1
        if self.redirects > 4:
            raise FeedError("transport", "redirect_limit")
        _validate_url(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_url(url, hosts):
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        raise FeedError("transport", "url_invalid") from None
    if (parts.scheme != "https" or parts.username or parts.password
            or host not in hosts or port not in (None, 443)
            or not parts.path.startswith("/")):
        raise FeedError("transport", "url_not_allowlisted")
    return host


class SafeHTTPClient:
    """No cookies, credentials, environment proxies, arbitrary URLs or unbounded reads."""

    def __init__(self, *, user_agent="47Flare-Security-Watcher/0.2.13", opener_factory=None):
        self.user_agent = user_agent
        self.opener_factory = opener_factory

    def _opener(self, source_id, host_set):
        if self.opener_factory:
            return self.opener_factory(source_id, host_set)
        # urllib otherwise inherits HTTP(S)_PROXY from the process environment.
        return build_opener(ProxyHandler({}), _BoundedRedirect(host_set), HTTPSHandler())

    def get(self, source_id, url, *, allowed_hosts, max_bytes=8_000_000,
            timeout=15, headers=None, allow_not_modified=False):
        host_set = frozenset(h.lower().rstrip(".") for h in allowed_hosts)
        _validate_url(url, host_set)
        request_headers = {"User-Agent": self.user_agent,
                           "Accept": "application/json, application/xml, text/csv, */*;q=0.1",
                           "Accept-Encoding": "identity",
                           "Connection": "close"}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise FeedError(source_id, "request_header_invalid")
            if key.lower() in {"cookie", "authorization", "proxy-authorization", "host"}:
                raise FeedError(source_id, "request_header_forbidden")
            request_headers[key] = value
        req = Request(url, headers=request_headers, method="GET")
        try:
            opener = self._opener(source_id, host_set)
            with opener.open(req, timeout=timeout) as response:
                final_url = response.geturl()
                _validate_url(final_url, host_set)
                body = response.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise FeedError(source_id, "response_too_large")
                return Response(response.status, response.headers, body, final_url)
        except FeedError:
            raise
        except HTTPError as exc:
            if exc.code == 304 and allow_not_modified:
                final_url = exc.geturl() or url
                _validate_url(final_url, host_set)
                return Response(304, exc.headers or {}, b"", final_url)
            code = "not_modified" if exc.code == 304 else f"http_{exc.code}"
            raise FeedError(source_id, code) from None
        except (URLError, TimeoutError, OSError):
            raise FeedError(source_id, "network_unavailable") from None

    def get_json(self, source_id, url, **kwargs):
        response = self.get(source_id, url, **kwargs)
        try:
            value = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FeedError(source_id, "json_invalid") from None
        return value, response

    @contextmanager
    def open_json_object(self, source_id, url, *, allowed_hosts, max_bytes=120_000_000,
                         timeout=90, headers=None):
        """Open a bounded streaming JSON object without materializing its full tree."""
        host_set = frozenset(h.lower().rstrip(".") for h in allowed_hosts)
        _validate_url(url, host_set)
        request_headers = {"User-Agent": self.user_agent, "Accept": "application/json",
                           "Accept-Encoding": "identity", "Connection": "close"}
        for key, value in (headers or {}).items():
            if (not isinstance(key, str) or not isinstance(value, str)
                    or key.lower() in {"cookie", "authorization", "proxy-authorization", "host"}):
                raise FeedError(source_id, "request_header_invalid")
            request_headers[key] = value
        req = Request(url, headers=request_headers, method="GET")
        try:
            opener = self._opener(source_id, host_set)
            with opener.open(req, timeout=timeout) as response:
                _validate_url(response.geturl(), host_set)
                length = response.headers.get("Content-Length") if response.headers else None
                if length and length.isdigit() and int(length) > max_bytes:
                    raise FeedError(source_id, "response_too_large")
                yield JSONObjectStream(response, source_id=source_id, max_bytes=max_bytes)
        except FeedError:
            raise
        except HTTPError as exc:
            code = "not_modified" if exc.code == 304 else f"http_{exc.code}"
            raise FeedError(source_id, code) from None
        except (URLError, TimeoutError, OSError):
            raise FeedError(source_id, "network_unavailable") from None

    def post_json(self, source_id, url, payload, *, allowed_hosts,
                  max_bytes=8_000_000, timeout=15, headers=None):
        host_set = frozenset(h.lower().rstrip(".") for h in allowed_hosts)
        _validate_url(url, host_set)
        request_headers = {"User-Agent": self.user_agent,
                           "Accept": "application/json",
                           "Accept-Encoding": "identity",
                           "Content-Type": "application/json",
                           "Connection": "close"}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise FeedError(source_id, "request_header_invalid")
            if key.lower() in {"cookie", "authorization", "proxy-authorization", "host"}:
                raise FeedError(source_id, "request_header_forbidden")
            request_headers[key] = value
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > 1_000_000:
            raise FeedError(source_id, "request_body_too_large")
        req = Request(url, data=encoded, headers=request_headers, method="POST")
        try:
            opener = self._opener(source_id, host_set)
            with opener.open(req, timeout=timeout) as response:
                final_url = response.geturl()
                _validate_url(final_url, host_set)
                body = response.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise FeedError(source_id, "response_too_large")
                try:
                    value = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    raise FeedError(source_id, "json_invalid") from None
                return value, Response(response.status, response.headers, body, final_url)
        except FeedError:
            raise
        except HTTPError as exc:
            code = "not_modified" if exc.code == 304 else f"http_{exc.code}"
            raise FeedError(source_id, code) from None
        except (URLError, TimeoutError, OSError):
            raise FeedError(source_id, "network_unavailable") from None
