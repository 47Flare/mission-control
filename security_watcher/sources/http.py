"""Bounded HTTPS client for a fixed set of public security data publishers."""

from __future__ import annotations

from dataclasses import dataclass
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (HTTPRedirectHandler, Request, build_opener,
                            HTTPSHandler)


class FeedError(RuntimeError):
    def __init__(self, source_id, code):
        super().__init__(f"{source_id}:{code}")
        self.source_id = source_id
        self.code = code


@dataclass(frozen=True)
class Response:
    status: int
    headers: object
    body: bytes
    url: str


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
    """No cookies, credentials, proxy state, arbitrary URLs or unbounded reads."""

    def __init__(self, *, user_agent="47Flare-Security-Watcher/0.1.0", opener_factory=None):
        self.user_agent = user_agent
        self.opener_factory = opener_factory

    def get(self, source_id, url, *, allowed_hosts, max_bytes=8_000_000,
            timeout=15, headers=None):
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
            opener = (self.opener_factory(source_id, host_set) if self.opener_factory
                      else build_opener(_BoundedRedirect(host_set), HTTPSHandler()))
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
            opener = (self.opener_factory(source_id, host_set) if self.opener_factory
                      else build_opener(_BoundedRedirect(host_set), HTTPSHandler()))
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
