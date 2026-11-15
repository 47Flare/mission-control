"""Domain canonicalization and SSRF target validation."""
from __future__ import annotations

import ipaddress
import http.client
import re
import socket
import ssl
from time import monotonic
from urllib.parse import urlsplit


class UnsafeTarget(ValueError):
    pass


def canonical_domain(value: str) -> str:
    value = value.strip().rstrip(".")
    if not value or "://" in value or "/" in value or "@" in value:
        raise ValueError("expected a DNS domain, not a URL")
    try:
        ascii_name = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid IDN domain") from exc
    if len(ascii_name) > 253 or "." not in ascii_name:
        raise ValueError("invalid domain name")
    labels = ascii_name.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        raise ValueError("invalid domain label")
    return ascii_name


def validate_url(url: str) -> tuple[str, int]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UnsafeTarget("malformed URL") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise UnsafeTarget("only absolute HTTP/HTTPS URLs are allowed")
    if parts.username or parts.password or parts.fragment:
        raise UnsafeTarget("userinfo and fragments are not allowed")
    expected = 443 if parts.scheme == "https" else 80
    port = port or expected
    if port != expected:
        raise UnsafeTarget("only the standard HTTP/HTTPS ports are allowed")
    return parts.hostname.rstrip(".").lower(), port


def public_addresses(addresses):
    if not addresses:
        raise UnsafeTarget("DNS returned no addresses")
    parsed = []
    for raw in addresses:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeTarget("DNS returned a malformed address") from exc
        if not addr.is_global:
            raise UnsafeTarget("private or reserved destination blocked")
        parsed.append(str(addr))
    return tuple(dict.fromkeys(parsed))


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, address, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    def __init__(self, hostname, address, port, timeout, context):
        super().__init__(hostname, address, port, timeout)
        self.context = context

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class PinnedHTTPTransport:
    """Small bounded HTTP client pinned to a resolver-approved public address."""
    def __init__(self, ssl_context=None):
        self.ssl_context = ssl_context or ssl.create_default_context()

    def request(self, url, addresses, timeout, max_bytes):
        parts = urlsplit(url)
        hostname, port = validate_url(url)
        candidates = public_addresses(addresses)
        try:
            timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError("HTTP timeout must be numeric") from exc
        if timeout <= 0:
            raise socket.timeout("HTTP request deadline exceeded")
        deadline = monotonic() + timeout

        def remaining():
            value = deadline - monotonic()
            if value <= 0:
                raise socket.timeout("HTTP request deadline exceeded")
            return value

        last_error = None
        for address in candidates:
            budget = remaining()
            connection = (_PinnedHTTPSConnection(hostname, address, port, timeout, self.ssl_context)
                          if parts.scheme == "https" else _PinnedHTTPConnection(hostname, address, port, timeout))
            try:
                # Connect explicitly so the same absolute deadline covers
                # connection establishment, TLS, request write and response.
                connection.timeout = budget
                connection.connect()
                if connection.sock is not None:
                    connection.sock.settimeout(remaining())
                path = parts.path or "/"
                if parts.query: path += "?" + parts.query
                connection.request("GET", path, headers={"Host": hostname, "User-Agent": "47Flare-Domain-Watcher/0.1",
                                                           "Accept": "*/*", "Connection": "close"})
                if connection.sock is not None:
                    connection.sock.settimeout(remaining())
                response = connection.getresponse()
                size = 0
                while True:
                    if connection.sock is not None:
                        connection.sock.settimeout(remaining())
                    chunk = response.read1(min(8192, max_bytes + 1 - size))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise ValueError("response exceeds configured limit")
                return response.status, dict(response.getheaders()), size
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                last_error = exc
                if monotonic() >= deadline:
                    raise socket.timeout("HTTP request deadline exceeded") from exc
            finally:
                connection.close()
        if last_error: raise last_error
        raise OSError("no safe address available")
