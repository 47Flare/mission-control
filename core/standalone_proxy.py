"""Fail-closed WSGI boundary for the standalone HTTPS reverse-proxy profile."""
from __future__ import annotations

import ipaddress
import socket


def resolve_trusted_proxy(value: str) -> frozenset[str]:
    """Resolve one configured proxy IP/hostname once during process startup."""
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError("trusted_proxy_required")
    try:
        return frozenset({str(ipaddress.ip_address(value))})
    except ValueError:
        pass
    if len(value) > 253 or any(not part or len(part) > 63 for part in value.rstrip(".").split(".")):
        raise ValueError("trusted_proxy_hostname_invalid")
    try:
        results = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("trusted_proxy_hostname_unresolved") from exc
    addresses = frozenset(str(ipaddress.ip_address(item[4][0])) for item in results)
    if not addresses:
        raise ValueError("trusted_proxy_hostname_unresolved")
    return addresses


class TrustedHttpsProxy:
    """Trust scheme/host metadata only from the configured reverse-proxy host."""

    def __init__(self, app, *, trusted_addresses, public_host, public_hosts=None):
        if not trusted_addresses or not isinstance(public_host, str):
            raise ValueError("trusted_proxy_configuration_invalid")
        normalized_host = public_host.strip().lower().rstrip(".")
        if (not normalized_host or "/" in normalized_host or ":" in normalized_host
                or len(normalized_host) > 253
                or any(not label or len(label) > 63 for label in normalized_host.split("."))):
            raise ValueError("public_host_invalid")
        self.app = app
        self.trusted_addresses = frozenset(trusted_addresses)
        self.public_host = normalized_host
        hosts = {normalized_host}
        if public_hosts is not None:
            for value in public_hosts:
                if not isinstance(value, str):
                    raise ValueError("public_host_invalid")
                candidate = value.strip().lower().rstrip(".")
                if (not candidate or "/" in candidate or ":" in candidate
                        or any(not label or len(label) > 63 for label in candidate.split("."))
                        or len(candidate) > 253):
                    raise ValueError("public_host_invalid")
                hosts.add(candidate)
        self.public_hosts = frozenset(hosts)

    @staticmethod
    def _reject(start_response, status, message):
        body = (message + "\n").encode("ascii")
        start_response(status, [("Content-Type", "text/plain; charset=utf-8"),
                                ("Content-Length", str(len(body))),
                                ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff")])
        return [body]

    def __call__(self, environ, start_response):
        peer = environ.get("REMOTE_ADDR", "")
        try:
            peer = str(ipaddress.ip_address(peer))
        except ValueError:
            return self._reject(start_response, "403 Forbidden", "Forbidden")
        if peer not in self.trusted_addresses:
            return self._reject(start_response, "403 Forbidden", "Forbidden")

        forwarded_proto = environ.get("HTTP_X_FORWARDED_PROTO", "").strip().lower()
        host = environ.get("HTTP_HOST", "").strip().lower().rstrip(".")
        forwarded_host = environ.get("HTTP_X_FORWARDED_HOST", "").strip().lower().rstrip(".")
        if forwarded_proto != "https":
            return self._reject(start_response, "400 Bad Request", "HTTPS required")
        accepted_hosts = self.public_hosts | frozenset(item + ":443" for item in self.public_hosts)
        if host not in accepted_hosts:
            return self._reject(start_response, "421 Misdirected Request", "Invalid host")
        if forwarded_host and forwarded_host not in accepted_hosts:
            return self._reject(start_response, "421 Misdirected Request", "Invalid forwarded host")

        # Caddy appends the actual peer to X-Forwarded-For. Use only the
        # rightmost valid address for login throttling; never use it as trust.
        forwarded_for = environ.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded_for:
            try:
                client_ip = str(ipaddress.ip_address(forwarded_for.split(",")[-1].strip()))
            except ValueError:
                return self._reject(start_response, "400 Bad Request", "Invalid forwarded address")
            environ["REMOTE_ADDR"] = client_ip

        # Do not let unrelated forwarded metadata influence Werkzeug/Flask.
        for key in ("HTTP_X_FORWARDED_HOST", "HTTP_X_FORWARDED_PORT",
                    "HTTP_X_FORWARDED_PREFIX"):
            environ.pop(key, None)
        environ["wsgi.url_scheme"] = "https"
        environ["HTTPS"] = "on"
        return self.app(environ, start_response)


def create_profile_app(app_factory, environment):
    """Create a standalone WSGI app under one explicit transport profile."""
    profile = environment.get("FLAREBO_STANDALONE_PROFILE", "")
    instance_root = environment.get(
        "FLAREBO_STANDALONE_INSTANCE_ROOT",
        "/opt/47flare-core-standalone/instance")
    if profile == "lan-http":
        app = app_factory(instance_root)
        if app.config.get("SESSION_COOKIE_SECURE") is not False:
            raise RuntimeError("LAN HTTP profile configuration is inconsistent")
        return app
    if profile != "proxy-https":
        raise RuntimeError("standalone requires an explicit supported profile")
    public_host = environment.get("FLAREBO_STANDALONE_PUBLIC_HOST", "")
    if not public_host:
        raise RuntimeError("HTTPS profile requires FLAREBO_STANDALONE_PUBLIC_HOST")
    addresses = resolve_trusted_proxy(
        environment.get("FLAREBO_STANDALONE_TRUSTED_PROXY", ""))
    compat_value = environment.get("FLAREBO_STANDALONE_PUBLIC_COMPAT_HOSTS", "")
    compat_hosts = tuple(item.strip() for item in compat_value.split(",") if item.strip())
    app = app_factory(instance_root)
    app.config["SESSION_COOKIE_SECURE"] = True
    app.wsgi_app = TrustedHttpsProxy(
        app.wsgi_app, trusted_addresses=addresses, public_host=public_host,
        public_hosts=compat_hosts)
    return app
