"""Host-side mTLS client for an approved Application Gateway broker.

This transport is deliberately generic. It has no SQL driver and can only
invoke the fixed session-revocation and bounded cleanup operations exposed by
an already authenticated broker listener.
"""
from __future__ import annotations

import json
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener


_OPAQUE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
_REASONS = frozenset({"authorization_revoked", "session_expired",
                      "core_session_revoked", "account_context_changed",
                      "gateway_session_revoked", "receipt_authorization_revoked",
                      "plugin_or_service_unavailable"})


class BrokerUnavailable(RuntimeError):
    """The authorized broker could not confirm the requested operation."""


class ApplicationGatewayBrokerClient:
    def __init__(self, *, endpoint: str, ca_file: str, certificate: str,
                 private_key: str, timeout: float = 3.0):
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (not parsed or parsed.scheme != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or type(timeout) not in (int, float) or not 0.2 <= timeout <= 15):
            raise ValueError("broker_mtls_configuration_invalid")
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private_key)
        self._base = endpoint.rstrip("/")
        self._timeout = float(timeout)
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def _post(self, path: str, body: dict) -> dict:
        if path not in {"/v1/sessions/revoke", "/v1/leases/cleanup"}:
            raise ValueError("broker_operation_not_allowed")
        request = Request(self._base + path,
                          data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
                          headers={"Content-Type": "application/json",
                                   "Accept": "application/json",
                                   "Cache-Control": "no-store"}, method="POST")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise BrokerUnavailable("broker_operation_unconfirmed")
                result = json.loads(response.read(4096).decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError):
            raise BrokerUnavailable("broker_operation_unconfirmed") from None
        if not isinstance(result, dict):
            raise BrokerUnavailable("broker_operation_unconfirmed")
        return result

    def revoke_session(self, broker_id: str, session_ref: str, reason: str) -> bool:
        if (broker_id != "sql-manager-broker" or reason not in _REASONS
                or not isinstance(session_ref, str) or not _OPAQUE.fullmatch(session_ref)):
            return False
        try:
            result = self._post("/v1/sessions/revoke", {
                "broker_id": broker_id, "gateway_session_ref": session_ref,
                "reason": reason})
        except BrokerUnavailable:
            return False
        return result.get("status") == "revoked"

    def cleanup_expired(self, *, limit: int = 100) -> int:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("cleanup_limit_invalid")
        result = self._post("/v1/leases/cleanup", {"limit": limit})
        cleaned = result.get("cleaned")
        if (result.get("status") != "ok" or type(cleaned) is not int
                or not 0 <= cleaned <= limit):
            raise BrokerUnavailable("broker_cleanup_unconfirmed")
        return cleaned


class _PluginSignonCleanupPort:
    """Narrow cleanup-only port injected into the verified SQL Manager."""
    def __init__(self, broker_client):
        self._client = broker_client

    def cleanup_expired(self, *, limit: int = 100) -> int:
        return self._client.cleanup_expired(limit=limit)


__all__ = ["ApplicationGatewayBrokerClient", "BrokerUnavailable"]
