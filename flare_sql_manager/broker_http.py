"""mTLS HTTP boundary for the SQL signon broker.

The host must construct this app from its approved SQL/Registry/Plugin Storage
adapters and run it on a private listener with the bundled mTLS server. It is
not mounted as an ordinary Flask/Core plugin route.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import ssl
from urllib.error import URLError, HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

from flask import Flask, jsonify, request, abort

from .signon_broker import BrokerError


_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_LOGGER = logging.getLogger("flare_sql_manager.broker_http")
_REASONS = frozenset({"authorization_revoked", "session_expired", "core_session_revoked",
                      "account_context_changed", "gateway_session_revoked",
                      "receipt_authorization_revoked", "plugin_or_service_unavailable"})


class GatewayReceiptClient:
    """Public Gateway v1.1 receipt redemption over authenticated mTLS."""

    def __init__(self, *, endpoint: str, ca_file: str, certificate: str,
                 private_key: str, timeout: float = 3.0):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/")
                or not ca_file or not certificate or not private_key
                or type(timeout) not in (float, int) or not 0.2 <= timeout <= 15):
            raise ValueError("gateway_mtls_configuration_invalid_use_origin_only")
        self._endpoint = endpoint.rstrip("/") + "/application-gateway/v1/receipts/redeem"
        self._timeout = timeout
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private_key)
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def __call__(self, receipt: str) -> dict:
        body = json.dumps({"receipt": receipt}, separators=(",", ":")).encode("utf-8")
        req = Request(self._endpoint, data=body, headers={
            "Content-Type": "application/json", "Accept": "application/json",
            "Cache-Control": "no-store",
        }, method="POST")
        try:
            with self._opener.open(req, timeout=self._timeout) as response:
                if response.status != 200:
                    raise BrokerError("gateway_receipt_denied")
                payload = json.loads(response.read(16_384).decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError):
            raise BrokerError("gateway_receipt_denied") from None
        if not isinstance(payload, dict):
            raise BrokerError("gateway_receipt_denied")
        return payload


class BrokerRevokerClient:
    """Gateway host callback adapter; confirms only completed SQL revocation."""

    def __init__(self, *, endpoint: str, ca_file: str, certificate: str,
                 private_key: str, timeout: float = 3.0):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/")
                or not ca_file or not certificate or not private_key
                or type(timeout) not in (float, int) or not 0.2 <= timeout <= 15):
            raise ValueError("broker_mtls_configuration_invalid_use_origin_only")
        self._endpoint = endpoint.rstrip("/") + "/v1/sessions/revoke"
        self._timeout = timeout
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private_key)
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def __call__(self, broker_id: str, session_ref: str, reason: str) -> bool:
        if broker_id != "sql-manager-broker" or reason not in _REASONS:
            return False
        body = json.dumps({"broker_id": broker_id,
                           "gateway_session_ref": session_ref,
                           "reason": reason}, separators=(",", ":")).encode("utf-8")
        req = Request(self._endpoint, data=body, headers={
            "Content-Type": "application/json", "Accept": "application/json",
            "Cache-Control": "no-store",
        }, method="POST")
        try:
            with self._opener.open(req, timeout=self._timeout) as response:
                if response.status != 200:
                    return False
                result = json.loads(response.read(4096).decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError):
            return False
        return isinstance(result, dict) and result.get("status") == "revoked"


def _peer_fingerprint():
    """Read the actual TLS peer certificate from a direct TLS WSGI socket."""
    sock = request.environ.get("werkzeug.socket")
    get_cert = getattr(sock, "getpeercert", None)
    try:
        certificate = get_cert(binary_form=True) if callable(get_cert) else None
    except Exception:
        certificate = None
    if not certificate:
        return None
    return hashlib.sha256(certificate).hexdigest()


def create_broker_app(*, broker, phpmyadmin_fingerprints, core_fingerprints,
                      peer_certificate_getter=None):
    """Create strict JSON API; peer roles are pinned by certificate fingerprint."""
    allowed = {
        "phpmyadmin": frozenset(phpmyadmin_fingerprints),
        "core": frozenset(core_fingerprints),
    }
    if (not allowed["phpmyadmin"] or not allowed["core"]
            or any(_FINGERPRINT.fullmatch(item) is None
                   for group in allowed.values() for item in group)
            or allowed["phpmyadmin"] & allowed["core"]):
        raise ValueError("broker_peer_allowlist_invalid")
    app = Flask("sql_manager_signon_broker")
    app.config["MAX_CONTENT_LENGTH"] = 8192

    @app.before_request
    def authenticate_peer():
        try:
            certificate = (peer_certificate_getter(request.environ)
                           if callable(peer_certificate_getter) else None)
            fingerprint = (hashlib.sha256(certificate).hexdigest()
                           if isinstance(certificate, bytes) and certificate else _peer_fingerprint())
        except Exception:
            fingerprint = None
        if fingerprint is None:
            _LOGGER.warning("event=sql_manager.signon_http_denied stage=peer_authentication code=untrusted_certificate")
            abort(401)
        role = "phpmyadmin" if fingerprint in allowed["phpmyadmin"] else (
            "core" if fingerprint in allowed["core"] else None)
        if role is None:
            _LOGGER.warning("event=sql_manager.signon_http_denied stage=peer_authentication code=untrusted_certificate")
            abort(401)
        request.environ["sql_manager.broker_peer_role"] = role

    @app.after_request
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def payload(required):
        data = request.get_json(silent=True)
        if (not isinstance(data, dict) or set(data) != set(required)
                or not request.is_json):
            abort(400)
        return data

    def require_role(role, operation):
        if request.environ.get("sql_manager.broker_peer_role") != role:
            _LOGGER.warning(
                "event=sql_manager.signon_http_denied operation=%s stage=peer_authorization code=role_mismatch",
                operation,
            )
            abort(403)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/v1/principals")
    def principals():
        require_role("phpmyadmin", "principals")
        try:
            return jsonify(broker.list_principals(payload({"receipt"})["receipt"]))
        except BrokerError:
            return jsonify(error="signon_denied"), 403

    @app.post("/v1/credentials")
    def credentials():
        require_role("phpmyadmin", "credentials")
        try:
            result = broker.issue(payload({"receipt", "source_username"})["receipt"],
                                  request.get_json()["source_username"])
        except BrokerError:
            return jsonify(error="signon_denied"), 403
        # This body is available only on the phpMyAdmin client-certificate
        # channel. The TLS listener never accepts browser clients.
        return jsonify(result)

    @app.post("/v1/leases/revoke")
    def revoke_lease():
        require_role("phpmyadmin", "lease_revoke")
        try:
            data = payload({"lease_id"})
            if broker.revoke_lease(data["lease_id"]) is not True:
                return jsonify(error="revoke_pending"), 503
            return jsonify(status="revoked")
        except BrokerError:
            return jsonify(error="revoke_pending"), 503

    @app.post("/v1/sessions/revoke")
    def revoke_session():
        require_role("core", "session_revoke")
        data = payload({"broker_id", "gateway_session_ref", "reason"})
        if data["broker_id"] != "sql-manager-broker" or data["reason"] not in _REASONS:
            abort(400)
        if broker.revoke_session(data["gateway_session_ref"]) is not True:
            return jsonify(error="revoke_pending"), 503
        return jsonify(status="revoked")

    @app.post("/v1/leases/cleanup")
    def cleanup_expired_leases():
        require_role("core", "lease_cleanup")
        data = payload({"limit"})
        limit = data["limit"]
        # Reject bool (a subclass of int), floats, strings and unbounded work.
        if type(limit) is not int or not 1 <= limit <= 1000:
            return jsonify(error="cleanup_limit_invalid"), 400
        try:
            cleaned = broker.cleanup_expired(limit=limit)
        except Exception:
            # Keep storage/SQL details out of the host response. The worker
            # can retry; failed leases remain pending/revoking for recovery.
            return jsonify(error="cleanup_unavailable"), 503
        if type(cleaned) is not int or cleaned < 0 or cleaned > limit:
            return jsonify(error="cleanup_unavailable"), 503
        return jsonify(status="ok", cleaned=cleaned)

    return app


def create_broker_tls_context(*, certificate: str, private_key: str,
                              client_ca: str) -> ssl.SSLContext:
    """Build TLS settings for an approved private WSGI listener (never a proxy header)."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    return context
