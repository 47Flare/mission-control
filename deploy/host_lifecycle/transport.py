"""Dedicated mutual-TLS transports for the unprivileged Gateway and root host."""
from __future__ import annotations

import hashlib
import json
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener
from typing import Any, Mapping

from flask import Flask, current_app, jsonify, request

from .service import (HostLifecycleService, HostOperationIntent, LeaseClaims,
                      LifecycleError, SQLiteOperationLedger)


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_LEASE = re.compile(r"v1\.[a-z][a-z0-9-]{0,31}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
_SAFE_PEER_ERROR = re.compile(r"[a-z][a-z0-9_]{0,95}\Z")


class _MtlsJsonClient:
    def __init__(self, *, endpoint: str, ca_file: str, certificate: str,
                 private_key: str, allowed_path: str, timeout: float = 5.0):
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (not parsed or parsed.scheme != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment or type(timeout) not in (int, float)
                or not 0.2 <= timeout <= 15 or not allowed_path.startswith("/")):
            raise LifecycleError("host_mtls_client_configuration_invalid")
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private_key)
        self._base = endpoint.rstrip("/")
        self._path = allowed_path
        self._timeout = float(timeout)
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def post(self, body: Mapping[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(dict(body), sort_keys=True, separators=(",", ":")).encode()
        if len(encoded) > 16 * 1024:
            raise LifecycleError("host_request_too_large")
        request_ = Request(self._base + self._path, data=encoded,
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "Cache-Control": "no-store"}, method="POST")
        try:
            with self._opener.open(request_, timeout=self._timeout) as response:
                raw = response.read(16 * 1024 + 1)
                if len(raw) > 16 * 1024:
                    raise ValueError("response_too_large")
                data = json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            try:
                envelope = json.loads(exc.read(1024).decode("utf-8"))
                peer_code = envelope.get("error") if isinstance(envelope, dict) else None
            except Exception:
                peer_code = None
            if not isinstance(peer_code, str) or not _SAFE_PEER_ERROR.fullmatch(peer_code):
                peer_code = "rejected"
            raise LifecycleError(f"host_mtls_http_{exc.code}_{peer_code}") from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise LifecycleError("host_mtls_peer_unavailable") from None
        if not isinstance(data, dict):
            raise LifecycleError("host_mtls_response_invalid")
        return data


class HostLifecycleMcpClient:
    """DevOps Gateway client for one fixed root-owned host endpoint."""
    def __init__(self, *, endpoint, ca_file, certificate, private_key, timeout=10.0):
        self._client = _MtlsJsonClient(endpoint=endpoint, ca_file=ca_file,
            certificate=certificate, private_key=private_key,
            allowed_path="/host-lifecycle/v1/execute", timeout=timeout)

    def execute(self, intent: Mapping[str, Any], signed_lease: bytes) -> dict[str, Any]:
        if not isinstance(signed_lease, bytes) or not _LEASE.fullmatch(signed_lease.decode("ascii", errors="ignore")):
            raise LifecycleError("host_lease_invalid")
        result = self._client.post({"intent": dict(intent), "lease": signed_lease.decode("ascii")})
        if result.get("status") not in {"succeeded", "failed", "recovery_required"}:
            raise LifecycleError("host_mtls_response_invalid")
        return result


class DevOpsGatewayHostLifecycleClient:
    """Core-side mTLS client to the dedicated DevOps Gateway route."""
    def __init__(self, *, endpoint, ca_file, certificate, private_key, timeout=15.0):
        self._client = _MtlsJsonClient(endpoint=endpoint, ca_file=ca_file,
            certificate=certificate, private_key=private_key,
            allowed_path="/devops-gateway/v1/host-lifecycle/execute", timeout=timeout)

    def execute(self, intent: Mapping[str, Any], signed_lease: bytes) -> dict[str, Any]:
        if not isinstance(signed_lease, bytes) or not _LEASE.fullmatch(
                signed_lease.decode("ascii", errors="ignore")):
            raise LifecycleError("host_lease_invalid")
        result = self._client.post({"intent": dict(intent), "lease": signed_lease.decode("ascii")})
        if result.get("status") not in {"succeeded", "failed", "recovery_required"}:
            raise LifecycleError("gateway_host_lifecycle_response_invalid")
        return result


class CoreLeaseRevalidationClient:
    """Root-host client that asks Core to revalidate identity/permission live."""
    def __init__(self, *, endpoint, ca_file, certificate, private_key, timeout=5.0):
        self._client = _MtlsJsonClient(endpoint=endpoint, ca_file=ca_file,
            certificate=certificate, private_key=private_key,
            allowed_path="/host-lifecycle/v1/revalidate", timeout=timeout)

    def __call__(self, claims: LeaseClaims, intent) -> bool:
        try:
            result = self._client.post({
                "lease_id": claims.lease_id, "gateway_id": claims.gateway_id,
                "host_id": claims.host_id, "component_id": claims.component_id,
                "action": claims.action, "release_id": claims.release_id,
                "artifact_sha256": claims.artifact_sha256,
                "intent_digest": claims.intent_digest, "request_id": claims.request_id,
            })
        except LifecycleError:
            return False
        return result.get("allowed") is True


class CoreAuditOutboxClient:
    """Root-host sender for the durable, pseudonymized audit outbox."""
    def __init__(self, *, endpoint, ca_file, certificate, private_key, timeout=5.0):
        self._client = _MtlsJsonClient(endpoint=endpoint, ca_file=ca_file,
            certificate=certificate, private_key=private_key,
            allowed_path="/host-lifecycle/v1/audit", timeout=timeout)

    def send(self, event_id: str, payload: Mapping[str, Any]) -> bool:
        try:
            result = self._client.post({"event_id": event_id, "payload": dict(payload)})
        except LifecycleError:
            return False
        return result.get("status") in {"accepted", "already_present"}


class AuditOutboxDispatcher:
    def __init__(self, ledger: SQLiteOperationLedger, sender):
        self.ledger = ledger
        self.sender = sender

    def flush(self, limit: int = 100) -> int:
        delivered = 0
        for event in self.ledger.pending_audit(limit=limit):
            try:
                accepted = self.sender.send(event["event_id"], event["payload"])
            except Exception:
                break
            if not accepted:
                break
            self.ledger.mark_audit_delivered(event["event_id"])
            delivered += 1
        return delivered


class DevOpsGatewayHostLifecycleBroker:
    """Unprivileged fixed broker between Core and approved host listeners."""
    def __init__(self, *, gateway_id: str, lease_verifier,
                 authorization_revalidator, host_clients: Mapping[str, HostLifecycleMcpClient],
                 core_peer_id: str):
        if (not _ID.fullmatch(gateway_id) or not _ID.fullmatch(core_peer_id)
                or not callable(getattr(lease_verifier, "verify", None))
                or not callable(authorization_revalidator)
                or not isinstance(host_clients, Mapping) or not host_clients
                or any(not _ID.fullmatch(host_id)
                       or not callable(getattr(client, "execute", None))
                       for host_id, client in host_clients.items())):
            raise LifecycleError("gateway_host_lifecycle_configuration_invalid")
        self.gateway_id = gateway_id
        self.lease_verifier = lease_verifier
        self.authorization_revalidator = authorization_revalidator
        self.host_clients = dict(host_clients)
        self.core_peer_id = core_peer_id

    def dispatch(self, raw_intent: Mapping[str, Any], lease: bytes,
                 *, peer_core_id: str) -> dict[str, Any]:
        if peer_core_id != self.core_peer_id:
            raise LifecycleError("gateway_core_peer_denied")
        intent = HostOperationIntent.parse(raw_intent)
        claims = self.lease_verifier.verify(lease)
        if (claims.host_id != intent.host_id
                or claims.gateway_id != self.gateway_id
                or claims.component_id != intent.component_id
                or claims.action != intent.action
                or claims.release_id != intent.release_id
                or claims.artifact_sha256 != intent.artifact_sha256
                or claims.intent_digest != intent.digest
                or claims.request_id != intent.request_id):
            raise LifecycleError("gateway_lease_binding_invalid")
        if self.authorization_revalidator(claims, intent) is not True:
            raise LifecycleError("gateway_authorization_revoked")
        host_client = self.host_clients.get(intent.host_id)
        if host_client is None:
            raise LifecycleError("gateway_host_not_approved")
        return host_client.execute(intent.as_dict(), lease)


def create_devops_gateway_app(broker: DevOpsGatewayHostLifecycleBroker, *,
                              core_certificate_fingerprints) -> Flask:
    """Fixed mTLS API; it cannot select a command, URL, path, or host endpoint."""
    fingerprints = frozenset(core_certificate_fingerprints)
    if not fingerprints or any(not _SHA.fullmatch(value) for value in fingerprints):
        raise LifecycleError("gateway_core_peers_invalid")
    app = Flask("47flare-devops-host-lifecycle-gateway")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    def authenticated_core():
        sock = request.environ.get("werkzeug.socket")
        cert = sock.getpeercert(binary_form=True) if sock and hasattr(sock, "getpeercert") else None
        if cert is None:
            return None
        return broker.core_peer_id if hashlib.sha256(cert).hexdigest() in fingerprints else None

    @app.post("/devops-gateway/v1/host-lifecycle/execute")
    def execute():
        peer = authenticated_core()
        if peer is None:
            return jsonify(error="core_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"intent", "lease"}:
            return jsonify(error="request_invalid"), 400
        token = data["lease"]
        if not isinstance(token, str) or not _LEASE.fullmatch(token):
            return jsonify(error="lease_invalid"), 400
        try:
            result = broker.dispatch(data["intent"], token.encode("ascii"),
                                     peer_core_id=peer)
            return jsonify(result), 200
        except LifecycleError as exc:
            return jsonify(error=exc.code), 403
        except Exception as exc:
            current_app.logger.error("host lifecycle Gateway dispatch failed class=%s",
                                     type(exc).__name__)
            return jsonify(error="gateway_host_lifecycle_unavailable"), 503

    @app.after_request
    def no_store(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app


def create_devops_gateway_mtls_server(app, *, host: str, port: int,
                                      certificate: str, private_key: str,
                                      client_ca: str):
    """Bind the dedicated broker only with mandatory TLS client auth."""
    from werkzeug.serving import WSGIRequestHandler, make_server

    class QuietHandler(WSGIRequestHandler):
        def log_message(self, _format, *args):
            return

    import ipaddress
    try:
        address = ipaddress.ip_address(host)
    except (TypeError, ValueError):
        raise LifecycleError("gateway_listener_bind_invalid") from None
    if (address.is_unspecified or address.is_multicast
            or not (address.is_loopback or address.is_private)
            or type(port) is not int or not 1024 <= port <= 65535):
        raise LifecycleError("gateway_listener_bind_invalid")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    return make_server(str(address), port, app, threaded=True, request_handler=QuietHandler,
                       ssl_context=context)


def create_host_lifecycle_app(service: HostLifecycleService, *,
                              peer_certificate_gateway_ids: Mapping[str, str],
                              audit_dispatcher: AuditOutboxDispatcher | None = None) -> Flask:
    """Dedicated API; only the mTLS listener should expose this app."""
    if not isinstance(peer_certificate_gateway_ids, Mapping) or not peer_certificate_gateway_ids:
        raise LifecycleError("host_gateway_peers_invalid")
    peers = {}
    for fingerprint, gateway_id in peer_certificate_gateway_ids.items():
        if not _SHA.fullmatch(fingerprint) or not _ID.fullmatch(gateway_id):
            raise LifecycleError("host_gateway_peers_invalid")
        peers[fingerprint] = gateway_id
    app = Flask("47flare-host-lifecycle")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    def authenticated_gateway():
        sock = request.environ.get("werkzeug.socket")
        cert = sock.getpeercert(binary_form=True) if sock and hasattr(sock, "getpeercert") else None
        return peers.get(hashlib.sha256(cert).hexdigest()) if cert else None

    @app.post("/host-lifecycle/v1/execute")
    def execute():
        gateway_id = authenticated_gateway()
        if gateway_id is None:
            return jsonify(error="gateway_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"intent", "lease"}:
            return jsonify(error="request_invalid"), 400
        raw_intent, token = data["intent"], data["lease"]
        if not isinstance(token, str) or not _LEASE.fullmatch(token):
            return jsonify(error="lease_invalid"), 400
        try:
            result = service.execute(raw_intent, token.encode("ascii"),
                                     peer_gateway_id=gateway_id)
            if audit_dispatcher is not None:
                try:
                    audit_dispatcher.flush()
                except Exception:
                    # The operation result stays durable in the host ledger;
                    # callers are told that central delivery is still pending.
                    pass
            else:
                result = dict(result)
                result["audit_delivery"] = "pending"
                return jsonify(result), 200
            result = dict(result)
            try:
                pending = bool(audit_dispatcher.ledger.pending_audit(limit=1))
            except Exception:
                pending = True
            result["audit_delivery"] = "pending" if pending else "delivered"
            return jsonify(result), 200
        except LifecycleError as exc:
            return jsonify(error=exc.code), 403
        except Exception as exc:
            current_app.logger.error("host lifecycle host dispatch failed class=%s",
                                     type(exc).__name__)
            return jsonify(error="host_lifecycle_unavailable"), 503

    @app.after_request
    def no_store(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app


def create_host_lifecycle_mtls_server(app, *, host: str, port: int,
                                      certificate: str, private_key: str,
                                      client_ca: str, client_certificate_fingerprints):
    """Serve the fixed endpoint on mandatory mTLS; no plaintext fallback."""
    import ssl
    from werkzeug.serving import WSGIRequestHandler, make_server

    class QuietHandler(WSGIRequestHandler):
        def log_message(self, _format, *args):
            return

    import ipaddress
    try:
        address = ipaddress.ip_address(host)
    except (TypeError, ValueError):
        raise LifecycleError("host_listener_bind_invalid") from None
    if (address.is_unspecified or address.is_multicast
            or not (address.is_loopback or address.is_private)
            or type(port) is not int or not 1024 <= port <= 65535):
        raise LifecycleError("host_listener_bind_invalid")
    allowed = frozenset(client_certificate_fingerprints)
    if not allowed or any(not _SHA.fullmatch(value) for value in allowed):
        raise LifecycleError("host_gateway_peers_invalid")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    server = make_server(str(address), port, app, threaded=True, request_handler=QuietHandler,
                         ssl_context=context)
    # Validate the CA-authorized peer again against the host-owned fingerprint map.
    for endpoint, view in tuple(app.view_functions.items()):
        def guarded(*args, _view=view, **kwargs):
            sock = request.environ.get("werkzeug.socket")
            cert = sock.getpeercert(binary_form=True) if sock and hasattr(sock, "getpeercert") else None
            fingerprint = hashlib.sha256(cert).hexdigest() if cert else None
            if fingerprint not in allowed:
                return jsonify(error="gateway_authentication_required"), 401
            return _view(*args, **kwargs)
        app.view_functions[endpoint] = guarded
    return server
