"""Core-authorized lease and audit bridge for the separate Host Lifecycle API.

This module runs as the ordinary Core service identity. It never executes a
host command. The only privileged operation is performed by the separately
root-owned host lifecycle endpoint over mutual TLS.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import sqlite3
import time
from typing import Any, Mapping

from flask import Flask, abort, current_app, jsonify, request, session

from .contracts import AuthorizationDecision, AuthorizationRequest, Identity
from deploy.host_lifecycle.service import HostOperationIntent, LifecycleError


_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REQUEST = re.compile(r"[0-9a-f]{32}\Z")
_SAFE_REASON = re.compile(r"[a-z][a-z0-9_]{0,95}\Z")
_AUDIT_RESULTS = {
    "host_lifecycle.operation_accepted": "pending",
    "host_lifecycle.operation_succeeded": "success",
    "host_lifecycle.operation_failed": "failed",
    "host_lifecycle.operation_recovery_required": "uncertain",
}


@dataclass(frozen=True)
class CoreApprovedHostOperation:
    host_id: str
    component_id: str
    action: str
    release_id: str
    artifact_sha256: str
    permission: str
    policy_revision: int

    def __post_init__(self):
        if (not isinstance(self.host_id, str) or not _ID.fullmatch(self.host_id)
                or not isinstance(self.component_id, str) or not _ID.fullmatch(self.component_id)
                or not isinstance(self.action, str)
                or self.action not in {"install", "verify", "rollback", "recover"}
                or not isinstance(self.release_id, str) or not _ID.fullmatch(self.release_id)
                or not isinstance(self.artifact_sha256, str) or not _SHA.fullmatch(self.artifact_sha256)
                or not isinstance(self.permission, str)
                or self.permission != f"admin:host-lifecycle:{self.action}"
                or type(self.policy_revision) is not int or self.policy_revision < 0):
            raise LifecycleError("core_host_lifecycle_policy_invalid")


class CoreHostLifecycleLeaseAuthority:
    """Issue/revalidate exact-operation Ed25519 leases using live Core auth."""

    def __init__(self, *, database_path, authorization, signing_key, key_id: str,
                 gateway_id: str, approved_operations, policy_revision_provider=None,
                 audit_sink=None, clock=None):
        self.path = database_path
        self.authorization = authorization
        self.audit_sink = audit_sink
        self.signing_key = signing_key
        self.key_id = key_id
        self.gateway_id = gateway_id
        self.clock = clock or (lambda: int(time.time()))
        self.policy_revision_provider = policy_revision_provider or (
            lambda operation: operation.policy_revision)
        if not _ID.fullmatch(key_id) or not _ID.fullmatch(gateway_id):
            raise LifecycleError("core_host_lifecycle_config_invalid")
        self.approved = {}
        for item in approved_operations:
            if not isinstance(item, CoreApprovedHostOperation):
                raise LifecycleError("core_host_lifecycle_policy_invalid")
            key = (item.host_id, item.component_id, item.action, item.release_id)
            if key in self.approved:
                raise LifecycleError("core_host_lifecycle_policy_duplicate")
            self.approved[key] = item
        if not self.approved:
            raise LifecycleError("core_host_lifecycle_policy_empty")
        self._initialize()

    def _connect(self):
        try:
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        except sqlite3.Error:
            raise LifecycleError("core_host_lifecycle_store_unavailable") from None
        db.row_factory = sqlite3.Row
        return db

    def _initialize(self):
        db = self._connect()
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS host_lifecycle_leases(
                lease_id TEXT PRIMARY KEY, principal_ref TEXT NOT NULL, principal_id TEXT NOT NULL,
                session_version INTEGER NOT NULL, host_id TEXT NOT NULL,
                component_id TEXT NOT NULL, action TEXT NOT NULL, release_id TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL, intent_digest TEXT NOT NULL,
                request_id TEXT NOT NULL, gateway_id TEXT NOT NULL,
                policy_revision INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL)""")
            db.execute("""CREATE INDEX IF NOT EXISTS host_lifecycle_leases_expiry
                ON host_lifecycle_leases(expires_at)""")
            db.execute("""CREATE TABLE IF NOT EXISTS host_lifecycle_audit_events(
                event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, received_at INTEGER NOT NULL,
                delivered_at INTEGER)""")
            columns = {row[1] for row in db.execute(
                "PRAGMA table_info(host_lifecycle_audit_events)")}
            if "delivered_at" not in columns:
                db.execute("ALTER TABLE host_lifecycle_audit_events ADD COLUMN delivered_at INTEGER")
        except sqlite3.Error:
            raise LifecycleError("core_host_lifecycle_store_unavailable") from None
        finally:
            db.close()

    @staticmethod
    def _principal_ref(subject_id: str) -> str:
        return hashlib.sha256(b"47flare-host-lifecycle-principal-v1\n" +
                              subject_id.encode("utf-8")).hexdigest()

    def _approved(self, intent: HostOperationIntent) -> CoreApprovedHostOperation:
        item = self.approved.get((intent.host_id, intent.component_id,
                                  intent.action, intent.release_id))
        if item is None or item.artifact_sha256 != intent.artifact_sha256:
            raise LifecycleError("core_host_lifecycle_operation_not_approved")
        return item

    def _authorize_live(self, principal_id: str, session_version: int,
                        operation: CoreApprovedHostOperation) -> bool:
        identity = Identity(principal_id, None, "superadmin", True)
        try:
            decision = self.authorization.authorize_admin_subject(
                principal_id, session_version,
                AuthorizationRequest(identity=identity, permission=operation.permission))
        except Exception:
            return False
        return isinstance(decision, AuthorizationDecision) and decision.allowed is True

    def issue(self, *, principal_id: str, session_version: int,
              intent: HostOperationIntent) -> bytes:
        if (not isinstance(principal_id, str) or not principal_id
                or type(session_version) is not int or session_version < 1):
            raise LifecycleError("core_host_lifecycle_identity_invalid")
        if self.signing_key is None:
            raise LifecycleError("core_host_lifecycle_signing_unavailable")
        operation = self._approved(intent)
        current_revision = self.policy_revision_provider(operation)
        if current_revision is not None and current_revision != operation.policy_revision:
            raise LifecycleError("core_host_lifecycle_policy_stale")
        if not self._authorize_live(principal_id, session_version, operation):
            self._emit_authorization_audit(principal_id, "denied")
            raise LifecycleError("core_host_lifecycle_authorization_denied")
        now = self.clock()
        lease_id, nonce = secrets.token_hex(16), secrets.token_hex(16)
        claims = {
            "iss": "mission-control-core", "aud": "47flare-host-lifecycle",
            "lease_id": lease_id, "principal_ref": self._principal_ref(principal_id),
            "host_id": intent.host_id, "component_id": intent.component_id,
            "action": intent.action, "release_id": intent.release_id,
            "artifact_sha256": intent.artifact_sha256,
            "session_version": session_version, "gateway_id": self.gateway_id,
            "capability": f"host-lifecycle:{intent.component_id}:{intent.action}",
            "intent_digest": intent.digest, "request_id": intent.request_id,
            "nonce": nonce, "issued_at": now, "expires_at": now + 60,
            "policy_revision": operation.policy_revision,
        }
        payload = json.dumps(claims, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True).encode("ascii")
        signing_input = (b"47flare-host-lifecycle-lease-v1\n" +
                         self.key_id.encode("ascii") + b"\n" + payload)
        try:
            signature = self.signing_key.sign(signing_input)
        except Exception:
            raise LifecycleError("core_host_lifecycle_signing_unavailable") from None
        token = ("v1." + self.key_id + "." + _b64url(payload) + "." +
                 _b64url(signature)).encode("ascii")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM host_lifecycle_leases WHERE expires_at < ?", (now,))
            db.execute("""INSERT INTO host_lifecycle_leases(
                lease_id,principal_ref,principal_id,session_version,host_id,component_id,
                action,release_id,artifact_sha256,intent_digest,request_id,gateway_id,
                policy_revision,expires_at,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                lease_id, claims["principal_ref"], principal_id, session_version,
                intent.host_id, intent.component_id, intent.action, intent.release_id,
                intent.artifact_sha256, intent.digest, intent.request_id, self.gateway_id,
                operation.policy_revision, now + 60, now))
            db.commit()
        except sqlite3.Error:
            db.rollback()
            raise LifecycleError("core_host_lifecycle_store_unavailable") from None
        finally:
            db.close()
        self._emit_authorization_audit(principal_id, "issued")
        return token

    def _emit_authorization_audit(self, principal_id: str, result: str) -> None:
        if self.audit_sink is None:
            raise LifecycleError("core_host_lifecycle_audit_unavailable")
        emit = getattr(self.audit_sink, "emit", None)
        if not callable(emit):
            raise LifecycleError("core_host_lifecycle_audit_unavailable")
        try:
            emit("host_lifecycle.authorization", {
                "actor_hash": self._principal_ref(principal_id), "result": result})
        except Exception:
            raise LifecycleError("core_host_lifecycle_audit_unavailable") from None

    def revalidate(self, *, lease_id: str, gateway_id: str, host_id: str,
                   component_id: str, action: str, release_id: str,
                   artifact_sha256: str, intent_digest: str, request_id: str) -> bool:
        if (not _REQUEST.fullmatch(lease_id) or gateway_id != self.gateway_id
                or not _SHA.fullmatch(artifact_sha256) or not _SHA.fullmatch(intent_digest)
                or not _REQUEST.fullmatch(request_id)):
            return False
        now = self.clock()
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM host_lifecycle_leases WHERE lease_id=?",
                             (lease_id,)).fetchone()
        except sqlite3.Error:
            return False
        finally:
            db.close()
        if (row is None or row["expires_at"] <= now or row["gateway_id"] != gateway_id
                or row["host_id"] != host_id or row["component_id"] != component_id
                or row["action"] != action or row["release_id"] != release_id
                or row["artifact_sha256"] != artifact_sha256
                or row["intent_digest"] != intent_digest or row["request_id"] != request_id):
            return False
        operation = self.approved.get((host_id, component_id, action, release_id))
        if (operation is None or operation.artifact_sha256 != artifact_sha256
                or operation.policy_revision != row["policy_revision"]):
            return False
        current_revision = self.policy_revision_provider(operation)
        if current_revision is not None and current_revision != row["policy_revision"]:
            return False
        return self._authorize_live(row["principal_id"], row["session_version"], operation)

    def accept_audit_event(self, *, peer_host_id: str, event_id: str,
                           payload: Mapping[str, Any]) -> str:
        if (not isinstance(peer_host_id, str) or not _ID.fullmatch(peer_host_id)
                or not isinstance(event_id, str) or not _REQUEST.fullmatch(event_id)
                or not isinstance(payload, Mapping)
                or set(payload) != {"event", "operation_id", "principal_ref", "host_id",
                                    "policy_revision", "component_id", "action",
                                    "release_id", "artifact_sha256", "reason_code"}):
            raise LifecycleError("core_host_lifecycle_audit_invalid")
        if (not isinstance(payload["event"], str)
                or payload["event"] not in {"host_lifecycle.operation_accepted",
                                      "host_lifecycle.operation_succeeded",
                                      "host_lifecycle.operation_failed",
                                      "host_lifecycle.operation_recovery_required"}
                or not isinstance(payload["operation_id"], str)
                or not _REQUEST.fullmatch(payload["operation_id"])
                or not isinstance(payload["principal_ref"], str)
                or not _SHA.fullmatch(payload["principal_ref"])
                or not isinstance(payload["host_id"], str)
                or not _ID.fullmatch(payload["host_id"])
                or payload["host_id"] != peer_host_id
                or not isinstance(payload["component_id"], str)
                or not _ID.fullmatch(payload["component_id"])
                or not isinstance(payload["action"], str)
                or payload["action"] not in {"install", "verify", "rollback", "recover"}
                or not isinstance(payload["release_id"], str)
                or not _ID.fullmatch(payload["release_id"])
                or not isinstance(payload["artifact_sha256"], str)
                or not _SHA.fullmatch(payload["artifact_sha256"])
                or type(payload["policy_revision"]) is not int
                or payload["policy_revision"] < 0
                or payload["reason_code"] is not None and
                    (not isinstance(payload["reason_code"], str)
                or not _SAFE_REASON.fullmatch(payload["reason_code"]))):
            raise LifecycleError("core_host_lifecycle_audit_invalid")
        approved = self.approved.get((payload["host_id"], payload["component_id"],
                                      payload["action"], payload["release_id"]))
        if (approved is None or approved.artifact_sha256 != payload["artifact_sha256"]
                or approved.policy_revision != payload["policy_revision"]):
            raise LifecycleError("core_host_lifecycle_audit_not_approved")
        encoded = json.dumps(dict(payload), sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT payload_json,delivered_at FROM host_lifecycle_audit_events WHERE event_id=?",
                (event_id,)).fetchone()
            if existing is not None:
                if existing["payload_json"] != encoded:
                    raise LifecycleError("core_host_lifecycle_audit_id_conflict")
                delivered = existing["delivered_at"] is not None
            else:
                db.execute("INSERT INTO host_lifecycle_audit_events"
                           "(event_id,payload_json,received_at,delivered_at) VALUES(?,?,?,NULL)",
                           (event_id, encoded, self.clock()))
                delivered = False
            db.commit()
        except LifecycleError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise LifecycleError("core_host_lifecycle_audit_unavailable") from None
        finally:
            db.close()
        if delivered:
            return "already_present"
        self._deliver_audit_event(event_id)
        return "accepted"

    def _deliver_audit_event(self, event_id: str) -> None:
        emit = getattr(self.audit_sink, "emit_host_lifecycle_event", None)
        if not callable(emit):
            raise LifecycleError("core_host_lifecycle_audit_unavailable")
        db = self._connect()
        try:
            row = db.execute("SELECT payload_json,delivered_at FROM host_lifecycle_audit_events "
                             "WHERE event_id=?", (event_id,)).fetchone()
        except sqlite3.Error:
            db.close()
            raise LifecycleError("core_host_lifecycle_audit_unavailable") from None
        if row is None:
            db.close()
            raise LifecycleError("core_host_lifecycle_audit_unavailable")
        if row["delivered_at"] is not None:
            db.close()
            return
        payload = json.loads(row["payload_json"])
        db.close()
        event = payload["event"]
        result = _AUDIT_RESULTS[event]
        reason = payload["reason_code"]
        metadata = {"operation": payload["action"], "target": payload["component_id"]}
        try:
            emit(event_id=event_id,
                 occurred_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock())),
                 event=event, actor_ref=payload["principal_ref"], result=result,
                 correlation_id=payload["operation_id"], reason_code=reason,
                 metadata_json=json.dumps(metadata, sort_keys=True, separators=(",", ":")))
        except Exception:
            raise LifecycleError("core_host_lifecycle_audit_unavailable") from None
        db = self._connect()
        try:
            db.execute("UPDATE host_lifecycle_audit_events SET delivered_at=? "
                       "WHERE event_id=? AND delivered_at IS NULL", (self.clock(), event_id))
        except sqlite3.Error:
            raise LifecycleError("core_host_lifecycle_audit_unavailable") from None
        finally:
            db.close()


def _b64url(value: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def register_host_lifecycle_route(app: Flask, *, authority: CoreHostLifecycleLeaseAuthority,
                                  identity_service, csrf, dispatcher_client):
    """Mount the user-session/CSRF entry point; no shell or root process here."""
    @app.post("/dashboard/admin/host-lifecycle/execute")
    def execute_host_lifecycle_operation():
        if csrf.validate_current_request() is not True:
            return jsonify(error="csrf_invalid"), 400
        identity = identity_service.current_identity()
        version = session.get("standalone_session_version")
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.role != "superadmin" or type(version) is not int):
            abort(403)
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"intent", "confirmed"}:
            return jsonify(error="request_invalid"), 400
        try:
            intent = HostOperationIntent.parse(data["intent"])
            if intent.action != "verify" and data["confirmed"] is not True:
                raise LifecycleError("host_operation_confirmation_required")
            if intent.action == "verify" and data["confirmed"] is not False:
                raise LifecycleError("host_operation_confirmation_invalid")
            lease = authority.issue(principal_id=identity.subject_id,
                                    session_version=version, intent=intent)
            # Revalidate once more in the Core request path immediately before
            # transmission. The root host independently calls the mTLS control
            # API after acquiring the global lock.
            claims = _decode_signed_lease_identity_only(lease)
            if not authority.revalidate(**claims):
                raise LifecycleError("core_host_lifecycle_authorization_denied")
            result = dispatcher_client.execute(intent.as_dict(), lease)
            return jsonify(result), 200
        except LifecycleError as exc:
            return jsonify(error=exc.code), 403
        except Exception:
            current_app.logger.error("host lifecycle dispatch failed")
            return jsonify(error="host_lifecycle_unavailable"), 503


def _decode_signed_lease_identity_only(token: bytes) -> dict[str, Any]:
    import base64
    try:
        _version, _key, encoded, _signature = token.decode("ascii").split(".")
        encoded += "=" * ((4 - len(encoded) % 4) % 4)
        claims = json.loads(base64.urlsafe_b64decode(encoded))
        return {key: claims[key] for key in (
            "lease_id", "gateway_id", "host_id", "component_id", "action", "release_id",
            "artifact_sha256", "intent_digest", "request_id")}
    except Exception:
        raise LifecycleError("core_host_lifecycle_lease_invalid") from None


def create_host_lifecycle_core_control_app(authority: CoreHostLifecycleLeaseAuthority,
                                           peer_bindings: Mapping[str, tuple[str, str]]) -> Flask:
    """Dedicated mTLS callback API for live auth revalidation and audit ingest."""
    if not isinstance(peer_bindings, Mapping) or not peer_bindings:
        raise LifecycleError("core_host_lifecycle_peers_invalid")
    allowed = {}
    for fingerprint, binding in peer_bindings.items():
        if (not isinstance(fingerprint, str) or not _SHA.fullmatch(fingerprint)
                or not isinstance(binding, tuple) or len(binding) != 2
                or not isinstance(binding[0], str) or binding[0] not in {"gateway", "host"}
                or not isinstance(binding[1], str) or not _ID.fullmatch(binding[1])):
            raise LifecycleError("core_host_lifecycle_peers_invalid")
        allowed[fingerprint] = binding
    app = Flask("47flare-core-host-lifecycle-control")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    def peer_binding():
        import hashlib
        sock = request.environ.get("werkzeug.socket")
        cert = sock.getpeercert(binary_form=True) if sock and hasattr(sock, "getpeercert") else None
        return allowed.get(hashlib.sha256(cert).hexdigest()) if cert else None

    @app.post("/host-lifecycle/v1/revalidate")
    def revalidate_lease():
        peer = peer_binding()
        if peer is None:
            return jsonify(allowed=False), 401
        data = request.get_json(silent=True)
        required = {"lease_id", "gateway_id", "host_id", "component_id", "action",
                    "release_id", "artifact_sha256", "intent_digest", "request_id"}
        if not isinstance(data, dict) or set(data) != required:
            return jsonify(allowed=False), 400
        peer_kind, peer_id = peer
        bound_peer_id = data["gateway_id"] if peer_kind == "gateway" else data["host_id"]
        if bound_peer_id != peer_id:
            return jsonify(allowed=False), 400
        try:
            allowed_now = authority.revalidate(**data)
        except Exception:
            allowed_now = False
        return jsonify(allowed=allowed_now), 200 if allowed_now else 403

    @app.post("/host-lifecycle/v1/audit")
    def receive_audit():
        peer = peer_binding()
        if peer is None or peer[0] != "host":
            return jsonify(error="gateway_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"event_id", "payload"}:
            return jsonify(error="request_invalid"), 400
        try:
            status = authority.accept_audit_event(peer_host_id=peer[1],
                event_id=data["event_id"], payload=data["payload"])
        except LifecycleError:
            return jsonify(error="audit_rejected"), 403
        return jsonify(status=status), 200

    @app.after_request
    def no_store(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app


def create_host_lifecycle_core_control_server(settings):
    """Create the dedicated Core callback listener; no Application Gateway routes."""
    import ipaddress
    import ssl
    from werkzeug.serving import WSGIRequestHandler, make_server

    try:
        address = ipaddress.ip_address(settings["bind"])
        port = settings["port"]
        certificate = settings["certificate"]
        private_key = settings["private_key"]
        client_ca = settings["client_ca"]
        fingerprints = tuple(settings["peer_fingerprints"])
    except Exception:
        raise LifecycleError("core_host_lifecycle_listener_invalid") from None
    if (address.is_unspecified or address.is_multicast
            or not (address.is_loopback or address.is_private)
            or type(port) is not int or not 1024 <= port <= 65535
            or not fingerprints or any(not _SHA.fullmatch(item) for item in fingerprints)):
        raise LifecycleError("core_host_lifecycle_listener_invalid")

    class QuietHandler(WSGIRequestHandler):
        def log_message(self, _format, *args):
            return

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    return make_server(str(address), port, settings["api"], threaded=True,
                       request_handler=QuietHandler, ssl_context=context)


def configure_standalone_host_lifecycle(app: Flask, *, instance_root, database_path,
                                        identity_service, authorization, csrf):
    """Load the optional host-owned policy and mTLS client composition.

    Missing configuration leaves the route absent. The document is a private,
    explicit host allowlist; it is not sourced from plugin manifests or requests.
    """
    from pathlib import Path
    import os
    import stat
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from deploy.host_lifecycle.transport import DevOpsGatewayHostLifecycleClient

    root = Path(instance_root)
    # The first-use administrator may provision a root-owned, group-readable
    # config before the Core instance is started. Keep the legacy in-instance
    # location as a compatibility fallback, never as request data.
    config_path = Path("/etc/47flare/host-lifecycle/core.json")
    if not config_path.exists():
        config_path = root / "host-lifecycle.json"
    if not config_path.exists():
        return None
    if config_path.is_symlink():
        raise LifecycleError("core_host_lifecycle_config_invalid")
    if os.name != "nt":
        info = config_path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LifecycleError("core_host_lifecycle_config_permissions_invalid")
        if config_path == Path("/etc/47flare/host-lifecycle/core.json"):
            import grp
            if (info.st_uid != 0 or info.st_gid != grp.getgrnam("flarecore").gr_gid
                    or stat.S_IMODE(info.st_mode) != 0o640):
                raise LifecycleError("core_host_lifecycle_config_permissions_invalid")
        elif info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise LifecycleError("core_host_lifecycle_config_permissions_invalid")
    try:
        document = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise LifecycleError("core_host_lifecycle_config_invalid") from None
    required = {"format", "gateway_id", "key_id", "signing_key_file", "gateway_endpoint",
                "gateway_ca_file", "gateway_client_certificate", "gateway_client_private_key",
                "control_bind", "control_port", "control_server_certificate",
                "control_server_private_key", "control_client_ca", "control_peers",
                "operations"}
    if (not isinstance(document, dict) or set(document) != required
            or document["format"] != 1 or type(document["control_port"]) is not int
            or not 1024 <= document["control_port"] <= 65535
            or not isinstance(document["operations"], list)
            or not isinstance(document["control_peers"], list)
            or not isinstance(document["control_bind"], str)):
        raise LifecycleError("core_host_lifecycle_config_invalid")
    paths = ("signing_key_file", "gateway_ca_file", "gateway_client_certificate",
             "gateway_client_private_key", "control_server_certificate",
             "control_server_private_key", "control_client_ca")
    for key in paths:
        value = document[key]
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise LifecycleError("core_host_lifecycle_config_invalid")
        path = Path(value)
        if path.is_symlink() or not path.is_file():
            raise LifecycleError("core_host_lifecycle_key_unavailable")
        if os.name != "nt":
            info = path.stat(follow_symlinks=False)
            private = key in {"signing_key_file", "gateway_client_private_key",
                              "control_server_private_key"}
            if private:
                import grp
                accepted = ((info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)
                            or (info.st_uid == 0
                                and info.st_gid == grp.getgrnam("flarecore").gr_gid
                                and stat.S_IMODE(info.st_mode) == 0o640))
                if not accepted:
                    raise LifecycleError("core_host_lifecycle_key_permissions_invalid")
            elif info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644:
                raise LifecycleError("core_host_lifecycle_key_permissions_invalid")
    try:
        key_data = Path(document["signing_key_file"]).read_bytes()
        if len(key_data) == 32:
            signing_key = Ed25519PrivateKey.from_private_bytes(key_data)
        else:
            signing_key = serialization.load_pem_private_key(key_data, password=None)
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise ValueError("key_type")
        operations = tuple(CoreApprovedHostOperation(**item) for item in document["operations"])
        authority = CoreHostLifecycleLeaseAuthority(
            database_path=database_path, authorization=authorization,
            signing_key=signing_key, key_id=document["key_id"],
            gateway_id=document["gateway_id"], approved_operations=operations)
        dispatcher = DevOpsGatewayHostLifecycleClient(
            endpoint=document["gateway_endpoint"], ca_file=document["gateway_ca_file"],
            certificate=document["gateway_client_certificate"],
            private_key=document["gateway_client_private_key"])
        peers = {}
        for item in document["control_peers"]:
            if (not isinstance(item, dict)
                    or set(item) != {"peer_type", "peer_id", "certificate_sha256"}
                    or not isinstance(item["peer_type"], str)
                    or item["peer_type"] not in {"gateway", "host"}
                    or not isinstance(item["peer_id"], str)
                    or not _ID.fullmatch(item["peer_id"])
                    or not isinstance(item["certificate_sha256"], str)
                    or not _SHA.fullmatch(item["certificate_sha256"])
                    or item["certificate_sha256"] in peers):
                raise ValueError("peer_shape")
            peers[item["certificate_sha256"]] = (item["peer_type"], item["peer_id"])
        control_app = create_host_lifecycle_core_control_app(authority, peers)
    except LifecycleError:
        raise
    except Exception:
        raise LifecycleError("core_host_lifecycle_config_invalid") from None
    register_host_lifecycle_route(app, authority=authority,
        identity_service=identity_service, csrf=csrf, dispatcher_client=dispatcher)
    settings = {
        "api": control_app, "bind": document["control_bind"],
        "port": document["control_port"],
        "certificate": document["control_server_certificate"],
        "private_key": document["control_server_private_key"],
        "client_ca": document["control_client_ca"],
        "peer_fingerprints": tuple(peers),
    }
    # The canonical Core identity/audit store is also the source consumed by
    # the existing Audit Center. Host events are delivered there idempotently.
    authority.audit_sink = getattr(identity_service, "store", None)
    if authority.audit_sink is None:
        raise LifecycleError("core_host_lifecycle_audit_unavailable")
    app.extensions["47flare.host_lifecycle.authority"] = authority
    app.extensions["47flare.host_lifecycle.control"] = settings
    return settings
