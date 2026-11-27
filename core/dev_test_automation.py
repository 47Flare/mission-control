"""Narrow machine API for authorized DEV synthetic identity automation.

The API uses a dedicated bearer credential (never a browser cookie) and the
same AdministrationStore operations used by the Superadmin UI. It cannot
address non-synthetic accounts or identities and never creates sessions.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from functools import wraps
from pathlib import Path

from flask import Blueprint, abort, current_app, jsonify, make_response, request


_FORMAT = "47flare-dev-test-agent-v1"
_AGENT_ID = re.compile(r"[a-z][a-z0-9-]{2,63}\Z")
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_SCOPES = frozenset({"dev_test:identities", "dev_test:accounts", "dev_test:access"})
_CAPABILITY = re.compile(r"[a-z][a-z0-9_-]{0,62}:[a-z][a-z0-9_.-]{0,62}\Z")
_SAFE_ERRORS = frozenset({
    "password_invalid", "email_invalid", "email_required", "email_already_registered",
    "test_account_required", "test_user_not_active", "test_user_not_found",
    "test_user_membership_invalid", "dev_test_users_unavailable", "membership_required",
    "record_not_available", "record_not_found", "service_already_associated",
    "service_catalog_conflict", "package_already_assigned", "capability_invalid",
    "feature_unavailable", "service_state_invalid", "invalid_input",
    "account_name_already_exists",
})


class DevTestAgentCredentialError(RuntimeError):
    pass


def load_credentials(path_value: str | None):
    """Load a private hash-only allowlist; raw bearer secrets are never stored here."""
    if not isinstance(path_value, str) or not path_value.strip():
        raise DevTestAgentCredentialError("credential_file_required")
    path = Path(path_value).expanduser()
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise DevTestAgentCredentialError("credential_file_invalid")
    if path.stat().st_size > 16_384:
        raise DevTestAgentCredentialError("credential_file_invalid")
    if os.name != "nt" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise DevTestAgentCredentialError("credential_file_permissions_invalid")
    if os.name != "nt" and hasattr(os, "geteuid") and path.stat().st_uid != os.geteuid():
        raise DevTestAgentCredentialError("credential_file_owner_invalid")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DevTestAgentCredentialError("credential_file_invalid") from exc
    if (not isinstance(payload, dict) or set(payload) != {"format", "agents"}
            or payload["format"] != _FORMAT or not isinstance(payload["agents"], list)
            or len(payload["agents"]) > 8):
        raise DevTestAgentCredentialError("credential_file_invalid")
    result, seen = [], set()
    for item in payload["agents"]:
        if (not isinstance(item, dict) or set(item) != {
                "id", "token_sha256", "scopes", "service_keys", "capabilities", "package_ids"}
                or not isinstance(item["id"], str) or not _AGENT_ID.fullmatch(item["id"])
                or item["id"] in seen or not isinstance(item["token_sha256"], str)
                or not _DIGEST.fullmatch(item["token_sha256"])
                or not isinstance(item["scopes"], list)
                or any(not isinstance(scope, str) for scope in item["scopes"])
                or not set(item["scopes"]).issubset(_SCOPES)
                or not isinstance(item["service_keys"], list) or len(item["service_keys"]) > 32
                or any(not isinstance(key, str) or not re.fullmatch(
                    r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}", key)
                    for key in item["service_keys"])
                or not isinstance(item["capabilities"], list) or len(item["capabilities"]) > 64
                or any(not isinstance(cap, str) or not _CAPABILITY.fullmatch(cap)
                       or cap.startswith(("admin:", "core:")) for cap in item["capabilities"])
                or not isinstance(item["package_ids"], list) or len(item["package_ids"]) > 64
                or any(not isinstance(package, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", package)
                       for package in item["package_ids"])):
            raise DevTestAgentCredentialError("credential_file_invalid")
        seen.add(item["id"])
        result.append({**item, "scopes": frozenset(item["scopes"]),
                       "service_keys": frozenset(item["service_keys"]),
                       "capabilities": frozenset(item["capabilities"]),
                       "package_ids": frozenset(item["package_ids"])})
    return tuple(result)


def _response(payload, status=200):
    response = make_response(jsonify(payload), status)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def create_blueprint(*, store, credentials_path):
    bp = Blueprint("dev_test_automation", __name__, url_prefix="/internal/dev/test-automation/v1")

    def machine(scope):
        def decorate(handler):
            @wraps(handler)
            def wrapped(*args, **kwargs):
                if not current_app.extensions.get("47flare.dev_test_automation.enabled"):
                    abort(404)
                if request.scheme != "https":
                    abort(400)
                authorization = request.headers.get("Authorization", "")
                supplied = authorization[7:] if authorization.startswith("Bearer ") else ""
                if not supplied or len(supplied) < 32 or len(supplied) > 512:
                    _audit_attempt("denied", scope)
                    abort(401)
                digest = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
                matched = None
                try:
                    credentials = load_credentials(credentials_path)
                except DevTestAgentCredentialError:
                    current_app.logger.error("DEV test automation credential store unavailable")
                    abort(503)
                for candidate in credentials:
                    equal = hmac.compare_digest(digest, candidate["token_sha256"])
                    if equal:
                        matched = candidate
                if matched is None:
                    _audit_attempt("denied", scope)
                    abort(401)
                if scope not in matched["scopes"]:
                    _audit_attempt("forbidden", scope, matched["id"])
                    abort(403)
                if not store.dev_test_users_enabled():
                    _audit_attempt("disabled", scope, matched["id"])
                    abort(404)
                request.dev_test_agent = matched
                _audit_attempt("accepted", scope, matched["id"])
                try:
                    return handler(*args, **kwargs)
                except ValueError:
                    _audit_attempt("rejected", scope, matched["id"])
                    raise
            return wrapped
        return decorate

    def _audit_attempt(result, operation, agent="unknown"):
        # Do not retain request payload, auth header, or caller-supplied IDs.
        try:
            db = store._connect()
            try:
                from .administration import _now
                db.execute("INSERT INTO core_admin_audit(occurred_at,actor_id,event,entity_type,entity_id) "
                           "VALUES(?,?,?,'dev_test_automation',?)",
                           (_now(), "agent:" + agent, "dev_test_automation." + result,
                            operation if operation in _SCOPES else "unknown"))
                db.commit()
            finally:
                db.close()
        except Exception:
            current_app.logger.error("DEV test automation audit unavailable")

    def _json_body(required):
        if request.mimetype != "application/json" or request.content_length is None or request.content_length > 32768:
            abort(400)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != set(required):
            abort(400)
        return body

    def _string_fields(body, fields, limit=512):
        if any(not isinstance(body.get(field), str) or not body[field]
               or len(body[field]) > limit for field in fields):
            abort(400)

    def _account_is_test(account_id):
        db = store._connect()
        try:
            row = db.execute("SELECT status,is_test FROM core_accounts WHERE id=?", (account_id,)).fetchone()
            return bool(row and row["status"] == "active" and row["is_test"] == 1)
        finally:
            db.close()

    def _user_scope(user_id, account_id):
        db = store._connect()
        try:
            row = db.execute("""SELECT u.status,u.role,u.is_test,a.status AS account_status,a.is_test AS account_test,
                    m.role AS membership_role,(SELECT COUNT(*) FROM core_memberships x WHERE x.user_id=u.id) AS memberships
                FROM core_users u JOIN core_memberships m ON m.user_id=u.id AND m.account_id=?
                JOIN core_accounts a ON a.id=m.account_id WHERE u.id=?""", (account_id, user_id)).fetchone()
            return bool(row and row["role"] == "client" and row["status"] == "active"
                        and row["is_test"] == 1 and row["account_status"] == "active"
                        and row["account_test"] == 1 and row["membership_role"] == "member"
                        and row["memberships"] == 1)
        finally:
            db.close()

    @bp.get("/accounts")
    @machine("dev_test:accounts")
    def list_accounts():
        data = store.snapshot()
        accounts = [a for a in data["accounts"] if a.get("is_test") and a["status"] == "active"]
        ids = {a["id"] for a in accounts}
        users = [u for u in data["users"] if u.get("is_test") and u["status"] == "active"]
        memberships = [m for m in data["memberships"] if m["account_id"] in ids and m["user_id"] in {u["id"] for u in users}]
        return _response({"accounts": [{"id": a["id"], "name": a["name"]} for a in accounts],
                          "users": [{"id": u["id"], "display_name": u["display_name"], "email": u["email"],
                                    "status": u["status"]} for u in users],
                          "memberships": [{"user_id": m["user_id"], "account_id": m["account_id"],
                                           "role": m["role"]} for m in memberships]})

    @bp.get("/catalog")
    @machine("dev_test:access")
    def list_test_catalog():
        agent = request.dev_test_agent
        db = store._connect()
        try:
            packages = [dict(row) for row in db.execute(
                "SELECT id,name FROM core_packages WHERE status='active' ORDER BY name COLLATE NOCASE")]
            services = [dict(row) for row in db.execute(
                "SELECT id,service_key,name,plugin_id FROM core_service_catalog "
                "WHERE status='active' ORDER BY service_key")
                if row["service_key"] in agent["service_keys"]]
        finally:
            db.close()
        manager = current_app.extensions.get("47flare.plugin_manager")
        capabilities = set(getattr(manager, "permissions", frozenset()) if manager else ())
        capabilities.update({"servers:view"})
        return _response({"packages": packages, "services": services,
                          "capabilities": sorted(cap for cap in capabilities
                              if cap in agent["capabilities"])})

    @bp.post("/accounts")
    @machine("dev_test:accounts")
    def create_account():
        body = _json_body({"name"})
        _string_fields(body, ("name",), 160)
        account_id = store.create_dev_test_account("agent:" + request.dev_test_agent["id"], body["name"])
        return _response({"account_id": account_id, "synthetic": True}, 201)

    @bp.post("/identities")
    @machine("dev_test:identities")
    def create_identity():
        body = _json_body({"account_id", "display_name", "email", "password"})
        _string_fields(body, ("account_id", "display_name", "email"), 254)
        if not isinstance(body["password"], str) or len(body["password"]) > 1024:
            abort(400)
        if not _account_is_test(body["account_id"]):
            abort(404)
        user_id = store.provision_dev_test_user("agent:" + request.dev_test_agent["id"],
            account_id=body["account_id"], display_name=body["display_name"],
            email=body["email"], password=body["password"])
        # The standard DEV reset clears forced rotation while retaining the
        # ordinary password hash and auth flow; no session is created here.
        store.reset_dev_test_user_password("agent:" + request.dev_test_agent["id"],
                                           user_id, body["password"])
        return _response({"user_id": user_id, "synthetic": True}, 201)

    @bp.post("/identities/password-reset")
    @machine("dev_test:identities")
    def reset_password():
        body = _json_body({"user_id", "password"})
        _string_fields(body, ("user_id",), 64)
        if not isinstance(body["password"], str) or len(body["password"]) > 1024:
            abort(400)
        db = store._connect()
        try:
            row = db.execute("SELECT is_test,status,role FROM core_users WHERE id=?", (body["user_id"],)).fetchone()
            membership_count = db.execute("SELECT COUNT(*) FROM core_memberships WHERE user_id=?", (body["user_id"],)).fetchone()[0]
            test_account = db.execute("""SELECT COUNT(*) FROM core_memberships m JOIN core_accounts a
                ON a.id=m.account_id WHERE m.user_id=? AND a.is_test=1 AND a.status='active'""", (body["user_id"],)).fetchone()[0]
        finally:
            db.close()
        if not row or row["role"] != "client" or row["is_test"] != 1 or row["status"] != "active" or membership_count != 1 or test_account != 1:
            abort(404)
        store.reset_dev_test_user_password("agent:" + request.dev_test_agent["id"], body["user_id"], body["password"])
        return _response({"reset": True})

    @bp.post("/identities/disable")
    @machine("dev_test:identities")
    def disable_identity():
        body = _json_body({"user_id"})
        _string_fields(body, ("user_id",), 64)
        db = store._connect()
        try:
            row = db.execute("SELECT is_test,role FROM core_users WHERE id=?", (body["user_id"],)).fetchone()
        finally:
            db.close()
        if not row or row["is_test"] != 1 or row["role"] != "client":
            abort(404)
        store.disable_dev_test_user("agent:" + request.dev_test_agent["id"], body["user_id"])
        return _response({"disabled": True})

    @bp.post("/access/grants")
    @machine("dev_test:access")
    def mutate_grant():
        body = _json_body({"action", "user_id", "account_id", "capability", "resource_id"})
        _string_fields(body, ("action", "user_id", "account_id", "capability", "resource_id"), 128)
        if body["action"] not in {"grant", "revoke"} or not _user_scope(body["user_id"], body["account_id"]):
            abort(404)
        manager = current_app.extensions.get("47flare.plugin_manager")
        allowed = set(getattr(manager, "permissions", frozenset()) if manager else ())
        allowed.add("servers:view")  # Core capability handled by the normal authorizer.
        if body["capability"] not in allowed or body["capability"] not in request.dev_test_agent["capabilities"]:
            return _response({"error": "capability_unavailable"}, 422)
        store.mutate("agent:" + request.dev_test_agent["id"],
            "permission_grant" if body["action"] == "grant" else "permission_revoke",
            {"user_id": body["user_id"], "account_id": body["account_id"],
             "capability": body["capability"], "resource_id": body["resource_id"]})
        return _response({"action": body["action"], "granted": body["action"] == "grant"})

    @bp.post("/access/packages")
    @machine("dev_test:access")
    def assign_package():
        body = _json_body({"account_id", "package_id"})
        _string_fields(body, ("account_id", "package_id"), 64)
        if (not _account_is_test(body["account_id"])
                or ("*" not in request.dev_test_agent["package_ids"]
                    and body["package_id"] not in request.dev_test_agent["package_ids"])):
            abort(404)
        assignment = store.assign_package("agent:" + request.dev_test_agent["id"],
            body["account_id"], body["package_id"], require_test_account=True)
        return _response({"assignment_id": assignment})

    @bp.post("/access/services")
    @machine("dev_test:access")
    def associate_service():
        body = _json_body({"account_id", "service_key", "reference"})
        _string_fields(body, ("account_id", "service_key"), 128)
        if not isinstance(body["reference"], str) or len(body["reference"]) > 254:
            abort(400)
        agent = request.dev_test_agent
        if not _account_is_test(body["account_id"]) or body["service_key"] not in agent["service_keys"]:
            abort(404)
        db = store._connect()
        try:
            service = db.execute("SELECT id FROM core_service_catalog WHERE service_key=? AND status='active'",
                                 (body["service_key"],)).fetchone()
        finally:
            db.close()
        if not service:
            abort(404)
        association_id = store.associate_catalog_service("agent:" + agent["id"], body["account_id"],
            service["id"], reference=body["reference"], require_test_account=True)
        store.update_account_service("agent:" + agent["id"], association_id,
                                     {"status": "active", "reference": body["reference"]})
        return _response({"association_id": association_id, "status": "active"}, 201)

    @bp.post("/access/services/revoke")
    @machine("dev_test:access")
    def revoke_service():
        body = _json_body({"account_id", "association_id"})
        _string_fields(body, ("account_id", "association_id"), 64)
        if not _account_is_test(body["account_id"]):
            abort(404)
        db = store._connect()
        try:
            row = db.execute("SELECT account_id FROM core_account_services WHERE id=?",
                             (body["association_id"],)).fetchone()
        finally:
            db.close()
        if not row or row["account_id"] != body["account_id"]:
            abort(404)
        store.remove_account_service("agent:" + request.dev_test_agent["id"],
                                     body["association_id"], require_test_account=True)
        return _response({"revoked": True})

    @bp.post("/access/packages/revoke")
    @machine("dev_test:access")
    def revoke_package():
        body = _json_body({"account_id", "assignment_id"})
        _string_fields(body, ("account_id", "assignment_id"), 64)
        if not _account_is_test(body["account_id"]):
            abort(404)
        db = store._connect()
        try:
            row = db.execute("SELECT account_id FROM core_account_packages WHERE id=?",
                             (body["assignment_id"],)).fetchone()
        finally:
            db.close()
        if not row or row["account_id"] != body["account_id"]:
            abort(404)
        store.update_package_assignment_status("agent:" + request.dev_test_agent["id"],
            body["assignment_id"], "ended", require_test_account=True)
        return _response({"revoked": True})

    @bp.errorhandler(400)
    @bp.errorhandler(401)
    @bp.errorhandler(403)
    @bp.errorhandler(404)
    def controlled_error(error):
        return _response({"error": {400: "request_invalid", 401: "machine_auth_required",
            403: "machine_scope_denied", 404: "resource_unavailable"}[error.code]}, error.code)

    @bp.errorhandler(503)
    def unavailable_error(_error):
        return _response({"error": "automation_unavailable"}, 503)

    @bp.errorhandler(ValueError)
    def safe_value_error(error):
        code = str(error)
        return _response({"error": code if code in _SAFE_ERRORS else "request_rejected"}, 422)

    return bp
