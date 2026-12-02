"""Optional, explicitly configured Google OIDC support for standalone Core.

The Core never associates a user by email during login. Google ``sub`` is
resolved only through a user-confirmed authentication-method link.
"""
from __future__ import annotations

import json
import sqlite3
import hashlib
from hmac import compare_digest
from urllib.parse import parse_qs, quote, urlsplit
from pathlib import Path

from flask import Blueprint, abort, current_app, redirect, request, session

from .contracts import Identity
from .oauth import CoreOAuthFlow, OAuthConfiguration, OAuthFlowError
from .oauth_state_sqlite import FlaskSessionBoundOAuthStateStore, SQLiteOAuthStateStore


GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_CALLBACK = "https://mc.47flare.com/auth/google/callback"
AUTHLIB_GOOGLE_STATE_PREFIX = "_state_core_google_"
# urllib3 tries resolved addresses in order. With the DEV CT's unreachable
# IPv6 route, Google endpoints can return many AAAA records before IPv4; a
# short connect timeout keeps that retry sequence below the Gunicorn worker
# timeout while leaving a separate bounded response-read window.
GOOGLE_HTTP_TIMEOUT = (0.5, 4.0)


def _clear_pending_google_authorizations():
    """Bound the browser session to one fresh Google transaction at a time."""
    for key in tuple(session):
        if isinstance(key, str) and key.startswith(AUTHLIB_GOOGLE_STATE_PREFIX):
            session.pop(key, None)


def _load_config(root):
    path = Path(root) / "google-oauth.json"
    if not path.exists():
        return None
    from .standalone import _check_private_path
    _check_private_path(path)
    try:
        values = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("standalone_google_configuration_invalid") from exc
    if (not isinstance(values, dict) or set(values) != {"client_id", "client_secret", "redirect_uri"}
            or not isinstance(values["client_id"], str) or not values["client_id"].strip()
            or not isinstance(values["client_secret"], str) or len(values["client_secret"]) < 16
            or values["redirect_uri"] != GOOGLE_CALLBACK):
        raise RuntimeError("standalone_google_configuration_invalid")
    return values


def register_standalone_google(app, *, root, database_path, store, services,
                               client_access, csrf, auth_store):
    config = _load_config(root)
    if config is None:
        return False
    try:
        from authlib.integrations.flask_client import OAuth
        from .authlib_google import AuthlibGoogleProvider
    except ImportError as exc:
        raise RuntimeError("standalone_google_authlib_unavailable") from exc
    oauth = OAuth(app)
    remote = oauth.register(
        name="core_google",
        client_id=config["client_id"],
        client_secret=config["client_secret"],
        server_metadata_url=GOOGLE_ISSUER + "/.well-known/openid-configuration",
        # Authlib otherwise performs synchronous discovery/token HTTP requests
        # without a timeout. A stalled connect can exceed Gunicorn's worker
        # timeout and turn a recoverable provider failure into HTTP 500.
        client_kwargs={"scope": "openid email profile",
                       "default_timeout": GOOGLE_HTTP_TIMEOUT},
    )
    backend = SQLiteOAuthStateStore(
        lambda: sqlite3.connect(database_path, timeout=5, isolation_level=None))
    state_store = FlaskSessionBoundOAuthStateStore(backend)

    def resolver(provider_identity):
        resolved = store.resolve_google_subject(provider_identity.subject_id)
        if not resolved:
            return None
        return Identity(resolved["user_id"], None, resolved["role"], True)

    flow = CoreOAuthFlow(
        configuration=OAuthConfiguration(GOOGLE_ISSUER, config["client_id"], GOOGLE_CALLBACK),
        provider=AuthlibGoogleProvider(remote), identity_resolver=resolver,
        state_store=state_store, sessions=services.sessions,
        identity_service=services.identity, audit=services.audit)
    bp = Blueprint("standalone_google_auth", __name__)

    @bp.get("/dashboard/login/google")
    def login_start():
        # The account linked to the verified provider subject determines the
        # role. Never store or trust a browser-selected role for login.
        _clear_pending_google_authorizations()
        session.pop("standalone_google_invite_hash", None)
        session.pop("standalone_google_login_role", None)
        session.pop("standalone_google_admin_link_actor_id", None)
        session.pop("standalone_google_admin_link_account_id", None)
        session.pop("standalone_google_admin_link_user_id", None)
        try:
            return redirect(flow.start())
        except OAuthFlowError as exc:
            current_app.logger.warning(
                "Google login start failed (%s; provider_type=%s; provider_code=%s)",
                exc.code, exc.diagnostic_type or "unspecified",
                exc.diagnostic_provider_code or "unspecified")
            return "Não foi possível iniciar a autenticação Google.", 503

    @bp.get("/dashboard/client/login/google")
    def client_login_start():
        return redirect("/dashboard/login/google", code=303)

    @bp.post("/dashboard/activate/google")
    def google_invite_start():
        if csrf.validate_current_request() is not True:
            abort(400)
        token = request.form.get("token", "")
        if not isinstance(token, str) or not 1 <= len(token) <= 256:
            abort(400)
        try:
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        except UnicodeError:
            abort(400)
        _clear_pending_google_authorizations()
        session.pop("standalone_google_link_user_id", None)
        session.pop("standalone_google_link_role", None)
        session.pop("standalone_google_admin_link_actor_id", None)
        session.pop("standalone_google_admin_link_account_id", None)
        session.pop("standalone_google_admin_link_user_id", None)
        try:
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            session["standalone_google_invite_hash"] = {
                "state_hash": hashlib.sha256(state.encode("utf-8")).hexdigest(),
                "invite_hash": digest,
            }
            return redirect(url)
        except OAuthFlowError:
            session.pop("standalone_google_invite_hash", None)
            return "Não foi possível iniciar a autenticação Google.", 503

    @bp.post("/dashboard/account/google/link")
    def google_link_start():
        identity = services.identity.current_identity()
        if not isinstance(identity, Identity) or identity.authenticated is not True:
            abort(401)
        if identity.role not in {"superadmin", "client"}:
            abort(403)
        if csrf.validate_current_request() is not True:
            abort(400)
        if identity.role == "superadmin" and not auth_store.verify_reauthentication(
                identity.subject_id, request.form.get("current_password", "")):
            abort(403)
        # Store only the canonical internal User ID and role in this session.
        session.pop("standalone_google_admin_link_actor_id", None)
        session.pop("standalone_google_admin_link_account_id", None)
        session.pop("standalone_google_admin_link_user_id", None)
        session["standalone_google_link_user_id"] = identity.subject_id
        session["standalone_google_link_role"] = identity.role
        session.pop("standalone_google_invite_hash", None)
        _clear_pending_google_authorizations()
        try:
            response = redirect(flow.start())
            session_binding_present = isinstance(
                session.get(getattr(state_store, "SESSION_BINDING_KEY", "")), str)
            current_app.logger.info(
                "Google link start prepared (link_context_present=%s; session_binding_present=%s; session_modified=%s)",
                bool(session.get("standalone_google_link_user_id")
                     and session.get("standalone_google_link_role") == identity.role),
                session_binding_present,
                bool(getattr(session, "modified", False)),
            )
            return response
        except OAuthFlowError:
            session.pop("standalone_google_link_user_id", None)
            session.pop("standalone_google_link_role", None)
            return "Não foi possível iniciar a associação Google.", 503

    @bp.post("/dashboard/admin/core/accounts/google/link")
    def admin_google_link_start():
        identity = services.identity.current_identity()
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.role != "superadmin"):
            abort(403)
        if csrf.validate_current_request() is not True:
            abort(400)
        account_id = request.form.get("account_id", "")
        user_id = request.form.get("user_id", "")
        account_path = ("/dashboard/admin/core/accounts/" + quote(account_id, safe="")
                        + "/infrastructure")
        contacts = store.account_access_contacts(account_id) if account_id else ()
        target = next((row for row in contacts if row["id"] == user_id), None)
        if (target is None or target.get("user_status") != "active"
                or target.get("membership_status") != "active"
                or not isinstance(target.get("email"), str) or not target["email"]):
            abort(404)
        if "google" in (target.get("authentication_methods") or "").split(","):
            return redirect(account_path + "?error=google_identity_already_linked#client-access",
                            code=303)
        if not auth_store.verify_reauthentication(
                identity.subject_id, request.form.get("current_password", "")):
            return redirect(account_path + "?error=reauth_failed#client-access", code=303)

        session.pop("standalone_google_link_user_id", None)
        session.pop("standalone_google_link_role", None)
        session.pop("standalone_google_invite_hash", None)
        session["standalone_google_admin_link_actor_id"] = identity.subject_id
        session["standalone_google_admin_link_account_id"] = account_id
        session["standalone_google_admin_link_user_id"] = user_id
        _clear_pending_google_authorizations()
        try:
            response = redirect(flow.start())
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response
        except OAuthFlowError:
            session.pop("standalone_google_admin_link_actor_id", None)
            session.pop("standalone_google_admin_link_account_id", None)
            session.pop("standalone_google_admin_link_user_id", None)
            return "Não foi possível iniciar a associação Google.", 503

    @bp.get("/auth/google/callback")
    def google_callback():
        external_oauth_return = session.pop("external_oauth_return", None)
        if (not isinstance(external_oauth_return, str)
                or not external_oauth_return.startswith("/oauth/authorize?")
                or external_oauth_return.startswith("//")):
            external_oauth_return = None
        session_binding_present = isinstance(
            session.get(getattr(state_store, "SESSION_BINDING_KEY", "")), str)
        link_context_present = bool(
            isinstance(session.get("standalone_google_link_user_id"), str)
            and session.get("standalone_google_link_role") in {"superadmin", "client"}) or bool(
            isinstance(session.get("standalone_google_admin_link_actor_id"), str)
            and isinstance(session.get("standalone_google_admin_link_account_id"), str)
            and isinstance(session.get("standalone_google_admin_link_user_id"), str))
        admin_session_present = bool(
            isinstance(session.get("standalone_admin_id"), str)
            and type(session.get("standalone_session_version")) is int)
        legacy_binding_count = (sum(
            1 for key in session if isinstance(key, str)
            and key.startswith(getattr(state_store, "LEGACY_KEY_PREFIX", "\0"))))
        link_user_id = session.pop("standalone_google_link_user_id", None)
        link_role = session.pop("standalone_google_link_role", None)
        admin_link_actor_id = session.pop("standalone_google_admin_link_actor_id", None)
        admin_link_account_id = session.pop("standalone_google_admin_link_account_id", None)
        admin_link_user_id = session.pop("standalone_google_admin_link_user_id", None)
        session.pop("standalone_google_login_role", None)
        try:
            verified = flow.verify_callback(state=request.args.get("state"),
                                            code=request.args.get("code"))
            pending_invite = session.get("standalone_google_invite_hash")
            invite_hash = None
            if isinstance(pending_invite, dict):
                callback_state = request.args.get("state", "")
                state_hash = hashlib.sha256(callback_state.encode("utf-8")).hexdigest()
                expected = pending_invite.get("state_hash")
                if isinstance(expected, str) and compare_digest(expected, state_hash):
                    invite_hash = pending_invite.get("invite_hash")
                    session.pop("standalone_google_invite_hash", None)
            if isinstance(link_user_id, str):
                current = services.identity.current_identity()
                if (not isinstance(current, Identity) or current.authenticated is not True
                        or current.subject_id != link_user_id or current.role != link_role):
                    abort(401)
                try:
                    store.link_google_identity(current.subject_id,
                                               verified.subject_id, verified.email or "")
                except ValueError:
                    abort(403)
                auth_store.emit("auth.google_linked", {
                    "actor_hash": current.subject_id, "result": "linked"})
                return redirect("/dashboard/admin/core/superadmins?google=linked"
                                if current.role == "superadmin" else
                                "/dashboard/client/?google=linked", code=303)
            if isinstance(admin_link_actor_id, str):
                if isinstance(link_user_id, str):
                    abort(400)
                current = services.identity.current_identity()
                if (not isinstance(current, Identity) or current.authenticated is not True
                        or current.role != "superadmin"
                        or current.subject_id != admin_link_actor_id
                        or not isinstance(admin_link_account_id, str)
                        or not isinstance(admin_link_user_id, str)
                        or verified.email_verified is not True):
                    abort(401)
                try:
                    store.link_google_identity_for_account(
                        current.subject_id, admin_link_account_id, admin_link_user_id,
                        verified.subject_id, verified.email or "")
                except ValueError as exc:
                    code = str(exc)
                    if code not in {"google_email_must_match_authenticated_user",
                                    "google_identity_already_linked", "membership_required"}:
                        code = "google_link_unavailable"
                    target_path = ("/dashboard/admin/core/accounts/"
                                   + quote(admin_link_account_id, safe="")
                                   + "/infrastructure?error=" + quote(code, safe="")
                                   + "#client-access")
                    return redirect(target_path, code=303)
                auth_store.emit("auth.google_linked", {
                    "actor_hash": current.subject_id, "result": "linked"})
                target_path = ("/dashboard/admin/core/accounts/"
                               + quote(admin_link_account_id, safe="")
                               + "/infrastructure?success=google_linked#client-access")
                return redirect(target_path, code=303)
            if invite_hash is not None:
                user_id = store.activate_client_google(invite_hash, verified.subject_id,
                                                       verified.email or "")
                if user_id is None:
                    return "O convite não está disponível para esta conta Google.", 403
            resolved = store.resolve_or_link_verified_google(verified.subject_id,
                                                              verified.email or "")
            if not resolved or resolved["role"] not in {"superadmin", "client"}:
                auth_store.emit("auth.google_login", {"actor_hash": "anonymous", "result": "denied"})
                return "Conta Google não associada a um utilizador ativo.", 403
            identity = Identity(resolved["user_id"], None, resolved["role"], True)
            if identity.role == "superadmin":
                services.sessions.establish(identity)
                gateway_host = current_app.extensions.get("47flare.application_gateway.host")
                if gateway_host is not None:
                    gateway_host.activate_binding(
                        session_binding=session.get("standalone_gateway_binding"),
                        subject_id=identity.subject_id, role=identity.role,
                        session_version=session.get("standalone_session_version"))
                if external_oauth_return:
                    session["external_oauth_return"] = external_oauth_return
                    return redirect(external_oauth_return, code=303)
                session["standalone_google_back_prompt"] = True
            elif not client_access.establish_google_identity(identity.subject_id):
                return "Conta Google não autorizada.", 403
            auth_store.emit("auth.google_login", {"actor_hash": identity.subject_id,
                                                   "result": "authenticated"})
            if identity.role == "superadmin":
                return redirect("/dashboard/", code=303)
            contexts = client_access.contexts()
            if not contexts:
                services.sessions.invalidate()
                abort(403)
            if external_oauth_return:
                session["external_oauth_return"] = external_oauth_return
                return redirect(external_oauth_return, code=303)
            session["standalone_google_back_prompt"] = True
            if len(contexts) == 1:
                client_access.select(contexts[0]["account_id"])
                return redirect("/dashboard/client/", code=303)
            return redirect("/dashboard/select-account", code=303)
        except OAuthFlowError as exc:
            if exc.code == "invalid_state":
                cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "session")
                current_app.logger.warning(
                    "Google callback rejected (invalid_state; state_failure=%s; session_cookie_present=%s; admin_session_present=%s; link_context_present=%s; session_binding_present=%s; legacy_binding_count=%d)",
                    exc.diagnostic_reason or "unspecified",
                    bool(request.cookies.get(cookie_name)),
                    admin_session_present,
                    link_context_present,
                    session_binding_present,
                    legacy_binding_count)
            elif exc.diagnostic_type:
                current_app.logger.warning(
                    "Google callback rejected (%s; provider_type=%s; provider_code=%s)",
                    exc.code, exc.diagnostic_type,
                    exc.diagnostic_provider_code or "unspecified")
            else:
                current_app.logger.warning("Google callback rejected (%s)", exc.code)
            status = 503 if exc.code == "provider_error" else 403
            return "Não foi possível validar a autenticação Google.", status

    app.register_blueprint(bp)
    app.extensions["47flare.identity.google_oidc"] = flow
    return True
