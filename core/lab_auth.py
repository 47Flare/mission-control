"""Synthetic OAuth/session endpoints for the isolated Dashboard laboratory.

This module is deliberately not imported by the operational bootstrap. The
installer requires an explicit lab marker and a finite host-supplied fixture
allowlist. It never accepts arbitrary subjects, claims, or credentials.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest, new as hmac_new
from pathlib import Path
from secrets import token_bytes
from time import time
from urllib.parse import urlencode
from urllib.parse import urlsplit
import sqlite3

from flask import abort, current_app, g, jsonify, redirect, request, session, url_for

from .contracts import Identity
from .oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError,
                    VerifiedOAuthIdentity)
from .oauth_lab import SQLiteLabOAuthStateStore
from .oauth_state_sqlite import (FlaskSessionBoundOAuthStateStore,
                                 SQLiteOAuthStateStore)
from .session_lifecycle import HostSessionLifecycle


class LabIdentityService:
    """Resolve the authenticated actor through the existing clients authority."""

    def current_identity(self):
        from .legacy_adapters import LegacySessionIdentity

        expiry = session.get("_lab_auth_expires_at")
        if expiry is not None and (type(expiry) not in (int, float) or expiry <= time()):
            lifecycle = current_app.extensions.get("47flare.core.sessions")
            if lifecycle is not None:
                lifecycle.invalidate()
            return None
        identity = LegacySessionIdentity().current_identity()
        if identity is None:
            return None
        if identity.role == "superadmin":
            return identity if identity.subject_id == "synthetic-admin" else None
        import clients
        if not clients.user_contexts(str(session.get("user_id", ""))):
            current_app.extensions["47flare.core.sessions"].invalidate()
            return None
        identity_id = session.get("identity_id")
        if not identity_id:
            return identity
        with clients.connect() as db:
            row = db.execute(
                "SELECT subject FROM user_identities WHERE id=? AND user_id=? AND provider='google'",
                (identity_id, session.get("user_id")),
            ).fetchone()
        if not row:
            current_app.extensions["47flare.core.sessions"].invalidate()
            return None
        return Identity(row["subject"], identity.account_id, "client")


class LabSessionLifecycle(HostSessionLifecycle):
    """Short-lived signed Flask sessions backed by current client identity rows."""

    def __init__(self, *, max_age_seconds=3600, clock=None):
        if type(max_age_seconds) is not int or not 60 <= max_age_seconds <= 86400:
            raise ValueError("lab session lifetime must be between 60 and 86400 seconds")
        self.max_age_seconds = max_age_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        super().__init__(identity_writer=self._write_identity, renewer=self._renew_identity)

    def _write_identity(self, identity):
        if identity.role == "superadmin" and identity.subject_id == "synthetic-admin":
            session["admin_sub"] = "synthetic-admin"
        elif identity.role == "client":
            import clients
            with clients.connect() as db:
                row = db.execute(
                    "SELECT id,user_id FROM user_identities "
                    "WHERE provider='google' AND subject=?", (identity.subject_id,),
                ).fetchone()
                user = (db.execute("SELECT active FROM users WHERE id=?", (row["user_id"],)).fetchone()
                        if row else None)
            if not row or not user or user["active"] != 1:
                raise ValueError("synthetic identity is not active")
            session["user_id"] = row["user_id"]
            session["identity_id"] = row["id"]
            contexts = clients.user_contexts(row["user_id"])
            if not contexts:
                raise ValueError("synthetic identity has no active account context")
            if len(contexts) == 1:
                selected = contexts[0]
                clients.set_user_context(row["user_id"], selected["context_client_id"],
                                         selected["access_client_id"])
        else:
            raise ValueError("unsupported synthetic identity role")
        session["_lab_auth_expires_at"] = self._clock() + self.max_age_seconds
        session.permanent = True

    def _renew_identity(self):
        expiry = session.get("_lab_auth_expires_at")
        identity = current_app.extensions["47flare.plugin_manager"].services.identity.current_identity()
        if identity is None or type(expiry) not in (int, float) or expiry <= self._clock():
            return False
        session["_lab_auth_expires_at"] = self._clock() + self.max_age_seconds
        return True


class _SyntheticProvider:
    def __init__(self, fixtures):
        self.fixtures = dict(fixtures)
        self._binding_key = token_bytes(32)

    def _proof(self, fixture_id, nonce):
        message = (fixture_id + "\0" + nonce).encode("utf-8")
        return hmac_new(self._binding_key, message, sha256).hexdigest()

    def authorization_url(self, _configuration, state, nonce):
        fixture_id = getattr(g, "synthetic_auth_fixture", None)
        if fixture_id not in self.fixtures:
            raise ValueError("unknown synthetic fixture")
        code = "lab:" + fixture_id + ":" + self._proof(fixture_id, nonce)
        query = urlencode({"state": state, "code": code})
        return "https://synthetic.47flare.invalid/__lab/callback?" + query

    def exchange_and_validate(self, code, configuration, nonce):
        if not isinstance(code, str):
            raise ValueError("invalid synthetic code")
        parts = code.split(":")
        if len(parts) != 3 or parts[0] != "lab":
            raise ValueError("invalid synthetic code")
        fixture_id, proof = parts[1:]
        subject = self.fixtures.get(fixture_id)
        if (not isinstance(subject, str) or not subject
                or not isinstance(nonce, str)
                or not compare_digest(proof, self._proof(fixture_id, nonce))):
            raise ValueError("unknown synthetic code")
        return VerifiedOAuthIdentity(
            issuer=configuration.issuer, subject_id=subject,
            nonce=nonce, email_verified=True,
            audience=(configuration.client_id,),
        )


def install_synthetic_lab_auth(app, *, fixtures, state_store=None, audit=None,
                               sessions=None, identity_service=None):
    """Register finite-fixture HTTP auth routes only in an explicit lab app."""
    if app.config.get("FLAREBO_LAB") != "1" or app.config.get("CORE_LAB_AUTH_ENABLED") is not True:
        raise RuntimeError("synthetic auth requires explicit laboratory configuration")
    if not isinstance(fixtures, dict) or not fixtures or set(fixtures) - {
            "admin", "client", "client-a", "client-b", "delegate", "revoked-delegate"}:
        raise ValueError("synthetic auth fixtures are invalid")
    if "core_lab_oauth_callback" in app.view_functions:
        raise ValueError("synthetic auth routes are already installed")

    manager = app.extensions.get("47flare.plugin_manager")
    if manager is None:
        raise RuntimeError("Core Plugin Manager must be mounted before lab auth")
    if state_store is None:
        state_store = create_synthetic_lab_oauth_state_store(
            app.config["CORE_LAB_ROOT"])
    sessions = sessions or manager.services.sessions
    identity_service = identity_service or manager.services.identity
    audit = audit or manager.services.audit
    provider = _SyntheticProvider(fixtures)
    flow = CoreOAuthFlow(
        configuration=OAuthConfiguration(
            issuer="https://synthetic.47flare.invalid",
            client_id="47flare-lab-fixtures-only",
            redirect_uri="https://synthetic.47flare.invalid/__lab/callback",
        ),
        provider=provider,
        identity_resolver=lambda verified: _resolve_fixture_identity(verified, fixtures),
        state_store=state_store,
        sessions=sessions,
        identity_service=identity_service,
        audit=audit,
    )
    app.extensions["47flare.lab.oauth_flow"] = flow

    @app.get("/__lab/login/<fixture_id>", endpoint="core_lab_oauth_start")
    def lab_oauth_start(fixture_id):
        if fixture_id not in fixtures:
            abort(404)
        g.synthetic_auth_fixture = fixture_id
        try:
            authorization_url = flow.start()
            parsed = urlsplit(authorization_url)
            if (parsed.scheme != "https" or parsed.netloc != "synthetic.47flare.invalid"
                    or parsed.path != "/__lab/callback"):
                raise OAuthFlowError("invalid_authorization_url")
            return redirect(url_for("core_lab_oauth_callback") + "?" + parsed.query,
                            code=303)
        except OAuthFlowError as exc:
            return jsonify(error=exc.code), 503

    @app.get("/__lab/callback", endpoint="core_lab_oauth_callback")
    def lab_oauth_callback():
        try:
            flow.callback(state=request.args.get("state"), code=request.args.get("code"))
        except OAuthFlowError as exc:
            status = 503 if exc.code == "state_store_unavailable" else 400
            return jsonify(error=exc.code), status
        return redirect("/dashboard/", code=303)

    @app.post("/dashboard/logout", endpoint="core_lab_logout")
    def lab_logout():
        if not app.extensions["47flare.csrf"].validate_current_request():
            abort(400)
        if identity_service.current_identity() is None:
            abort(401)
        flow.logout()
        return redirect("/login", code=303)

    @app.post("/auth/session/renew", endpoint="core_lab_session_renew")
    def lab_session_renew():
        if not app.extensions["47flare.csrf"].validate_current_request():
            abort(400)
        if not flow.renew():
            abort(401)
        return jsonify(status="renewed")

    app.extensions["47flare.core.sessions"] = sessions
    return flow


def create_synthetic_lab_oauth_state_store(lab_root):
    """Prepare a disposable Core store only for explicit synthetic lab auth."""
    root = Path(lab_root).resolve()
    if not root.is_dir():
        raise ValueError("synthetic OAuth root must already exist")
    path = root / "core-lab-oauth-state-g50.sqlite"
    store = SQLiteOAuthStateStore(lambda: sqlite3.connect(path, timeout=5))
    store.prepare_schema()
    return FlaskSessionBoundOAuthStateStore(store)


def _resolve_fixture_identity(verified, fixtures):
    if not isinstance(verified, VerifiedOAuthIdentity):
        return None
    if verified.subject_id == "synthetic-admin" and fixtures.get("admin") == "synthetic-admin":
        return Identity("synthetic-admin", None, "superadmin")
    if verified.subject_id not in set(fixtures.values()):
        return None
    import clients
    with clients.connect() as db:
        row = db.execute(
            "SELECT u.id FROM users u JOIN user_identities i ON i.user_id=u.id "
            "WHERE i.subject=? AND u.active=1 AND i.provider='google'",
            (verified.subject_id,),
        ).fetchone()
    if not row or not clients.user_contexts(row["id"]):
        return None
    return Identity(verified.subject_id, None, "client")
