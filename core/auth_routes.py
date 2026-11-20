"""Host-mounted login and OAuth routes over Core's injected auth services.

This factory owns URL and HTTP compatibility only. The host supplies the
provider-neutral ``CoreOAuthFlow`` (including its provider and an operational,
server-side state store with atomic one-time consumption), identity/session
services, CSRF guard and, when client login is enabled, an account-selection
port backed by the host's existing membership authority. This factory never
selects a provider, reads OAuth configuration/secrets, or supplies a state-store
fallback.

The account-selection port methods operate on the current authenticated server
session. Browser-provided account IDs are selectors only; ``select`` must
revalidate membership, delegation and account activity before changing session
context. It must never trust a user ID supplied by the browser.
"""
from __future__ import annotations

import re
from typing import Protocol, Sequence

from flask import (Blueprint, abort, current_app, redirect, render_template,
                   request, session)

from .contracts import Identity
from .oauth import OAuthFlowError


_ADMIN_TARGET = re.compile(r"/dashboard/incidents/[0-9a-f]{32}\Z")
_CLIENT_TARGET = re.compile(r"/dashboard/client/incidents/[0-9a-f]{32}\Z")


class AccountSelectionPort(Protocol):
    """Resolve and change the account context for the current signed-in user."""

    def contexts(self) -> Sequence[dict]: ...
    def current_context(self) -> dict | None: ...
    def select(self, context_client_id: str, access_client_id: str) -> dict: ...


def _admin_target(value):
    return value if isinstance(value, str) and _ADMIN_TARGET.fullmatch(value) else "/dashboard/"


def _client_target(value):
    return (value if isinstance(value, str) and _CLIENT_TARGET.fullmatch(value)
            else "/dashboard/client/")


def _signed_in(identity_service):
    try:
        identity = identity_service.current_identity()
    except Exception:
        identity = None
    return identity if isinstance(identity, Identity) and identity.authenticated is True else None


def _require_csrf(csrf):
    try:
        valid = csrf.validate_current_request()
    except Exception:
        valid = False
    if valid is not True:
        abort(403)


def _clear_pending_login():
    """Discard OAuth routing context without logging out a valid session."""
    for key in ("login_mode", "login_target", "client_target", "context_target"):
        session.pop(key, None)


def create_auth_blueprint(*, oauth_flow, identity_service, sessions, csrf,
                          account_selection: AccountSelectionPort | None = None,
                          include_client_routes=True, login_renderer=None,
                          account_selection_renderer=None):
    """Create routes matching the legacy Dashboard authentication URLs.

    Admin routes are always mounted. Client login/callback/account-selection
    routes are mounted only when ``account_selection`` is supplied. The flow's
    host-owned provider, OAuth configuration and state store are never
    constructed or inferred here. Mount this blueprint in place of the legacy
    handlers for these paths; it is not intended to coexist with them.
    """
    if not all(callable(getattr(oauth_flow, name, None)) for name in
               ("start", "callback", "logout")):
        raise ValueError("a Core OAuth flow is required")
    if getattr(oauth_flow, "identity_service", None) is not identity_service:
        raise ValueError("OAuth flow and routes must share one identity service")
    if getattr(oauth_flow, "sessions", None) is not sessions:
        raise ValueError("OAuth flow and routes must share one session lifecycle")
    if not callable(getattr(identity_service, "current_identity", None)):
        raise ValueError("a Core identity service is required")
    if not callable(getattr(sessions, "invalidate", None)):
        raise ValueError("a Core session lifecycle is required")
    if not callable(getattr(csrf, "token", None)) or not callable(
            getattr(csrf, "validate_current_request", None)):
        raise ValueError("a host CSRF guard is required")
    if type(include_client_routes) is not bool:
        raise ValueError("include_client_routes must be an explicit boolean")
    if include_client_routes and not all(
            callable(getattr(account_selection, name, None))
            for name in ("contexts", "current_context", "select")):
        raise ValueError("client routes require an account-selection port")

    bp = Blueprint("core_auth", __name__)
    render_login = login_renderer or (
        lambda role, target, language: render_template(
            "modular_login.html", role=role, target=target, language=language))
    render_selection = account_selection_renderer or (
        lambda contexts, selected, token: render_template(
            "client_select_account.html", contexts=contexts,
            selected=selected, csrf=token))

    @bp.get("/dashboard/login")
    def admin_login_page():
        role = request.args.get("as", "admin")
        if role not in {"admin", "client"} or (role == "client" and not include_client_routes):
            role = "admin"
        target = (_client_target(request.args.get("next", "")) if role == "client"
                  else _admin_target(request.args.get("next", "")))
        return render_login(role, target,
                            request.accept_languages.best_match(["pt", "en"]) or "pt")

    @bp.get("/dashboard/login/google")
    def admin_login_start():
        role = request.args.get("as", "admin")
        if role not in {"admin", "client"} or (role == "client" and not include_client_routes):
            abort(404)
        target = (_client_target(request.args.get("next", "")) if role == "client"
                  else _admin_target(request.args.get("next", "")))
        _clear_pending_login()
        session.permanent = True
        session["client_target" if role == "client" else "login_target"] = target
        session["login_mode"] = role
        try:
            return redirect(oauth_flow.start())
        except OAuthFlowError:
            _clear_pending_login()
            return "Não foi possível iniciar a autenticação. Tenta novamente.", 503

    if include_client_routes:
        @bp.get("/dashboard/client/login")
        def client_login_page():
            from urllib.parse import urlencode
            values = {"as": "client"}
            if request.args.get("next"):
                values["next"] = _client_target(request.args.get("next", ""))
            return redirect("/dashboard/login?" + urlencode(values), code=303)

        @bp.get("/dashboard/client/login/google")
        def client_login_start():
            from urllib.parse import urlencode
            values = {"as": "client"}
            if request.args.get("next"):
                values["next"] = _client_target(request.args.get("next", ""))
            return redirect("/dashboard/login/google?" + urlencode(values), code=303)

    @bp.get("/auth/google/callback")
    def oauth_callback():
        mode = session.get("login_mode")
        if mode not in (("admin", "client") if include_client_routes else ("admin",)):
            _clear_pending_login()
            return "Autenticação inválida.", 403
        target = (_client_target(session.get("client_target", "/dashboard/client/"))
                  if mode == "client" else
                  _admin_target(session.get("login_target", "/dashboard/")))
        try:
            identity = oauth_flow.callback(state=request.args.get("state"),
                                           code=request.args.get("code"))
            expected_role = "client" if mode == "client" else "superadmin"
            if identity.role != expected_role:
                sessions.invalidate()
                return "Conta não autorizada.", 403
            if mode == "client":
                contexts = account_selection.contexts()
                if not contexts:
                    sessions.invalidate()
                    return "Conta não autorizada.", 403
                if len(contexts) == 1:
                    context = contexts[0]
                    account_selection.select(context["context_client_id"],
                                             context["access_client_id"])
                    return redirect(target, code=303)
                session["context_target"] = target
                return redirect("/dashboard/select-account", code=303)
            return redirect(target, code=303)
        except OAuthFlowError as exc:
            if exc.code == "identity_not_authorized":
                _clear_pending_login()
                return "Conta não autorizada.", 403
            current_app.logger.warning("Authentication callback failed (%s)", exc.code)
            _clear_pending_login()
            return "Não foi possível validar a autenticação. Tenta novamente.", 503
        except Exception as exc:
            current_app.logger.warning("Authentication callback failed (%s)",
                                       type(exc).__name__)
            _clear_pending_login()
            return "Não foi possível validar a autenticação. Tenta novamente.", 503

    if include_client_routes:
        @bp.get("/dashboard/select-account")
        def select_account_page():
            identity = _signed_in(identity_service)
            if identity is None or identity.role != "client":
                return redirect("/dashboard/") if identity and identity.role == "superadmin" else abort(403)
            contexts = account_selection.contexts()
            if not contexts:
                abort(403)
            return render_selection(contexts, account_selection.current_context(), csrf.token())

        @bp.post("/dashboard/select-account")
        def select_account():
            identity = _signed_in(identity_service)
            if identity is None or identity.role != "client":
                abort(403)
            _require_csrf(csrf)
            account_selection.select(request.form.get("context_client_id", ""),
                                     request.form.get("access_client_id", ""))
            target = _client_target(session.pop("context_target", "/dashboard/client/"))
            return redirect(target, code=303)

    @bp.post("/dashboard/logout")
    def logout():
        if _signed_in(identity_service) is None:
            abort(403)
        _require_csrf(csrf)
        oauth_flow.logout()
        return redirect("/", code=303)

    return bp
