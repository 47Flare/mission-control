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
    for key in ("login_mode", "login_target", "client_target", "context_target",
                "login_admin_target", "login_client_target"):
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
    if account_selection_renderer is None:
        def render_selection(contexts, selected, token):
            label_reader = getattr(account_selection, "identity_label", None)
            user_label = label_reader() if callable(label_reader) else None
            return render_template(
                "client_select_account.html", contexts=contexts,
                selected=selected, csrf=token, user_label=user_label)
    else:
        render_selection = account_selection_renderer

    @bp.get("/dashboard/login")
    def admin_login_page():
        target = request.args.get("next", "")
        return render_login("account", target,
                            request.accept_languages.best_match(["pt", "en"]) or "pt")

    @bp.get("/dashboard/login/google")
    def admin_login_start():
        _clear_pending_login()
        session.permanent = True
        requested_target = request.args.get("next", "")
        session["login_admin_target"] = _admin_target(requested_target)
        session["login_client_target"] = _client_target(requested_target)
        try:
            return redirect(oauth_flow.start())
        except OAuthFlowError:
            _clear_pending_login()
            return "Não foi possível iniciar a autenticação. Tenta novamente.", 503

    if include_client_routes:
        @bp.get("/dashboard/client/login")
        def client_login_page():
            return redirect("/dashboard/login", code=303)

        @bp.get("/dashboard/client/login/google")
        def client_login_start():
            from urllib.parse import urlencode
            next_url = request.args.get("next", "")
            query = urlencode({"next": next_url}) if next_url else ""
            return redirect("/dashboard/login/google" + ("?" + query if query else ""), code=303)

    @bp.get("/auth/google/callback")
    def oauth_callback():
        admin_target = _admin_target(
            session.pop("login_admin_target", "/dashboard/"))
        client_target = _client_target(
            session.pop("login_client_target", "/dashboard/client/"))
        try:
            identity = oauth_flow.callback(state=request.args.get("state"),
                                           code=request.args.get("code"))
            if (not isinstance(identity, Identity) or identity.authenticated is not True
                    or identity.role not in (("superadmin", "client")
                                             if include_client_routes else ("superadmin",))):
                sessions.invalidate()
                return "Conta não autorizada.", 403
            current = _signed_in(identity_service)
            if (current is None or current.subject_id != identity.subject_id
                    or current.role != identity.role):
                sessions.invalidate()
                return "Conta não autorizada.", 403
            if identity.role == "client":
                target = client_target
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
            return redirect(admin_target, code=303)
        except OAuthFlowError as exc:
            if exc.code in {"identity_not_authorized", "invalid_state", "invalid_code"}:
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
