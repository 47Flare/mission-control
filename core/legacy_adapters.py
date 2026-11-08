"""Compatibility adapters for incremental migration from the legacy Dashboard.

These adapters delegate identity and permissions to the existing ``clients``
and ``support`` modules. They do not create a second identity or policy store.
The audit sink in this module is explicitly laboratory-only.
"""
from __future__ import annotations

import logging
import secrets

from flask import current_app, session
from werkzeug.exceptions import HTTPException

from .contracts import (CORE_API_VERSION, AuthorizationDecision, AuthorizationRequest,
                       ClientContext, HostingContext, Identity, PluginManifest)
from .plugins import PluginSource


class LegacySessionIdentity:
    """Resolve identity from the signed legacy session and existing clients service."""

    def current_identity(self):
        if session.get("admin_sub"):
            return Identity(str(session["admin_sub"]), None, "superadmin")
        if not (session.get("user_id") or session.get("client_id")):
            return None
        try:
            import clients
            user = clients.current_user()
            context = clients.current_account_context(required=False)
            if not user:
                return None
            if not context:
                # Keep the authenticated actor distinguishable from an absent
                # session; authorization then denies the missing/revoked scope.
                return Identity(str(user["id"]), None, "client")
            return Identity(str(user["id"]), str(context["client"]["id"]), "client")
        except HTTPException:
            return None


class LegacySessionLifecycle:
    """Transitional adapter for explicit session transitions in the host.

    It does not authenticate users, alter expiry policy, or implement OAuth.
    The caller invokes ``rotate_csrf`` after a successful identity/privilege
    transition and ``invalidate`` on logout or revocation.
    """

    def __init__(self, *, identity_writer=None, renewer=None):
        # These are host-owned callbacks. No new session format is inferred.
        self._identity_writer = identity_writer
        self._renewer = renewer

    def establish(self, identity):
        if not callable(self._identity_writer):
            raise RuntimeError("legacy identity establishment remains owned by auth.py")
        self._identity_writer(identity)
        self.rotate_csrf()

    def renew(self):
        if not callable(self._renewer):
            raise RuntimeError("legacy session renewal remains owned by auth.py")
        renewed = self._renewer()
        if renewed is True:
            self.rotate_csrf()
        return renewed is True

    def expire(self):
        self.invalidate()

    def rotate_csrf(self):
        protector = current_app.extensions.get("47flare.csrf")
        rotate = getattr(protector, "rotate", None)
        if callable(rotate):
            return rotate()
        value = secrets.token_urlsafe(32)
        session["csrf"] = value
        return value

    def invalidate(self):
        session.clear()
        self.rotate_csrf()


class LegacyCSRFGuard:
    """Expose the host's existing CSRF decision to the Core route guard."""

    def token(self):
        value = session.get("csrf")
        if not isinstance(value, str) or not value:
            value = secrets.token_urlsafe(32)
            session["csrf"] = value
        return value

    def rotate(self):
        value = secrets.token_urlsafe(32)
        session["csrf"] = value
        return value

    def validate_current_request(self):
        # Reuse the canonical legacy host check, including its status semantics.
        import clients
        clients.csrf_required()
        return True


class LegacyAuthorization:
    """Delegate authorization decisions to current Dashboard domain policies."""

    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        if not request.identity.authenticated:
            return AuthorizationDecision(False, "identity_not_authenticated")
        if request.identity.role == "superadmin":
            return AuthorizationDecision(True)
        try:
            module, operation = request.permission.split(":", 1)
            if module == "admin":
                return AuthorizationDecision(False, "superadmin_required")
            if module == "account":
                import clients
                clients.current_user()
                # The destination is still resolved and membership-checked by
                # the existing select-account handler. Core only gates the
                # authenticated actor, never trusts a submitted account ID.
                return AuthorizationDecision(True)
            if module == "support":
                import clients
                import support
                context = clients.current_account_context(required=False)
                return AuthorizationDecision(
                    bool(context and support.context_permission(context, operation)))
            if module in {"hosting", "files", "php", "resources", "domains",
                          "servers", "databases", "email", "monitoring"}:
                import clients
                clients.require_client_module(module, operation)
                return AuthorizationDecision(True)
        except HTTPException:
            return AuthorizationDecision(False, "legacy_permission_denied")
        except Exception:
            return AuthorizationDecision(False, "legacy_authorization_unavailable")
        return AuthorizationDecision(False, "permission_not_mapped")


class LegacyAudit:
    """Laboratory-only log adapter; not a durable production audit implementation."""

    def emit(self, event, fields):
        logging.getLogger("47flare.core.lab").info(
            "core_event=%s fields=%s", event, sorted(fields.keys()))


class LegacyActivityReadService:
    """Transitional host-side reader for the legacy audit tables.

    The Activity package consumes only ``read_page`` through its scoped Core
    port. This adapter owns the current SQLite schema and can be replaced when
    audit storage moves behind a stable host repository.
    """

    def read_page(self, kind, page, page_size):
        if kind not in {"all", "hosting", "server", "permission"}:
            raise ValueError("invalid_activity_kind")
        if (type(page) is not int or page < 1 or type(page_size) is not int
                or not 1 <= page_size <= 100):
            raise ValueError("invalid_activity_page")
        import clients

        sql = """SELECT * FROM (
          SELECT a.id AS event_id,a.created_at,a.actor,a.action,'hosting' AS kind,
                 a.hosting_id AS object_id,COALESCE(old.name,'') AS previous_name,
                 COALESCE(new.name,'') AS new_name,'' AS detail
          FROM hosting_audit a LEFT JOIN clients old ON old.id=a.previous_client_id
          LEFT JOIN clients new ON new.id=a.client_id
          UNION ALL
          SELECT a.id AS event_id,a.created_at,a.actor,a.action,'server' AS kind,
                 a.server_id AS object_id,'' AS previous_name,
                 COALESCE(s.name,'') AS new_name,a.detail AS detail
          FROM server_audit a LEFT JOIN servers s ON s.id=a.server_id
          UNION ALL
          SELECT a.id AS event_id,a.created_at,a.actor,'permission_change' AS action,
                 'permission' AS kind,a.client_id AS object_id,'' AS previous_name,
                 COALESCE(c.name,'') AS new_name,
                 a.module || ': ' || a.old_view || '/' || a.old_manage || ' → ' ||
                 a.new_view || '/' || a.new_manage AS detail
          FROM client_permission_audit a LEFT JOIN clients c ON c.id=a.client_id
          UNION ALL
          SELECT a.id AS event_id,a.created_at,a.actor,a.action,'permission' AS kind,
                 a.client_id AS object_id,'' AS previous_name,
                 COALESCE(c.name,'') AS new_name,
                 CASE WHEN a.action='delegation_changed' THEN
                   'Delegação para ' || COALESCE(related.name,'') || ' · ' ||
                   COALESCE(a.module,'') || ': ' || COALESCE(a.old_view,0) || '/' ||
                   COALESCE(a.old_manage,0) || ' → ' || COALESCE(a.new_view,0) || '/' ||
                   COALESCE(a.new_manage,0)
                 WHEN a.action='permission_changed' THEN
                   COALESCE(identity.email,invite.email,'') || ' · ' ||
                   COALESCE(a.module,'') || ': ' || COALESCE(a.old_view,0) || '/' ||
                   COALESCE(a.old_manage,0) || ' → ' || COALESCE(a.new_view,0) || '/' ||
                   COALESCE(a.new_manage,0)
                 ELSE COALESCE(identity.email,invite.email,'') END AS detail
          FROM user_access_audit a LEFT JOIN clients c ON c.id=a.client_id
          LEFT JOIN clients related ON related.id=a.related_client_id
          LEFT JOIN user_identities identity ON identity.user_id=a.user_id
          LEFT JOIN user_email_invites invite ON invite.user_id=a.user_id
        )"""
        where = "" if kind == "all" else " WHERE kind=?"
        args = () if kind == "all" else (kind,)
        with clients.connect() as db:
            total = db.execute("SELECT COUNT(*) FROM (" + sql + ")" + where,
                               args).fetchone()[0]
            rows = db.execute(
                sql + where + " ORDER BY created_at DESC,kind,event_id DESC LIMIT ? OFFSET ?",
                args + (page_size, (page - 1) * page_size),
            ).fetchall()
        return [dict(row) for row in rows], total


def legacy_client_context():
    """Resolve the selected account through existing membership/delegation rules."""
    if session.get("admin_sub") or not (session.get("user_id") or session.get("client_id")):
        return None
    try:
        import clients
        current = clients.current_account_context(required=False)
        if not current:
            return None
        return ClientContext(
            owner_account_id=str(current["client"]["id"]),
            access_account_id=str(current["access_client_id"]),
            delegated=bool(current.get("delegated")),
        )
    except HTTPException:
        return None


def legacy_hosting_context(hosting_id):
    """Resolve hosting ownership from the current local Dashboard catalog."""
    import clients
    with clients.connect() as db:
        row = db.execute(
            "SELECT client_id FROM hosting_assignments WHERE hosting_id=? LIMIT 1",
            (hosting_id,),
        ).fetchone()
    if not row:
        return None
    return HostingContext(str(hosting_id), str(row["client_id"]))


class LegacySupportPlugin:
    """Expose existing Support routes through the shared Core route manager."""

    def register(self, context):
        import support
        context.add_blueprint(support.bp, policies={
            "ticket_list": {"GET": "support:view"},
            "ticket_new": {"GET": "support:manage"},
            "ticket_create": {"POST": "support:manage"},
            "ticket_detail": {"GET": "support:view"},
            "ticket_reply": {"POST": "support:manage"},
            "ticket_update": {"POST": "support:manage"},
            "mark_notifications_read": {"POST": "support:view"},
        })
        context.add_menu_item({
            "key": "support.tickets",
            "label": {"pt": "Tickets", "en": "Tickets"},
            "endpoint": "support.ticket_list",
            "permission": "support:view",
        })

    def initialize(self, _context):
        return None  # Schema preparation is an explicit host action.

    def shutdown(self, _context):
        return None


def legacy_support_source():
    return PluginSource(
        manifest=PluginManifest(
            name="legacy-support", version="1.0.0",
            entrypoint="core.legacy_adapters:LegacySupportPlugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION, dependencies=(),
        ),
        loader=LegacySupportPlugin,
    )
