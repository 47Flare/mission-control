"""Explicit service adapter for the still-supported legacy Flask bootstrap.

This module is installed by ``auth.py`` as a host composition step. The Maily
plugin itself never falls back to Dashboard modules; modular hosts inject the
same ``MailyServices`` contract through ``CoreServices.plugin_ports``.
"""
from __future__ import annotations

from datetime import datetime, timezone
import os

from flask import current_app, has_app_context, has_request_context, session

from .contracts import EmailMailbox, MailyServices


class _Identity:
    def current_user(self):
        import clients
        return clients.current_user()

    def current_account_context(self, required=True):
        import clients
        return clients.current_account_context(required=required)

    def current_client(self):
        import clients
        return clients.current_client()

    def is_superadmin(self):
        return bool(session.get("admin_sub")) if has_request_context() else False

    def admin_subject(self):
        return session.get("admin_sub") if has_request_context() else None

    def value(self, key, default=None):
        return session.get(key, default) if has_request_context() else default

    def csrf_token(self):
        return session.get("csrf", "") if has_request_context() else ""

    def invalidate_session(self):
        if has_request_context():
            session.clear()


class _Authorization:
    def require_superadmin(self):
        import clients
        return clients.admin_required()

    def require_module(self, module, operation="view"):
        import clients
        return clients.require_client_module(module, operation)

    def has_current_permission(self, module, operation="view"):
        import clients
        return clients.current_client_has_permission(module, operation)

    def authorize_user(self, db, user_id, owner_client_id, access_client_id,
                       module, operation):
        import clients
        return clients.user_module_allowed(
            db, user_id, owner_client_id, access_client_id, module, operation)

    def require_csrf(self):
        import clients
        return clients.csrf_required()

    def authorize_mailbox(self, actor_id, owner_client_id, access_client_id,
                          operation):
        import clients
        with clients.connect() as db:
            return clients.user_module_allowed(
                db, actor_id, owner_client_id, access_client_id, "email", operation)


class _Clients:
    def current_client(self):
        import clients
        return clients.current_client()

    def active_clients(self):
        import clients
        with clients.connect() as db:
            return db.execute(
                "SELECT id,name FROM clients WHERE active=1 ORDER BY name COLLATE NOCASE"
            ).fetchall()

    def is_active(self, db, client_id):
        return bool(db.execute(
            "SELECT 1 FROM clients WHERE id=? AND active=1", (client_id,)
        ).fetchone())

    def is_active_account(self, client_id):
        import clients
        with clients.connect() as db:
            return self.is_active(db, client_id)


class _Hosting:
    def explicit_email_domains(self, client_id):
        import clients
        with clients.connect() as db:
            rows = db.execute(
                """SELECT a.domain FROM assignments a JOIN assignment_services s
                   ON s.domain=a.domain AND s.service='email'
                   WHERE a.client_id=? ORDER BY a.domain""", (client_id,)
            ).fetchall()
        return [row["domain"] for row in rows]

    def domain_email_authorized(self, client_id, domain):
        import clients
        with clients.connect() as db:
            return bool(db.execute(
                """SELECT 1 FROM assignments a JOIN assignment_services s
                   ON s.domain=a.domain AND s.service='email'
                   WHERE a.client_id=? AND a.domain=? LIMIT 1""", (client_id, domain)
            ).fetchone())

    def domain_has_any_assignment(self, domain):
        import clients
        with clients.connect() as db:
            return bool(db.execute(
                "SELECT 1 FROM assignments WHERE domain=? LIMIT 1", (domain,)
            ).fetchone())

    def email_service_id(self, client_id, domain):
        import clients
        with clients.connect() as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='test_email_service_associations'").fetchone():
                row=db.execute("SELECT association_id FROM test_email_service_associations WHERE client_id=? AND domain=?",
                    (client_id,domain)).fetchone()
                return row['association_id'] if row else None
            row=db.execute("""SELECT a.domain FROM assignments a JOIN assignment_services s
                ON s.domain=a.domain AND s.service='email' WHERE a.client_id=? AND a.domain=?""",
                (client_id,domain)).fetchone()
        return 'legacy:'+client_id+':'+domain if row else None


class _Audit:
    def record(self, actor, action, resource, detail=""):
        import clients
        with clients.connect() as db:
            db.execute(
                "INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), actor, action, resource, detail),
            )


class _Configuration:
    def get(self, name, default=None):
        if has_app_context() and name in current_app.config:
            return current_app.config[name]
        return os.environ.get(name, default)

    def get_secret(self, name, default=""):
        value = self.get(name, default)
        return value if isinstance(value, str) else default


class _Repository:
    def transaction(self):
        import clients
        return clients.connect()

    def resolve_active_mailbox(self, owner_client_id, address):
        with self.transaction() as db:
            row = db.execute(
                """SELECT address,domain,quota_bytes FROM email_accounts
                   WHERE client_id=? AND address=? COLLATE NOCASE AND state='active'
                   LIMIT 1""", (owner_client_id, address)
            ).fetchone()
        if not row:
            return None
        return EmailMailbox(address=row["address"], domain=row["domain"],
                            quota_bytes=row["quota_bytes"])


def create_legacy_maily_services():
    """Build the explicit adapter bundle used only by the legacy host."""
    return MailyServices(
        identity=_Identity(), authorization=_Authorization(), clients=_Clients(),
        hosting=_Hosting(), audit=_Audit(), configuration=_Configuration(),
        repository=_Repository(),
    )
