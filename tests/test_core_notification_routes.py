import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, session

from core.contracts import AuthorizationDecision, Identity
from core.notification_routes import register_notification_routes
from core.notifications import NotificationDispatcher, NotificationStore
from core.plugin_events import SQLitePluginEventOutbox


class IdentityService:
    def current_identity(self):
        user = session.get("user")
        if user == "admin": return Identity("admin", None, "superadmin", True)
        if user == "client-a": return Identity("client-a", "acct-a", "client", True)
        if user == "client-b": return Identity("client-b", "acct-b", "client", True)
        return None


class Authorization:
    def authorize(self, request):
        return AuthorizationDecision(request.identity.role == "superadmin")


class ClientAccess:
    def current_context(self):
        user = session.get("user")
        if user == "client-a": return {"account_id": "acct-a"}
        if user == "client-b": return {"account_id": "acct-b"}
        return None


class CSRF:
    def token(self): return "csrf-token"
    def validate_current_request(self):
        from flask import request
        return request.form.get("csrf") == "csrf-token" or request.headers.get("X-CSRF-Token") == "csrf-token"


class Admin:
    def has_permission(self, user, account, _permission):
        return (user, account) in {("client-a", "acct-a"), ("client-b", "acct-b")}
    def notification_service_active(self, account, plugin, service):
        return (account, plugin, service) in {("acct-a", "demo", "demo.inventory"),
                                              ("acct-b", "demo", "demo.inventory")}
    def account_is_active(self, account): return account in {"acct-a", "acct-b"}
    def notification_recipients(self, account, permission):
        if account not in {"acct-a", "acct-b"} or permission != "demo:view": return ()
        return ({"id": "synthetic-recipient", "email": "synthetic@example.test",
                 "status": "active", "role": "client"},)


class RouteSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.events = SQLitePluginEventOutbox(Path(self.temp.name) / "events.sqlite3")
        self.store = NotificationStore(self.events)
        self.admin = Admin()
        policy = {"event": "demo.incident.opened", "permission": "demo:view",
                  "service_key": "demo.inventory", "severity": "warning",
                  "title": {"pt": "Incidente", "en": "Incident"},
                  "body_fields": (), "channels": ("in_app", "email"),
                  "suppression_field": "suppressed", "resource_field": "resource_id"}
        manifest = SimpleNamespace(notification_events=(policy,))
        source = SimpleNamespace(manifest=manifest)
        manager = SimpleNamespace(sources={"demo": source}, states={"demo": "enabled"})
        self.app = Flask(__name__, template_folder=str(Path(__file__).resolve().parents[1] / "templates"))
        self.app.secret_key = "test-only"
        self.client = self.app.test_client()
        dispatcher = NotificationDispatcher(self.events, self.store, self.admin,
            SimpleNamespace(send_notification=lambda **_: SimpleNamespace(state="accepted")),
            policies={"demo": (policy,)}, active_plugins={"demo"})
        dispatcher.mailer.configured = True
        register_notification_routes(self.app, self.store, dispatcher, self.admin,
            ClientAccess(), IdentityService(), Authorization(), CSRF(), manager)

    def tearDown(self): self.temp.cleanup()

    def login(self, user):
        with self.client.session_transaction() as sess: sess["user"] = user

    def test_anonymous_user_cannot_read_inbox_or_preferences(self):
        self.assertEqual(self.client.get("/api/v1/core/notifications").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/core/notifications/preferences").status_code, 401)

    def test_client_scope_comes_from_session_and_not_request_account_id(self):
        self.login("client-a")
        response = self.client.get("/api/v1/core/notifications?account_id=acct-b")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"notifications": []})
        self.assertEqual(self.client.get("/dashboard/notifications/preferences?account_id=acct-b").status_code, 200)

    def test_client_cannot_read_other_user_notification(self):
        with self.events._db() as db:
            db.execute("INSERT INTO core_notifications(id,event_id,plugin_id,event_type,account_id,recipient_id,permission,service_key,resource_id,severity,title,summary,language,in_app_enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("n1", "event1", "demo", "demo.incident.opened", "acct-a", "client-a",
                 "demo:view", "demo.inventory", "r1", "warning", "Private", "Scoped", "pt", 1, 1))
        self.login("client-b")
        response = self.client.get("/api/v1/core/notifications")
        self.assertEqual(response.get_json(), {"notifications": []})

    def test_mutation_requires_csrf_and_read_is_account_scoped(self):
        self.login("client-a")
        with self.events._db() as db:
            db.execute("INSERT INTO core_notifications(id,event_id,plugin_id,event_type,account_id,recipient_id,permission,service_key,resource_id,severity,title,summary,language,in_app_enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("n1", "event1", "demo", "demo.incident.opened", "acct-a", "client-a",
                 "demo:view", "demo.inventory", "r1", "warning", "Private", "Scoped", "pt", 1, 1))
        self.assertEqual(self.client.post("/api/v1/core/notifications/n1/read").status_code, 403)
        self.assertEqual(self.client.post("/api/v1/core/notifications/n1/read",
            headers={"X-CSRF-Token": "csrf-token"}).status_code, 200)

    def test_admin_api_requires_superadmin_and_csrf(self):
        self.login("client-a")
        self.assertEqual(self.client.get("/api/v1/core/admin/notifications").status_code, 403)
        self.login("admin")
        self.assertEqual(self.client.get("/api/v1/core/admin/notifications").status_code, 200)
        self.assertEqual(self.client.put("/api/v1/core/admin/notifications/email",
            json={"enabled": True}).status_code, 403)
        response = self.client.put("/api/v1/core/admin/notifications/email",
            json={"enabled": True}, headers={"X-CSRF-Token": "csrf-token"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["email_enabled"])
        self.assertEqual(self.client.get("/dashboard/admin/core/notifications").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/core/admin/notifications/inbox").status_code, 200)
        preference = self.client.put("/api/v1/core/admin/notifications/preferences",
            json={"plugin_id": "demo", "event_type": "demo.incident.opened",
                  "channel": "in_app", "enabled": False},
            headers={"X-CSRF-Token": "csrf-token"})
        self.assertEqual(preference.status_code, 200)

    def test_template_catalog_preview_and_synthetic_only_test_send(self):
        self.login("client-a")
        self.assertEqual(self.client.get("/api/v1/core/admin/notifications/templates").status_code, 403)
        self.login("admin")
        catalog = self.client.get("/api/v1/core/admin/notifications/templates")
        self.assertEqual(catalog.status_code, 200)
        self.assertEqual(catalog.json["templates"][0]["variables"], [])
        preview = self.client.post("/api/v1/core/admin/notifications/templates/preview",
            json={"plugin_id": "demo", "event_type": "demo.incident.opened",
                  "language": "pt", "variables": {"not_declared": "x"}},
            headers={"X-CSRF-Token": "csrf-token"})
        self.assertEqual(preview.status_code, 400)
        self.store.set_email_enabled("admin", True)
        sent = self.client.post("/api/v1/core/admin/notifications/test-send",
            json={"account_id": "acct-a", "plugin_id": "demo",
                  "event_type": "demo.incident.opened", "language": "pt",
                  "variables": {}, "recipient_id": "synthetic-recipient"},
            headers={"X-CSRF-Token": "csrf-token"})
        self.assertEqual(sent.status_code, 200)
        self.assertEqual(sent.json["state"], "accepted")
        unsafe = self.client.post("/api/v1/core/admin/notifications/test-send",
            json={"account_id": "acct-a", "plugin_id": "demo",
                  "event_type": "demo.incident.opened", "language": "pt",
                  "variables": {}, "recipient_id": "client-a"},
            headers={"X-CSRF-Token": "csrf-token"})
        self.assertEqual(unsafe.status_code, 403)


if __name__ == "__main__": unittest.main()
