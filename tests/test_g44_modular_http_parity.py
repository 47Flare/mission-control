"""HTTP parity checks through the real modular local runner entrypoint."""
import os
import runpy
import unittest
from pathlib import Path


class ModularHTTPParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        cls.root = Path(__file__).resolve().parents[1]
        previous = os.environ.get("FLAREBO_BOOTSTRAP")
        os.environ["FLAREBO_BOOTSTRAP"] = "modular"
        try:
            runner = runpy.run_path(str(cls.root / "dev" / "run_local.py"),
                                    run_name="g44_modular_http_runner")
            cls.app = runner["app"]
        finally:
            if previous is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = previous
        cls.app.config["TESTING"] = True

    def setUp(self):
        self.admin = self.app.test_client()
        self.client = self.app.test_client()
        self.admin.get("/__fixture/admin", follow_redirects=True)
        self.client.get("/__fixture/client", follow_redirects=True)

    def csrf(self, browser):
        with browser.session_transaction() as session:
            return session.get("csrf", "")

    def test_superadmin_search_catalog_and_mounted_navigation(self):
        response = self.admin.get("/dashboard/")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="command-input"', body)
        self.assertIn('id="command-result-', body)
        self.assertIn("Tickets", body)
        self.assertIn('href="/dashboard/email"', body)
        self.assertEqual(self.admin.get("/dashboard/not-a-real-page").status_code, 404)

    def test_client_search_contains_only_authorized_tools(self):
        response = self.client.get("/dashboard/")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="command-input"', body)
        self.assertIn("Tickets", body)
        self.assertNotIn('href="/dashboard/clients"', body)
        self.assertNotIn('href="/dashboard/email"', body)

    def test_pin_http_csrf_authorization_and_preferences(self):
        url = "/dashboard/quick-actions"
        self.assertEqual(self.admin.post(url, data={"tool": "/dashboard/tickets",
                                                     "action": "pin"}).status_code, 400)
        response = self.admin.post(url, data={"csrf": self.csrf(self.admin),
                                              "tool": "/dashboard/tickets",
                                              "action": "pin"})
        self.assertEqual(response.status_code, 303)
        self.assertIn("Tickets", self.admin.get("/dashboard/").get_data(as_text=True))
        denied = self.client.post(url, data={"csrf": self.csrf(self.client),
                                             "tool": "/dashboard/clients",
                                             "action": "pin"})
        self.assertEqual(denied.status_code, 403)

    def test_selection_route_methods_and_anonymous_access(self):
        self.assertEqual(self.client.get("/dashboard/select-account").status_code, 200)
        self.assertEqual(self.client.post("/dashboard/select-account").status_code, 400)
        import clients
        with self.app.app_context():
            with self.client.session_transaction() as session:
                user_id = session["user_id"]
            contexts = clients.user_contexts(user_id)
        selected = contexts[0]
        response = self.client.post("/dashboard/select-account", data={
            "csrf": self.csrf(self.client),
            "context_client_id": selected["context_client_id"],
            "access_client_id": selected["access_client_id"],
        })
        self.assertEqual(response.status_code, 303)
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/dashboard/").status_code, 401)

    def test_delegate_visibility_pin_and_server_side_revocation(self):
        delegate = self.app.test_client()
        self.assertEqual(delegate.get("/__fixture/delegate", follow_redirects=True).status_code, 200)
        import clients
        with self.app.app_context():
            with delegate.session_transaction() as session:
                user_id = session["user_id"]
            contexts = clients.user_contexts(user_id)
        delegated = next(context for context in contexts if context.get("delegated"))
        selected = delegate.post("/dashboard/select-account", data={
            "csrf": self.csrf(delegate),
            "context_client_id": delegated["context_client_id"],
            "access_client_id": delegated["access_client_id"],
        })
        self.assertEqual(selected.status_code, 303)
        page = delegate.get("/dashboard/").get_data(as_text=True)
        self.assertIn('href="/dashboard/tickets"', page)
        self.assertNotIn('href="/dashboard/clients"', page)
        pin = delegate.post("/dashboard/quick-actions", data={
            "csrf": self.csrf(delegate), "tool": "/dashboard/tickets", "action": "pin"})
        self.assertEqual(pin.status_code, 303)
        with self.app.app_context(), clients.connect() as db:
            db.execute("UPDATE client_ticket_delegations SET can_view=0,can_manage=0 "
                       "WHERE owner_client_id=? AND delegate_client_id=?",
                       (delegated["context_client_id"], delegated["access_client_id"]))
        self.assertEqual(delegate.get("/dashboard/tickets").status_code, 403)
        after_revoke = delegate.get("/dashboard/").get_data(as_text=True)
        self.assertNotIn('href="/dashboard/tickets"', after_revoke)
        self.assertEqual(self.client.get("/dashboard/").status_code, 200)

    def test_absent_plugin_route_is_not_advertised_or_operational(self):
        body = self.admin.get("/dashboard/").get_data(as_text=True)
        manager = self.app.extensions["47flare.plugin_manager"]
        self.assertNotIn("sql-eler", manager.states)
        self.assertNotIn('href="/dashboard/sql/"', body)
        self.assertEqual(self.admin.get("/dashboard/sql/").status_code, 404)


if __name__ == "__main__":
    unittest.main()
