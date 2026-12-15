"""PT/EN and tool-state checks through the real modular lab runner."""
import os
import runpy
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class G46LocalizationHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        root = Path(__file__).resolve().parents[1]
        cls.previous_bootstrap = os.environ.get("FLAREBO_BOOTSTRAP")
        os.environ["FLAREBO_BOOTSTRAP"] = "modular"
        try:
            runner = runpy.run_path(str(root / "dev" / "run_local.py"),
                                    run_name="g46_localization_http_runner")
            cls.app = runner["app"]
            cls.app.config["TESTING"] = True
        finally:
            if cls.previous_bootstrap is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = cls.previous_bootstrap

    def browser(self, role):
        browser = self.app.test_client()
        response = browser.get("/__fixture/" + role, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        return browser

    def test_overview_navigation_account_actions_and_tool_states_are_bilingual(self):
        admin = self.browser("admin")
        response = admin.get("/dashboard/")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        for label in ("Visitar o site", "Visit website", "Terminar sessão", "Sign out",
                      "O teu centro de operações", "Your operations centre",
                      "Serviços e ferramentas", "Services and tools"):
            with self.subTest(label=label):
                self.assertIn(label, body)
        for internal_status in ("Interface disponível", "Interface available",
                                "Interface de inventário", "Inventory interface",
                                "Integração parcial", "Partial integration"):
            self.assertNotIn(internal_status, body)

    def test_client_and_delegate_navigation_remains_scoped_and_bilingual(self):
        client = self.browser("client")
        client_body = client.get("/dashboard/").get_data(as_text=True)
        self.assertIn("A tua conta 47Flare", client_body)
        self.assertIn("Your 47Flare account", client_body)
        self.assertIn("Mudar de conta", client_body)
        self.assertIn("Switch account", client_body)
        self.assertNotIn("Clientes e permissões", client_body)

        delegate = self.browser("delegate")
        with delegate.session_transaction() as session:
            user_id = session["user_id"]
        import clients
        with self.app.app_context():
            context = next(item for item in clients.user_contexts(user_id)
                           if item.get("delegated"))
        with delegate.session_transaction() as session:
            csrf = session["csrf"]
        selected = delegate.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context["context_client_id"],
            "access_client_id": context["access_client_id"],
        })
        self.assertEqual(selected.status_code, 303)
        delegate_body = delegate.get("/dashboard/").get_data(as_text=True)
        self.assertIn("acesso delegado", delegate_body)
        self.assertIn("delegated access", delegate_body)
        self.assertIn("Tickets", delegate_body)
        self.assertNotIn("Clientes e permissões", delegate_body)

    def test_authorized_plugin_menu_uses_catalog_for_search_cards_and_pins(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        path = "/dashboard/g46-synthetic-plugin-tool"
        endpoint = "g46_synthetic_plugin_tool"
        self.app.add_url_rule(path, endpoint=endpoint, view_func=lambda: "synthetic")
        item = {
            "key": "g46.synthetic-tool",
            "label": {"pt": "Ferramenta sintética", "en": "Synthetic tool"},
            "endpoint": endpoint,
            "permission": "core:authenticated",
            "plugin_id": "g46-synthetic-plugin",
            "roles": ["superadmin"],
        }
        source = SimpleNamespace(manifest=SimpleNamespace(navigation=(
            {"key": item["key"], "path": path, "permission": item["permission"],
             "roles": item["roles"]},)))
        previous_source = manager.sources.get(item["plugin_id"])
        previous_state = manager.states.get(item["plugin_id"])
        manager.sources[item["plugin_id"]] = source
        manager.states[item["plugin_id"]] = "enabled"
        manager.menus.append(item)
        try:
            admin = self.browser("admin")
            preferences = SimpleNamespace(
                read=lambda *_args: SimpleNamespace(
                    enabled=True, pinned_paths=(path,)),
                update=lambda *_args: None)
            with patch.dict(self.app.extensions, {
                    "47flare.dashboard.preferences": preferences}):
                response = admin.get("/dashboard/")
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertGreaterEqual(body.count('href="' + path + '"'), 3)
            self.assertIn('data-search="ferramenta sintética synthetic tool', body)
            self.assertIn('name="tool" value="' + path + '"', body)
            self.assertIn("Ferramenta sintética", body)
            self.assertIn("Synthetic tool", body)

            client = self.browser("client")
            client_body = client.get("/dashboard/").get_data(as_text=True)
            self.assertNotIn('href="' + path + '"', client_body)
        finally:
            manager.menus.remove(item)
            if previous_source is None:
                manager.sources.pop(item["plugin_id"], None)
            else:
                manager.sources[item["plugin_id"]] = previous_source
            if previous_state is None:
                manager.states.pop(item["plugin_id"], None)
            else:
                manager.states[item["plugin_id"]] = previous_state

    def test_language_preference_keeps_safe_browser_fallback(self):
        browser = self.browser("admin")
        response = browser.get("/dashboard/preferences.js")
        script = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("savedLang === 'en' || savedLang === 'pt'", script)
        self.assertIn("navigator.language.toLowerCase().startsWith('en') ? 'en' : 'pt'", script)
        response.close()
        home = browser.get("/dashboard/").get_data(as_text=True)
        self.assertIn('data-lang-choice="pt"', home)
        self.assertIn('data-lang-choice="en"', home)

    def test_unavailable_state_is_bilingual_and_keeps_http_503(self):
        browser = self.browser("admin")
        response = browser.get("/dashboard/hosting")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 503)
        self.assertIn("Interface indisponível", body)
        self.assertIn("Interface unavailable", body)
        self.assertIn("Esta interface não está preparada neste laboratório. Nenhuma operação foi executada.", body)
        self.assertIn("This interface is not prepared in this laboratory. No operation was performed.", body)

    def test_dynamic_account_names_are_html_escaped(self):
        browser = self.browser("client")
        import clients
        hostile_name = '<img src=x onerror="alert(1)">'
        with self.app.app_context(), clients.connect() as db:
            db.execute("UPDATE clients SET name=? WHERE id=?", (hostile_name, "a" * 32))
        try:
            body = browser.get("/dashboard/").get_data(as_text=True)
            self.assertIn("&lt;img src=x onerror=&#34;alert(1)&#34;&gt;", body)
            self.assertNotIn(hostile_name, body)
        finally:
            with self.app.app_context(), clients.connect() as db:
                db.execute("UPDATE clients SET name=? WHERE id=?",
                           ("Conta A sintética", "a" * 32))


if __name__ == "__main__":
    unittest.main()
