"""Client UI assets stay isolated from admin and preserve accessible patterns."""
from pathlib import Path
import re
import unittest
from flask import Flask, render_template_string, session


ROOT = Path(__file__).resolve().parents[1]


class ClientExperienceUxTests(unittest.TestCase):
    def test_base_loads_client_css_only_for_client_identity(self):
        base = (ROOT / "templates" / "client_base.html").read_text(encoding="utf-8")
        self.assertIn('href="/dashboard/client-experience.css?v=20261215-client-1"', base)
        self.assertIn("core_identity_role|default('') == 'client'", base)
        self.assertIn("session.get('client_id')", base)
        self.assertIn("not session.get('admin_sub')", base)
        self.assertIn('class="client-experience"', base)

    def test_client_shell_gets_asset_but_admin_shell_does_not(self):
        app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=None)
        app.secret_key = "synthetic-client-ux-test-secret"

        @app.get("/<role>")
        def preview(role):
            session.clear()
            if role == "client":
                session.update(client_id="synthetic-account", csrf="synthetic-csrf")
                identity_role = "client"
            else:
                session.update(admin_sub="synthetic-admin", csrf="synthetic-csrf")
                identity_role = "superadmin"
            return render_template_string(
                "{% extends 'client_base.html' %}{% block title %}Preview{% endblock %}"
                "{% block content %}<h1>Preview</h1>{% endblock %}",
                core_identity_role=identity_role,
                dashboard_logout_enabled=True,
                csrf="synthetic-csrf",
            )

        http = app.test_client()
        client = http.get("/client").get_data(as_text=True)
        admin = http.get("/admin").get_data(as_text=True)
        self.assertIn('class="client-experience"', client)
        self.assertIn("/dashboard/client-experience.css?v=20261215-client-1", client)
        self.assertIn('<body class="client-experience">', client)
        self.assertNotIn('<body class="client-experience">>', client)
        self.assertNotIn('class="client-experience"', admin)
        self.assertNotIn("/dashboard/client-experience.css", admin)

    def test_modular_dashboard_only_enables_client_experience_for_client(self):
        template = (ROOT / "templates" / "dashboard_modular.html").read_text(encoding="utf-8")
        self.assertIn("core_identity_role|default('') == 'client'", template)
        self.assertIn("/dashboard/client-experience.css", template)
        self.assertIn('class="client-experience"', template)
        self.assertIn("core_identity_role == 'superadmin'", template)

    def test_services_dashboard_is_client_scoped(self):
        template = (ROOT / "templates" / "dashboard_client_services.html").read_text(
            encoding="utf-8")
        self.assertIn("/dashboard/client-experience.css", template)
        self.assertIn('class="client-experience"', template)

    def test_css_is_scoped_and_has_mobile_keyboard_and_motion_rules(self):
        css = (ROOT / "static" / "client-experience.css").read_text(encoding="utf-8")
        self.assertNotRegex(css, r"(?m)^\s*(?:body|html|:root|\*)\s*\{")
        self.assertIn("body.client-experience .shell", css)
        self.assertIn("@media (max-width: 700px)", css)
        self.assertIn("@media (max-width: 420px)", css)
        self.assertIn(":focus-visible", css)
        self.assertIn("prefers-reduced-motion", css)

    def test_shared_rows_and_chips_use_theme_tokens_and_wrap_long_values(self):
        css = (ROOT / "static" / "client-experience.css").read_text(encoding="utf-8")
        self.assertIn("body.client-experience .client-row", css)
        self.assertIn("body.client-experience .list", css)
        self.assertIn("body.client-experience .pill", css)
        self.assertIn("--line", css)
        self.assertIn("--panel", css)
        self.assertIn("overflow-wrap: anywhere", css)

    def test_client_portal_has_no_template_local_style_override(self):
        portal = (ROOT / "templates" / "client_portal.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<style\b", portal, re.IGNORECASE))
        self.assertIn("class=\"client-ops\"", portal)

    def test_standalone_client_services_reuses_the_scoped_client_asset(self):
        standalone = (ROOT / "templates" / "standalone_client_services.html").read_text(
            encoding="utf-8")
        css = (ROOT / "static" / "client-experience.css").read_text(encoding="utf-8")
        self.assertIn('class="client-experience client-experience-standalone"', standalone)
        self.assertIn("/dashboard/client-experience.css?v=20261215-client-1", standalone)
        self.assertIn("body.client-experience-standalone .grid", css)
        self.assertIn("body.client-experience-standalone .card", css)
        self.assertNotIn("<style", standalone.lower())
        self.assertNotIn("localStorage.getItem('47flare_lang')", standalone)


if __name__ == "__main__":
    unittest.main()
