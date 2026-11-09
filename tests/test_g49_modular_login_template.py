import unittest
from urllib.parse import parse_qs, urlsplit

from flask import Flask


class ModularLoginTemplateTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__, template_folder="../templates")

        @self.app.get("/dashboard/login/google", endpoint="core_auth.admin_login_start")
        def admin_login():
            return "synthetic admin login endpoint"

        @self.app.get("/dashboard/client/login/google", endpoint="core_auth.client_login_start")
        def client_login():
            return "synthetic client login endpoint"

    def render(self, role="admin", target="/dashboard/", language="pt"):
        with self.app.test_request_context():
            return self.app.jinja_env.get_template("modular_login.html").render(
                role=role, target=target, language=language
            )

    def test_renders_portuguese_and_english_for_both_roles(self):
        cases = (
            ("admin", "pt", "pt-PT", "área de administração"),
            ("client", "pt", "pt-PT", "área de cliente"),
            ("admin", "en", "en", "administration area"),
            ("client", "en", "en", "customer area"),
        )
        for role, language, html_language, expected_copy in cases:
            with self.subTest(role=role, language=language):
                html = self.render(role=role, language=language)
                self.assertIn(f'<html lang="{html_language}">', html)
                self.assertIn(expected_copy, html)
                self.assertIn("Continuar com Google" if language == "pt" else "Continue with Google", html)

    def test_uses_existing_role_specific_login_endpoint_and_preserves_target(self):
        for role, path in (
            ("admin", "/dashboard/login/google"),
            ("client", "/dashboard/client/login/google"),
        ):
            with self.subTest(role=role):
                html = self.render(role=role, target="/dashboard/hosting?tab=sites")
                href = html.split('class="button" href="', 1)[1].split('"', 1)[0]
                parsed = urlsplit(href)
                self.assertEqual(parsed.path, path)
                self.assertEqual(parse_qs(parsed.query)["next"], ["/dashboard/hosting?tab=sites"])
                self.assertIn("Depois de iniciar sessão, continua para:", html)
                self.assertIn("/dashboard/hosting?tab=sites", html)

    def test_target_is_escaped_when_displayed_and_cannot_change_login_host(self):
        target = '" autofocus onfocus="alert(1) <script>alert(1)</script>'
        html = self.render(target=target)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        href = html.split('class="button" href="', 1)[1].split('"', 1)[0]
        parsed = urlsplit(href)
        self.assertEqual(parsed.netloc, "")
        self.assertEqual(parsed.path, "/dashboard/login/google")
        self.assertEqual(parse_qs(parsed.query)["next"], [target])

    def test_has_semantic_main_heading_and_visible_keyboard_focus(self):
        html = self.render()
        self.assertIn('<main class="panel" aria-labelledby="login-title">', html)
        self.assertIn('<h1 id="login-title">', html)
        self.assertIn("a:focus-visible", html)
        self.assertIn("prefers-color-scheme: dark", html)


if __name__ == "__main__":
    unittest.main()
