import unittest
from html import unescape
from urllib.parse import parse_qs, urlsplit

from flask import Flask


class ModularLoginTemplateTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__, template_folder="../templates")

        @self.app.get("/dashboard/login/google", endpoint="core_auth.admin_login_start")
        def admin_login():
            return "synthetic admin login endpoint"

    def render(self, role="admin", target="/dashboard/", language="pt"):
        with self.app.test_request_context():
            return self.app.jinja_env.get_template("modular_login.html").render(
                role=role, target=target, language=language
            )

    def test_renders_shared_identity_login_in_portuguese_and_english(self):
        cases = (
            ("pt", "pt-PT", "a tua identidade Atlas"),
            ("en", "en", "your Atlas identity"),
        )
        for language, html_language, expected_copy in cases:
            with self.subTest(language=language):
                html = self.render(language=language)
                self.assertIn(f'<html lang="{html_language}">', html)
                self.assertIn(expected_copy, html)
                self.assertIn("Continuar com Google" if language == "pt" else "Continue with Google", html)
                self.assertNotIn("Superadmin sign-in", html)
                self.assertNotIn("Customer sign-in", html)
                self.assertNotIn("?as=", html)

    def test_google_login_endpoint_does_not_encode_a_browser_selected_role(self):
        html = self.render(target="/dashboard/hosting?tab=sites")
        href = html.split('class="button" href="', 1)[1].split('"', 1)[0]
        parsed = urlsplit(unescape(href))
        self.assertEqual(parsed.path, "/dashboard/login/google")
        self.assertNotIn("as", parse_qs(parsed.query))
        self.assertEqual(parse_qs(parsed.query)["next"], ["/dashboard/hosting?tab=sites"])
        self.assertIn("Depois de iniciar sessão, continua para:", html)
        self.assertIn("/dashboard/hosting?tab=sites", html)

    def test_target_is_escaped_when_displayed_and_cannot_change_login_host(self):
        target = '" autofocus onfocus="alert(1) <script>alert(1)</script>'
        html = self.render(target=target)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        href = html.split('class="button" href="', 1)[1].split('"', 1)[0]
        parsed = urlsplit(unescape(href))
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
