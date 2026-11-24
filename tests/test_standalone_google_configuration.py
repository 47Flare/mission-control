from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance


class StandaloneGoogleConfigurationTests(unittest.TestCase):
    def test_private_google_config_enables_oidc_routes_but_not_email_autolinking(self):
        with tempfile.TemporaryDirectory(prefix="atlas-google-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            auth = LocalAuthStore(root / "standalone.sqlite3")
            admin_id = auth.bootstrap_admin("owner@example.test", "Synthetic-Google-Passphrase-2031!")
            config = {
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }
            (root / "google-oauth.json").write_text(json.dumps(config), encoding="utf-8")
            app = create_standalone_app(root)
            self.assertTrue(app.extensions["47flare.google_oidc.enabled"])
            paths = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertIn("/dashboard/login/google", paths)
            self.assertIn("/dashboard/client/login/google", paths)
            self.assertIn("/dashboard/account/google/link", paths)
            self.assertIn("/auth/google/callback", paths)
            with app.test_request_context("/"):
                self.assertIsNone(app.extensions["47flare.plugin_manager"].services.identity.current_identity())
            store = app.extensions["47flare.client_access"].store
            self.assertIsNone(store.resolve_google_subject("synthetic-unlinked-google-sub"))
            page = app.test_client().get("/dashboard/login")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"/dashboard/login/google", page.data)
            self.assertNotIn(b"name=\"login_as\"", page.data)
            self.assertNotIn(b"?as=", page.data)
            self.assertNotIn(admin_id.encode(), page.data)
            legacy = app.test_client().get("/dashboard/client/login/google")
            self.assertEqual(legacy.status_code, 303)
            self.assertEqual(legacy.headers["Location"], "/dashboard/login/google")


if __name__ == "__main__":
    unittest.main()
