"""G58 composition contract for Core client auth with legacy hosting routes."""
import os
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class _SyntheticFlow:
    def __init__(self, identity_service, sessions):
        self.identity_service = identity_service
        self.sessions = sessions

    def start(self):
        return "/synthetic-login"

    def callback(self, *, state, code):
        raise AssertionError("The composition test does not perform OAuth")

    def logout(self):
        return None

    def renew(self):
        return True

    def expire(self):
        return None


class G58DashboardCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from core.contracts import CoreServices
        from core.dashboard import create_modular_dashboard_app
        from core.legacy_adapters import (LegacyAudit, LegacyAuthorization,
                                          LegacySessionIdentity,
                                          LegacySessionLifecycle,
                                          legacy_client_context,
                                          legacy_hosting_context)
        from core.legacy_modules.account_selection import LegacyAccountSelection

        self.f = self.fixture
        self.f.prepare()
        self.clients = self.f.clients
        self.user_id = self.f.user_for_client(self.f.CA)
        self.f.set_client_permission(self.f.CA, "hosting", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            identity = db.execute(
                "SELECT id FROM user_identities WHERE user_id=? AND provider='google'",
                (self.user_id,),
            ).fetchone()
            client = db.execute(
                "SELECT session_version FROM clients WHERE id=?", (self.f.CA,)
            ).fetchone()
        self.identity_id = identity["id"]
        self.client_version = client["session_version"]
        self.account_selection = LegacyAccountSelection()
        self.inventory_calls = []

        def synthetic_inventory():
            self.inventory_calls.append(True)
            return {
                "collected_at": self.f.NOW,
                "items": [
                    {"id": self.f.ONE, "domain": "loja.example",
                     "site_type": "configured", "php_version": "8.2",
                     "size_bytes": 2048, "nginx_active": True,
                     "php_active": True, "php_configured": True},
                    {"id": self.f.TWO, "domain": "demo.example",
                     "site_type": "demo", "php_version": "8.2",
                     "size_bytes": 4096, "nginx_active": True,
                     "php_active": True, "php_configured": True},
                ],
            }

        self.provider = synthetic_inventory
        lifecycle = LegacySessionLifecycle()
        identity_service = LegacySessionIdentity()
        self.services = CoreServices(
            identity=identity_service,
            authorization=LegacyAuthorization(),
            audit=LegacyAudit(),
            sessions=lifecycle,
            client_context=legacy_client_context,
            hosting_context=legacy_hosting_context,
        )
        self.app = create_modular_dashboard_app(
            secret_key="synthetic-g58-composition-key-long-enough",
            services=self.services,
            enabled_plugins=(),
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            oauth_flow=_SyntheticFlow(identity_service, lifecycle),
            account_selection=self.account_selection,
            include_legacy_dashboard=True,
            include_core_client_auth_routes=True,
            initialize_legacy_modules=False,
            legacy_modules=("legacy-hosting",),
            host_config={
                "FLAREBO_LAB": "1",
                "CLIENTS_DB": self.f.app.config["CLIENTS_DB"],
                "HOSTING_INVENTORY": self.provider,
            },
        )
        self.app.config.update(TESTING=True)
        self.client = self.app.test_client()

    def _authenticate_selected_account(self):
        with self.client.session_transaction() as state:
            state.update({
                "user_id": self.user_id,
                "identity_id": self.identity_id,
                "client_id": self.f.CA,
                "context_client_id": self.f.CA,
                "access_client_id": self.f.CA,
                "client_version": self.client_version,
                "csrf": "g58-synthetic-csrf-token",
            })

    def test_core_owns_client_routes_while_hosting_is_mounted(self):
        routes = {(rule.rule, rule.endpoint)
                  for rule in self.app.url_map.iter_rules()}
        self.assertIn(("/dashboard/client/", "core_dashboard_client_home"), routes)
        self.assertIn(("/dashboard/select-account", "core_auth.select_account"), routes)
        self.assertIn(("/dashboard/client/hosting", "hosting.client_list"), routes)
        self.assertIn(("/dashboard/client/hosting/<ident>", "hosting.client_detail"), routes)
        self.assertNotIn(("/dashboard/client/", "clients.client_dashboard"), routes)
        self.assertNotIn(("/dashboard/select-account", "clients.select_account"), routes)
        manager = self.app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-hosting"], "enabled")
        self.assertEqual(manager.states["legacy-client-portal"], "disabled")
        self.assertEqual(
            self.app.extensions["47flare.dashboard.bootstrap"],
            "modular-core-dashboard-client-auth",
        )

    def test_hosting_handler_uses_core_selected_context_and_synthetic_inventory(self):
        import hosting

        with patch.object(hosting, "initialise", side_effect=AssertionError(
                "G58 composition must not initialize hosting schema")) as initializer:
            # The selected account in the Core-compatible session is the same
            # authority consumed by clients.current_client in the handler.
            self._authenticate_selected_account()
            response = self.client.get("/dashboard/client/hosting")
            foreign = self.client.get(
                f"/dashboard/client/hosting/{self.f.TWO}")

        initializer.assert_not_called()
        self.assertEqual(response.status_code, 200)
        self.assertIn("loja.example", response.get_data(as_text=True))
        self.assertNotIn("demo.example", response.get_data(as_text=True))
        self.assertEqual(foreign.status_code, 404)
        # A foreign hosting ID is rejected from the synthetic assignment table
        # before any inventory read is attempted.
        self.assertEqual(len(self.inventory_calls), 1)
        self.assertIs(self.app.config["HOSTING_INVENTORY"], self.provider)

    def test_core_client_home_receives_the_same_account_selection_port(self):
        self._authenticate_selected_account()
        self.assertIs(
            self.app.extensions.get("47flare.account_selection"),
            self.account_selection,
        )
        response = self.client.get("/dashboard/client/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("/dashboard/client/hosting", response.get_data(as_text=True))

    def test_hosting_detail_renders_with_the_legacy_lisbon_time_filter(self):
        self._authenticate_selected_account()
        response = self.client.get(
            f"/dashboard/client/hosting/{self.f.ONE}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("loja.example", response.get_data(as_text=True))
        formatted = self.app.jinja_env.filters["local_time"](
            "2026-01-15T12:00:00+00:00")
        expected = datetime.fromisoformat("2026-01-15T12:00:00+00:00").astimezone(
            ZoneInfo("Europe/Lisbon")).strftime("%d/%m/%Y %H:%M:%S %Z")
        self.assertEqual(formatted, expected)

    def test_core_client_auth_composition_fails_closed_without_explicit_host_contract(self):
        from core.dashboard import create_modular_dashboard_app

        invalid = (
            {"FLAREBO_LAB": "0", "HOSTING_INVENTORY": self.provider},
            {"FLAREBO_LAB": "1"},
        )
        for host_config in invalid:
            with self.subTest(host_config=host_config):
                with self.assertRaises(ValueError):
                    create_modular_dashboard_app(
                        secret_key="synthetic-g58-composition-key-long-enough",
                        services=self.services,
                        oauth_flow=_SyntheticFlow(
                            self.services.identity, self.services.sessions),
                        account_selection=object(),
                        include_legacy_dashboard=True,
                        include_core_client_auth_routes=True,
                        initialize_legacy_modules=False,
                        legacy_modules=("legacy-hosting",),
                        host_config=host_config,
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
