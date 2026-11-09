"""Read-only monitoring presentation within the modular Dashboard shell."""
import os
import unittest

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")

from tests.test_g48_module_monitoring import (
    G48MonitoringModuleTests, INCIDENT_ID, MonitoringProvider,
)


class G48DashboardMonitoringHTTPTests(unittest.TestCase):
    def make_app(self, *, authorized=True):
        from core.dashboard_shell import install_modular_dashboard_shell
        from datetime import datetime, timezone
        helper = G48MonitoringModuleTests()
        provider = MonitoringProvider()
        provider.status["checked_at"] = datetime.now(timezone.utc).isoformat()
        app = helper.make_app(provider=provider, authorized=authorized)
        # This test mounts the shell outside the production composition root.
        # Supply the host-owned read port explicitly, as G54 now requires.
        from core.legacy_modules.dashboard_read_model import LegacyDashboardReadModel
        app.extensions["47flare.dashboard.read_model"] = LegacyDashboardReadModel()
        install_modular_dashboard_shell(app)
        return helper.admin_client(app)

    def test_modular_domains_and_incident_use_shell_and_read_only_views(self):
        client = self.make_app()
        response = client.get("/dashboard/domains")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('href="/dashboard/domains"', html)
        self.assertIn('id="command-input"', html)
        self.assertIn("synthetic.example", html)
        self.assertNotIn('action="/dashboard/domains/alerts"', html)
        self.assertNotIn('action="/dashboard/domains/recipients"', html)
        self.assertNotIn('action="/dashboard/domains/assign"', html)

        incident = client.get("/dashboard/incidents/" + INCIDENT_ID)
        self.assertEqual(incident.status_code, 200)
        incident_html = incident.get_data(as_text=True)
        self.assertIn("synthetic.example", incident_html)
        self.assertNotIn("Synthetic account", incident_html)
        self.assertNotIn("Detalhe técnico", incident_html)

    def test_template_keeps_legacy_mutation_forms_when_read_only_flag_is_absent(self):
        from flask import render_template
        helper = G48MonitoringModuleTests()
        app = helper.make_app(provider=MonitoringProvider())
        with app.test_request_context("/legacy/domains"):
            html = render_template(
                "domains.html", checks=[{
                    "domain": "legacy.example", "scope": "external", "status": "ok",
                    "checked_at": "2026-11-09T12:00:00+00:00",
                    "alerts_enabled": False, "notify_scope": "admin",
                    "client_configured": False,
                }], csrf="synthetic", error=False, history=[], customers=[], assigned={})
        self.assertIn('action="/dashboard/domains/alerts"', html)
        self.assertIn('action="/dashboard/domains/recipients"', html)

    def test_central_permission_denial_hides_nav_and_blocks_monitoring(self):
        client = self.make_app(authorized=False)
        home = client.get("/dashboard/")
        self.assertEqual(home.status_code, 200)
        self.assertNotIn('href="/dashboard/domains"', home.get_data(as_text=True))
        self.assertEqual(client.get("/dashboard/domains").status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
