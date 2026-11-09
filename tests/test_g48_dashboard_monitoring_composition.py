"""End-to-end composition tests for the opt-in synthetic monitoring source."""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import unittest

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")

ROOT = Path(__file__).resolve().parents[1]
INCIDENT_ID = "a" * 32


class SyntheticMonitoringReadPort:
    def __init__(self):
        now = datetime.now(timezone.utc).isoformat()
        self.calls = []
        self.status = {"checked_at": now, "checks": [{
            "domain": "g48-synthetic.example", "scope": "external", "status": "ok",
            "checked_at": now, "alerts_enabled": False,
            "notify_scope": "admin", "client_configured": False,
        }]}

    def get_status(self):
        self.calls.append("status")
        return self.status

    def get_history(self):
        self.calls.append("history")
        return []

    def get_domain_context(self):
        self.calls.append("domain_context")
        return ([{"id": "b" * 32, "name": "Synthetic account"}], {})

    def get_incident(self, incident_id):
        self.calls.append(("incident", incident_id))
        return {"id": incident_id, "domain": "g48-synthetic.example",
                "client": "Synthetic account", "status": "RECOVERED",
                "is_test": True}


class _Identity:
    def current_identity(self):
        from core.contracts import Identity
        return Identity("g48-synthetic-subject", "g48-synthetic-account", "superadmin")


class _Authorization:
    def authorize(self, _request):
        from core.contracts import AuthorizationDecision
        return AuthorizationDecision(True, "synthetic_authorized")


class _Audit:
    def emit(self, _event, _fields):
        return None


class _Sessions:
    def establish(self, _identity):
        return None

    def invalidate(self):
        return None

    def renew(self):
        return False

    def expire(self):
        return None


def _services(provider=None):
    from core.contracts import CoreServices
    return CoreServices(
        identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
        sessions=_Sessions(),
        plugin_ports=({"legacy-monitoring-monitor": provider}
                      if provider is not None else {}),
    )


def _minimal_legacy_modules():
    # An empty route-module selection still mounts the mandatory Core sources.
    return frozenset()


class G48DashboardMonitoringCompositionTests(unittest.TestCase):
    def _app(self, *, include=False, provider=None, host_config=None):
        from core.dashboard import create_modular_dashboard_app
        return create_modular_dashboard_app(
            secret_key="g48-modular-monitoring-synthetic-signing-key",
            services=_services(provider), enabled_plugins=(),
            template_folder=str(ROOT / "templates"),
            include_legacy_dashboard=True,
            initialize_legacy_modules=False,
            legacy_modules=_minimal_legacy_modules(),
            host_config=host_config or {"FLAREBO_LAB": "1"},
            include_legacy_monitoring=include,
        )

    def test_default_modular_bootstrap_does_not_mount_monitoring(self):
        app = self._app(provider=SyntheticMonitoringReadPort())
        self.assertEqual(app.test_client().get("/dashboard/domains").status_code, 404)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertNotIn("legacy-monitoring", manager.states)

    def test_opt_in_requires_modular_lab_and_complete_provider(self):
        from core.dashboard import create_modular_dashboard_app
        with self.assertRaisesRegex(ValueError, "explicit modular lab host"):
            create_modular_dashboard_app(
                secret_key="g48-modular-monitoring-synthetic-signing-key",
                services=_services(SyntheticMonitoringReadPort()),
                include_legacy_monitoring=True,
            )
        with self.assertRaisesRegex(ValueError, "synthetic read port"):
            self._app(include=True, provider=None)
        with self.assertRaisesRegex(ValueError, "explicit modular lab host"):
            self._app(include=True, provider=SyntheticMonitoringReadPort(),
                      host_config={"FLAREBO_LAB": "0"})

    def test_explicit_lab_opt_in_serves_synthetic_read_routes_only(self):
        provider = SyntheticMonitoringReadPort()
        app = self._app(include=True, provider=provider)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-monitoring"], "enabled")
        client = app.test_client()
        with client.session_transaction() as session:
            session["admin_sub"] = "synthetic-admin"
            session["csrf"] = "x" * 40
        domains = client.get("/dashboard/domains")
        incident = client.get("/dashboard/incidents/" + INCIDENT_ID)
        self.assertEqual(domains.status_code, 200)
        self.assertIn(b"g48-synthetic.example", domains.data)
        self.assertEqual(incident.status_code, 200)
        self.assertIn(b"g48-synthetic.example", incident.data)
        self.assertEqual(client.post("/dashboard/domains/alerts").status_code, 404)
        self.assertEqual(client.post("/dashboard/domains/recipients").status_code, 404)
        self.assertIn("status", provider.calls)
        self.assertIn(("incident", INCIDENT_ID), provider.calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
