"""Synthetic contracts for the optional Core monitoring read module."""
import os
from datetime import datetime, timezone
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


ROOT = Path(__file__).resolve().parents[1]
INCIDENT_ID = "c" * 32
NOW = datetime.now(timezone.utc).isoformat()


class MonitoringProvider:
    def __init__(self):
        self.calls = []
        self.status = {"checked_at": NOW, "checks": [{
            "domain": "synthetic.example", "scope": "external", "status": "ok",
            "checked_at": NOW, "alerts_enabled": False, "notify_scope": "admin",
            "client_configured": False,
        }]}
        self.history = [{"id": INCIDENT_ID, "domain": "synthetic.example",
                         "status": "RECOVERED", "confirmed_at": NOW,
                         "is_test": True}]
        self.incident = {"id": INCIDENT_ID, "domain": "synthetic.example",
                         "client": "Synthetic account", "status": "RECOVERED",
                         "is_test": True, "first_failure_at": NOW,
                         "confirmed_at": NOW, "recovered_at": NOW,
                         "duration_seconds": 12, "error": None}
        self.customers = [{"id": "a" * 32, "name": "Synthetic account"}]
        self.assigned = {}
        self.error = None

    def _call(self, name, *args):
        self.calls.append((name, *args))
        if self.error:
            raise self.error

    def get_status(self):
        self._call("get_status")
        return self.status

    def get_history(self):
        self._call("get_history")
        return self.history

    def get_domain_context(self):
        self._call("get_domain_context")
        return self.customers, self.assigned

    def get_incident(self, incident_id):
        self._call("get_incident", incident_id)
        return self.incident


class SyntheticServices:
    def __init__(self, provider=None, *, authorized=True, role="superadmin",
                 permission_grants=(), authorization_service=None):
        from core.contracts import AuthorizationDecision, Identity
        self.identity = Mock(current_identity=Mock(return_value=Identity(
            "synthetic-subject", "synthetic-account", role)))
        self.authorization = Mock()
        grants = frozenset(permission_grants)

        def authorize(request):
            allowed = (authorized if role == "superadmin"
                       else request.permission in grants)
            return AuthorizationDecision(allowed)

        self.authorization.authorize.side_effect = authorize
        if authorization_service is not None:
            self.authorization = authorization_service
        self.audit = Mock()
        self.client_context = None
        self.hosting_context = None
        self.plugin_ports = ({"legacy-monitoring-monitor": provider}
                             if provider is not None else {})


class HealthyPeerPlugin:
    def register(self, context):
        from flask import Blueprint
        self.blueprint = Blueprint("synthetic_peer", __name__)
        self.blueprint.add_url_rule("/health/synthetic", "health",
                                    lambda: "ok", methods=["GET"])
        context.add_blueprint(self.blueprint,
                              policies={"health": {"GET": "health:view"}})

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class G48MonitoringModuleTests(unittest.TestCase):
    def make_app(self, *, enabled=True, provider=None, authorized=True,
                 include_source=True, role="superadmin", permission_grants=(),
                 authorization_service=None):
        from core.app import create_core_app
        from core.csrf import SessionCSRF
        from legacy_dashboard_composition import legacy_monitoring_sources

        sources = list(legacy_monitoring_sources() if include_source else ())
        from core.contracts import CORE_API_VERSION, PluginManifest
        from core.plugins import PluginSource
        sources.append(PluginSource(
            manifest=PluginManifest(
                name="synthetic-peer", version="1.0.0",
                entrypoint="tests.test_g48_module_monitoring:HealthyPeerPlugin",
                api_min=CORE_API_VERSION, api_max=CORE_API_VERSION),
            loader=HealthyPeerPlugin,
        ))
        enabled_plugins = {"synthetic-peer"}
        if enabled:
            enabled_plugins.add("legacy-monitoring")
        return create_core_app(
            secret_key="synthetic-g48-session-signing-key",
            services=SyntheticServices(provider, authorized=authorized, role=role,
                                       permission_grants=permission_grants,
                                       authorization_service=authorization_service),
            sources=sources,
            enabled_plugins=enabled_plugins,
            trusted_plugins=("legacy-monitoring", "synthetic-peer"),
            csrf_protector=SessionCSRF(session_token_key="csrf",
                                       form_token_fields=("csrf",)),
            template_folder=str(ROOT / "templates"),
        )

    def admin_client(self, app):
        client = app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        return client

    def test_domains_and_incident_render_existing_templates_from_required_port(self):
        provider = MonitoringProvider()
        app = self.make_app(provider=provider)
        client = self.admin_client(app)

        domains = client.get("/dashboard/domains")
        self.assertEqual(domains.status_code, 200)
        self.assertIn(b"synthetic.example", domains.data)
        self.assertNotIn(b"Synthetic account", domains.data)
        incident = client.get("/dashboard/incidents/" + INCIDENT_ID)
        self.assertEqual(incident.status_code, 200)
        self.assertNotIn(b"Synthetic account", incident.data)
        self.assertEqual(provider.calls, [
            ("get_status",), ("get_history",), ("get_domain_context",),
            ("get_incident", INCIDENT_ID),
        ])
        policies = app.extensions["47flare.plugin_manager"]._route_policies
        for endpoint in ("legacy_monitoring.domains", "legacy_monitoring.incident"):
            self.assertEqual(policies[(endpoint, "GET")], "admin:monitoring-view")
            self.assertEqual(policies[(endpoint, "HEAD")], "admin:monitoring-view")
        self.assertEqual(app.view_functions["legacy_monitoring.domains"].__name__,
                         "domains")

    def test_domains_template_context_requires_read_only_presentation(self):
        from unittest.mock import patch

        app = self.make_app(provider=MonitoringProvider())
        client = self.admin_client(app)
        captured = {}

        def capture_context(template, **context):
            captured.update(template=template, **context)
            return "synthetic read-only template"

        with patch("core.legacy_modules.monitoring.render_template",
                   side_effect=capture_context):
            response = client.get("/dashboard/domains")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(captured["template"], "domains.html")
        self.assertIs(captured["read_only"], True)
        self.assertEqual(captured["checks"][0]["domain"], "synthetic.example")

    def test_read_policy_denies_unauthorized_identity_and_gets_need_no_csrf(self):
        app = self.make_app(provider=MonitoringProvider(), authorized=False)
        client = self.admin_client(app)
        self.assertEqual(client.get("/dashboard/domains").status_code, 403)

    def test_client_with_monitoring_view_grant_is_denied_before_provider_call(self):
        from core.contracts import AuthorizationRequest, Identity
        from core.legacy_adapters import LegacyAuthorization

        for role in ("client", "delegated"):
            with self.subTest(role=role):
                provider = MonitoringProvider()
                authorization = LegacyAuthorization()
                identity = Identity("synthetic-subject", "synthetic-account", role)
                with patch("clients.require_client_module", return_value=None):
                    # Establish the exact legacy grant that exposed the former
                    # monitoring:view policy to non-admin identities.
                    granted = authorization.authorize(AuthorizationRequest(
                        identity=identity, permission="monitoring:view"))
                self.assertTrue(granted.allowed)
                app = self.make_app(provider=provider, role=role,
                                    authorization_service=authorization)
                client = self.admin_client(app)
                with patch("clients.require_client_module", return_value=None):
                    self.assertEqual(client.get("/dashboard/domains").status_code, 403)
                    self.assertEqual(
                        client.get("/dashboard/incidents/" + INCIDENT_ID).status_code,
                        403)
                self.assertEqual(provider.calls, [])

    def test_provider_is_mandatory_and_missing_source_is_individual(self):
        app = self.make_app(provider=None)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-monitoring"], "failed")
        self.assertNotIn("legacy_monitoring", app.blueprints)
        self.assertEqual(manager.states["synthetic-peer"], "enabled")
        self.assertEqual(app.test_client().get("/health/synthetic").status_code, 200)

        absent = self.make_app(provider=MonitoringProvider(), include_source=False)
        absent_manager = absent.extensions["47flare.plugin_manager"]
        self.assertEqual(absent_manager.states["legacy-monitoring"], "missing")
        self.assertEqual(absent_manager.states["synthetic-peer"], "enabled")
        self.assertEqual(absent.test_client().get("/core/health").status_code, 200)
        self.assertNotIn("/dashboard/domains", {
            rule.rule for rule in absent.url_map.iter_rules()})

    def test_disabled_module_has_no_routes_and_host_remains_available(self):
        app = self.make_app(enabled=False, provider=MonitoringProvider())
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-monitoring"], "disabled")
        self.assertEqual(manager.states["synthetic-peer"], "enabled")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(app.test_client().get("/dashboard/domains").status_code, 404)

    def test_stale_and_unavailable_domain_data_render_predictable_503(self):
        provider = MonitoringProvider()
        provider.status = {"checked_at": "2000-01-01T00:00:00+00:00", "checks": []}
        app = self.make_app(provider=provider)
        response = self.admin_client(app).get("/dashboard/domains")
        self.assertEqual(response.status_code, 503)
        self.assertIn("indisponível".encode(), response.data)

        provider.status = {"checked_at": NOW, "checks": []}
        provider.error = OSError("synthetic provider unavailable")
        response = self.admin_client(self.make_app(provider=provider)).get(
            "/dashboard/domains")
        self.assertEqual(response.status_code, 503)

    def test_invalid_or_unavailable_incidents_are_404_without_fallback(self):
        provider = MonitoringProvider()
        app = self.make_app(provider=provider)
        client = self.admin_client(app)
        self.assertEqual(client.get("/dashboard/incidents/not-an-id").status_code, 404)
        self.assertNotIn(("get_incident", "not-an-id"), provider.calls)

        provider.error = OSError("synthetic provider unavailable")
        self.assertEqual(client.get("/dashboard/incidents/" + INCIDENT_ID).status_code,
                         404)

    def test_only_read_routes_are_mounted(self):
        app = self.make_app(provider=MonitoringProvider())
        routes = {(rule.rule, method) for rule in app.url_map.iter_rules()
                  for method in rule.methods}
        self.assertIn(("/dashboard/domains", "GET"), routes)
        self.assertIn(("/dashboard/incidents/<incident_id>", "GET"), routes)
        self.assertFalse(any(route == "/dashboard/domains" and method == "POST"
                             for route, method in routes))
        for path in ("/dashboard/domains/alerts", "/dashboard/domains/recipients",
                     "/dashboard/domains/assign"):
            self.assertFalse(any(route == path for route, _ in routes))

    def test_legacy_default_does_not_double_register_auth_owned_routes(self):
        from flask import Flask
        from legacy_dashboard_composition import (legacy_dashboard_sources,
                                                  legacy_monitoring_sources)

        app = Flask("g48-no-default-monitoring")
        names = {source.manifest.name for source in legacy_dashboard_sources(app)}
        self.assertNotIn("legacy-monitoring", names)
        self.assertEqual([source.manifest.name for source in legacy_monitoring_sources()],
                         ["legacy-monitoring"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
