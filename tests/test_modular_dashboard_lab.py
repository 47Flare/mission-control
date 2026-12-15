"""Synthetic proof that existing Support routes can be hosted by Core."""
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch


class ModularDashboardLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        from test_panel import app as legacy_fixture_app, prepare
        import clients
        import support

        prepare()
        cls.legacy_app = legacy_fixture_app
        cls.clients = clients
        cls.support = support
        cls.database = legacy_fixture_app.config["CLIENTS_DB"]
        cls.app = cls._create_app()
        cls.app.config["TESTING"] = True

    @classmethod
    def _create_app(cls):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        return create_modular_dashboard_lab_app(
            secret_key="synthetic-modular-dashboard-key-32-bytes",
            clients_db=cls.database,
            template_folder=str((Path(cls.legacy_app.root_path) /
                                 cls.legacy_app.template_folder).resolve()),
            enabled_plugins={"legacy-support"},
        )

    def test_lab_factory_registers_dashboard_and_support_through_core_manager(self):
        app = self.app
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertIn("support", app.blueprints)
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-lab")
        self.assertEqual(app.extensions["47flare.dashboard.shell"], "core-host")
        self.assertIn("clients", app.blueprints)
        self.assertIn("legacy-core-foundation", manager.states)
        self.assertIn("legacy-hosting", manager.states)
        self.assertIn("legacy-domains", manager.states)
        matching = [r for r in app.url_map.iter_rules()
                    if r.rule == "/dashboard/tickets"]
        self.assertEqual(sum("GET" in r.methods for r in matching), 1)
        self.assertEqual(sum("POST" in r.methods for r in matching), 1)
        with app.test_client() as client:
            with client.session_transaction() as session:
                session.update(admin_sub="synthetic-admin", csrf="x" * 40)
            response = client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("O teu centro de operações", response.get_data(as_text=True))
        self.assertIn("Administração", response.get_data(as_text=True))
        self.assertIn("/dashboard/clients", response.get_data(as_text=True))

    def test_modular_lab_accepts_durable_synthetic_audit_sink(self):
        from core.audit_sqlite_lab import SQLiteLabAuditSink
        from core.dashboard_lab import create_modular_dashboard_lab_app

        with tempfile.TemporaryDirectory(prefix="modular-audit-lab-") as root:
            sink = SQLiteLabAuditSink("audit.sqlite", lab_root=root)
            app = create_modular_dashboard_lab_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                clients_db=self.database,
                template_folder=str((Path(self.legacy_app.root_path) /
                                     self.legacy_app.template_folder).resolve()),
                enabled_plugins={"legacy-support"}, audit_sink=sink,
            )
            self.assertIs(app.extensions["47flare.audit"], sink)
            self.assertIs(app.extensions["47flare.plugin_manager"].services.audit, sink)
            sink.emit("auth.synthetic_test", {"result": "ok", "account": "synthetic"})
            reopened = SQLiteLabAuditSink("audit.sqlite", lab_root=root)
            with closing(sqlite3.connect(reopened.path)) as db:
                event, fields = db.execute(
                    "SELECT event,fields_json FROM core_lab_audit"
                ).fetchone()
            self.assertEqual(event, "auth.synthetic_test")
            self.assertIn('"account":"synthetic"', fields)

    def test_legacy_bootstrap_delegates_blueprint_registration_to_core(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "auth.py").read_text(encoding="utf-8")
        self.assertNotIn("Flask(", source)
        self.assertIn("create_core_host_app(", source)
        self.assertNotIn("app.register_blueprint(support.bp)", source)
        for direct in (
                "app.register_blueprint(clients.bp)",
                "app.register_blueprint(hosting.bp)",
                "app.register_blueprint(activity.bp)",
                "app.register_blueprint(databases.bp)",
                "app.register_blueprint(email_manager.bp)",
                "app.register_blueprint(settings.bp)",
                "app.register_blueprint(servers.bp)",
                "app.register_blueprint(php_manager.bp)",
                "app.register_blueprint(resources.bp)",
                "app.register_blueprint(domain_manager.bp)",
                "app.register_blueprint(file_manager.bp)"):
            self.assertNotIn(direct, source)
        self.assertIn("mount_legacy_dashboard(app)", source)

    def test_legacy_support_mount_uses_shared_manager_on_host_app(self):
        from flask import Flask
        from core.dashboard import mount_legacy_support

        app = Flask("synthetic-legacy-host")
        manager = mount_legacy_support(app)
        self.assertIs(app.extensions["47flare.plugin_manager"], manager)
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertIn("support", app.blueprints)
        self.assertEqual(sum(
            rule.rule == "/dashboard/tickets" and "GET" in rule.methods
            for rule in app.url_map.iter_rules()), 1)
        with self.assertRaisesRegex(ValueError, "already mounted"):
            mount_legacy_support(app)

    def test_legacy_bootstrap_uses_shared_manager_and_session_lifecycle(self):
        import test_panel as fixture
        from core.session_lifecycle import HostSessionLifecycle
        manager = fixture.app.extensions["47flare.plugin_manager"]
        expected = {
            "legacy-core-foundation", "legacy-clients", "legacy-client-portal",
            "legacy-activity", "legacy-hosting", "legacy-servers",
            "legacy-databases", "legacy-email", "legacy-settings", "legacy-php",
            "legacy-resources", "legacy-domains", "legacy-files", "legacy-support",
            "legacy-dashboard-state", "legacy-account-backfills",
        }
        self.assertEqual(set(manager.states), expected)
        self.assertTrue(all(state == "enabled" for state in manager.states.values()))
        self.assertIs(manager.services.sessions,
                      fixture.app.extensions["47flare.core.sessions"])
        self.assertIsInstance(manager.services.sessions, HostSessionLifecycle)
        self.assertTrue(callable(manager.services.sessions._identity_writer))
        self.assertTrue(callable(manager.services.sessions._renewer))
        self.assertEqual(sum(
            rule.rule == "/dashboard/tickets" and "GET" in rule.methods
            for rule in fixture.app.url_map.iter_rules()), 1)
        self.assertIn("clients", fixture.app.blueprints)

    def test_modular_lab_uses_shared_transition_engine_with_synthetic_writer(self):
        from core.lab_auth import LabSessionLifecycle
        from core.session_lifecycle import HostSessionLifecycle
        app = self._create_app()
        lifecycle = app.extensions["47flare.plugin_manager"].services.sessions
        self.assertIsInstance(lifecycle, HostSessionLifecycle)
        self.assertNotIsInstance(lifecycle, LabSessionLifecycle)

        from core.dashboard_lab import create_modular_dashboard_lab_app
        synthetic = create_modular_dashboard_lab_app(
            secret_key="synthetic-modular-dashboard-key-32-bytes",
            clients_db=self.database,
            template_folder=str((Path(self.legacy_app.root_path) /
                                 self.legacy_app.template_folder).resolve()),
            enabled_plugins={"legacy-support"}, enable_synthetic_auth=True,
            synthetic_auth_fixtures={"admin": "synthetic-admin"},
        )
        synthetic_lifecycle = synthetic.extensions["47flare.plugin_manager"].services.sessions
        self.assertIsInstance(synthetic_lifecycle, HostSessionLifecycle)
        self.assertIsInstance(synthetic_lifecycle, LabSessionLifecycle)
        self.assertIs(type(synthetic_lifecycle).establish, HostSessionLifecycle.establish)

    def test_legacy_backfills_run_after_schemas_only_in_synthetic_mode(self):
        from flask import Flask
        from legacy_dashboard_composition import mount_legacy_dashboard

        with tempfile.TemporaryDirectory(prefix="legacy-backfills-lab-") as root:
            app = Flask("synthetic-legacy-backfills")
            app.secret_key = "synthetic-legacy-host-key-long-enough"
            app.config.update(CLIENTS_DB=str(Path(root) / "clients.sqlite"),
                              FLAREBO_LAB="1")
            manager = mount_legacy_dashboard(app)
            self.assertEqual(manager.states["legacy-account-backfills"], "enabled")
            with app.app_context(), self.clients.connect() as db:
                self.assertTrue(db.execute(
                    "SELECT 1 FROM client_permission_migrations "
                    "WHERE version='individual-client-permissions-v1'").fetchone())
                self.assertTrue(db.execute(
                    "SELECT 1 FROM user_access_migrations "
                    "WHERE version='multiuser-identities-v1'").fetchone())

        with tempfile.TemporaryDirectory(prefix="legacy-backfills-closed-") as root:
            app = Flask("synthetic-legacy-backfills-closed")
            app.secret_key = "synthetic-legacy-host-key-long-enough"
            app.config["CLIENTS_DB"] = str(Path(root) / "clients.sqlite")
            manager = mount_legacy_dashboard(app)
            self.assertEqual(manager.states["legacy-account-backfills"], "enabled")
            with app.app_context(), self.clients.connect() as db:
                self.assertEqual(db.execute(
                    "SELECT COUNT(*) FROM client_permission_migrations").fetchone()[0], 0)
                self.assertEqual(db.execute(
                    "SELECT COUNT(*) FROM user_access_migrations").fetchone()[0], 0)

    def test_modular_factory_does_not_import_auth_bootstrap(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        import builtins

        original_import = builtins.__import__
        def guarded_import(name, *args, **kwargs):
            if name == "auth":
                raise AssertionError("modular composition imported auth.py")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=guarded_import):
            app = create_modular_dashboard_lab_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                clients_db=self.database,
                template_folder=str((Path(self.legacy_app.root_path) /
                                     self.legacy_app.template_folder).resolve()),
                enabled_plugins={"legacy-support"},
            )
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-lab")

    def test_existing_admin_session_and_support_route_are_preserved(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        response = client.get("/dashboard/tickets")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Tickets", response.get_data(as_text=True))
        head = client.head("/dashboard/tickets")
        self.assertEqual(head.status_code, 200)
        self.assertEqual(head.data, b"")

    def test_core_csrf_guard_blocks_mutation_before_legacy_handler(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_sub="synthetic-admin", csrf="x" * 40)
        denied = client.post("/dashboard/tickets/notifications/read")
        self.assertEqual(denied.status_code, 400)
        accepted = client.post("/dashboard/tickets/notifications/read",
                               data={"csrf": "x" * 40})
        self.assertEqual(accepted.status_code, 303)

    def test_unauthenticated_request_is_rejected_by_core(self):
        response = self.app.test_client().get("/dashboard/tickets")
        self.assertIn(response.status_code, (401, 403))

    def test_modular_support_isolation_between_two_synthetic_clients(self):
        from datetime import datetime, timezone
        from test_panel import CA, CB

        now = datetime.now(timezone.utc).isoformat()
        ticket_a, ticket_b = "a" * 32, "b" * 32
        with self.legacy_app.app_context(), self.clients.connect() as db:
            users = {}
            for client_id in (CA, CB):
                membership = db.execute(
                    "SELECT user_id FROM user_client_memberships "
                    "WHERE client_id=? AND active=1 ORDER BY user_id LIMIT 1",
                    (client_id,),
                ).fetchone()
                self.assertIsNotNone(membership)
                users[client_id] = membership["user_id"]
                db.execute(
                    "INSERT INTO user_client_ticket_permissions "
                    "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                    "VALUES(?,?,1,1,?,'g34-synthetic-test') "
                    "ON CONFLICT(user_id,client_id) DO UPDATE SET "
                    "can_view=1,can_manage=1,updated_at=excluded.updated_at",
                    (membership["user_id"], client_id, now),
                )
            for ticket_id, owner, subject in (
                    (ticket_a, CA, "Synthetic account A only"),
                    (ticket_b, CB, "Synthetic account B only")):
                db.execute(
                    "INSERT INTO tickets "
                    "(id,owner_client_id,subject,service,priority,status,created_by_user_id,"
                    "created_at,updated_at) VALUES(?,?,?,'other','normal','open',?,?,?)",
                    (ticket_id, owner, subject, users[owner], now, now),
                )

        def client_for(client_id, subject):
            client = self.app.test_client()
            with client.session_transaction() as session:
                session.update(client_id=client_id, client_sub=subject,
                               client_version=1, csrf="g34-synthetic-csrf-token-00000001")
            return client

        client_a = client_for(CA, "subject-a")
        client_b = client_for(CB, "subject-b")
        response_a = client_a.get("/dashboard/tickets")
        self.assertEqual(response_a.status_code, 200)
        self.assertIn(b"Synthetic account A only", response_a.data)
        self.assertNotIn(b"Synthetic account B only", response_a.data)
        self.assertEqual(client_a.get(f"/dashboard/tickets/{ticket_a}").status_code, 200)
        self.assertEqual(client_b.get(f"/dashboard/tickets/{ticket_b}").status_code, 200)
        self.assertEqual(client_b.get(f"/dashboard/tickets/{ticket_a}").status_code, 404)

    def test_modular_support_delegation_is_one_hop_and_revocable(self):
        from datetime import datetime, timezone
        from test_panel import CA, CB

        now = datetime.now(timezone.utc).isoformat()
        ticket_id = "c" * 32
        with self.legacy_app.app_context(), self.clients.connect() as db:
            user_b = db.execute(
                "SELECT user_id FROM user_client_memberships "
                "WHERE client_id=? AND active=1 ORDER BY user_id LIMIT 1", (CB,)
            ).fetchone()["user_id"]
            identity_b = db.execute(
                "SELECT id FROM user_identities WHERE user_id=? AND provider='google' "
                "AND subject='subject-b' LIMIT 1", (user_b,)
            ).fetchone()["id"]
            db.execute(
                "INSERT INTO user_client_ticket_permissions "
                "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g34-delegation-test') "
                "ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=1,can_manage=0",
                (user_b, CB, now),
            )
            db.execute(
                "INSERT INTO client_ticket_delegations "
                "(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'g34-delegation-test') "
                "ON CONFLICT(owner_client_id,delegate_client_id) DO UPDATE SET "
                "can_view=1,can_manage=0,updated_at=excluded.updated_at",
                (CA, CB, now),
            )
            db.execute(
                "INSERT INTO tickets "
                "(id,owner_client_id,subject,service,priority,status,created_by_user_id,"
                "created_at,updated_at) VALUES(?,?,?,'other','normal','open',?,?,?)",
                (ticket_id, CA, "Delegated synthetic ticket", user_b, now, now),
            )

        delegate = self.app.test_client()
        with delegate.session_transaction() as session:
            session.update(user_id=user_b, identity_id=identity_b, client_id=CB,
                           client_sub="subject-b", client_version=1,
                           context_client_id=CA, access_client_id=CB,
                           csrf="g34-synthetic-csrf-token-00000002")
        self.assertEqual(delegate.get(f"/dashboard/tickets/{ticket_id}").status_code, 200)
        with self.legacy_app.app_context(), self.clients.connect() as db:
            db.execute("DELETE FROM client_ticket_delegations "
                       "WHERE owner_client_id=? AND delegate_client_id=?", (CA, CB))
        self.assertIn(delegate.get(f"/dashboard/tickets/{ticket_id}").status_code,
                      (401, 403, 404))

    def test_modular_dashboard_factory_composes_four_specialized_plugins_explicitly(self):
        from core.dashboard import create_modular_dashboard_app
        from core.contracts import CoreConfig
        specialized_plugins = {"filer", "maily", "sql-eler", "ticker"}
        from test_core_plugin_catalog import _services

        app = create_modular_dashboard_app(
            secret_key="synthetic-modular-dashboard-key-32-bytes",
            services=_services(maily=True),
            enabled_plugins=specialized_plugins,
            config=CoreConfig(values={"sql-eler": {"provider_enabled": False}}),
            allow_source_tree=True,
        )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager._instances), specialized_plugins)
        self.assertTrue(all(manager.states[name] == "enabled"
                            for name in specialized_plugins))
        self.assertEqual(manager.states["hosting"], "disabled")
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-core")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_modular_dashboard_factory_with_core_only_has_no_plugin_routes(self):
        from core.dashboard import create_modular_dashboard_app
        from test_core_plugin_catalog import _services

        app = create_modular_dashboard_app(
            secret_key="synthetic-modular-dashboard-key-32-bytes",
            services=_services(),
        )
        self.assertEqual(app.extensions["47flare.plugin_manager"]._instances, {})
        self.assertEqual(set(app.extensions["47flare.plugin_manager"].states), set())
        self.assertEqual(len(list(app.url_map.iter_rules())), 2)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_modular_dashboard_can_compose_legacy_interfaces_without_auth_bootstrap(self):
        import builtins
        import sys
        from core.dashboard import create_modular_dashboard_app
        from core.legacy_adapters import (LegacyAudit, LegacyAuthorization,
                                          LegacySessionIdentity)
        from core.plugin_sources import TRUSTED_CORE_PLUGINS
        from test_core_plugin_catalog import _services
        from dataclasses import replace

        original_import = builtins.__import__
        auth_loaded_before = "auth" in sys.modules
        def guarded_import(name, *args, **kwargs):
            if name == "auth":
                raise AssertionError("modular Dashboard imported auth.py")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=guarded_import):
            services = replace(
                _services(maily=True), identity=LegacySessionIdentity(),
                authorization=LegacyAuthorization(), audit=LegacyAudit())
            app = create_modular_dashboard_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                services=services,
                # The legacy composition already owns the Hosting routes; do
                # not mount the optional replacement package on the same URLs.
                enabled_plugins=TRUSTED_CORE_PLUGINS - {"hosting"},
                host_config={"FLAREBO_LAB": "1",
                             "CLIENTS_DB": self.database},
                template_folder=str((Path(self.legacy_app.root_path) /
                                     self.legacy_app.template_folder).resolve()),
                include_legacy_dashboard=True,
                initialize_legacy_modules=False,
                allow_source_tree=True,
            )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertIs(manager.services.identity, services.identity)
        self.assertIs(manager.services.authorization, services.authorization)
        self.assertEqual(app.extensions["47flare.dashboard.bootstrap"],
                         "modular-core-dashboard")
        self.assertIn("clients", app.blueprints)
        self.assertIn("support", app.blueprints)
        self.assertEqual(manager.states["legacy-support"], "enabled")
        self.assertEqual(manager.states["legacy-core-foundation"], "enabled")
        self.assertTrue(all(manager.states.get(plugin_id) == "enabled"
                            for plugin_id in (
                                "legacy-core-foundation", "legacy-clients",
                                "legacy-client-portal", "legacy-hosting", "legacy-servers",
                                "legacy-databases", "legacy-php", "legacy-resources",
                                "legacy-domains", "legacy-support", "legacy-activity",
                                "legacy-dashboard-state")), manager.states)
        self.assertEqual({name for name, state in manager.states.items()
                          if state == "disabled"},
                         {"legacy-email", "legacy-settings", "legacy-files",
                          "legacy-account-backfills", "hosting"})
        self.assertEqual({name for name in TRUSTED_CORE_PLUGINS - {"hosting"}
                          if manager.states.get(name) == "enabled"},
                         TRUSTED_CORE_PLUGINS - {"hosting"})
        self.assertEqual("auth" in sys.modules, auth_loaded_before)
        with app.test_client() as client:
            with client.session_transaction() as session:
                session.update(admin_sub="synthetic-admin", csrf="x" * 40)
            response = client.get("/dashboard/")
            preferences = client.get("/dashboard/preferences.js")
            from flask import Response
            with patch("core.dashboard_shell.send_from_directory",
                       return_value=Response("/* synthetic client styles */", mimetype="text/css")) as serve:
                client_css = client.get("/dashboard/client-experience.css")
            with client.session_transaction() as session:
                session.clear()
            anonymous_preferences = client.get("/dashboard/preferences.js")
            anonymous_css = client.get("/dashboard/client-experience.css")
            anonymous = client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("/ Administração", response.get_data(as_text=True))
        self.assertIn("command-input", response.get_data(as_text=True))
        self.assertEqual(preferences.status_code, 200)
        self.assertEqual(client_css.status_code, 200)
        self.assertTrue(client_css.content_type.startswith("text/css"))
        self.assertEqual(client_css.headers.get("X-Content-Type-Options"), "nosniff")
        client_css_csp = client_css.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", client_css_csp)
        self.assertIn("style-src 'unsafe-inline'", client_css_csp)
        self.assertIn("base-uri 'none'", client_css_csp)
        self.assertIn("frame-ancestors 'none'", client_css_csp)
        serve.assert_called_once_with(
            Path(__file__).resolve().parents[1] / "static",
            "client-experience.css", mimetype="text/css")
        self.assertEqual(anonymous_preferences.status_code, 401)
        self.assertEqual(anonymous_css.status_code, 401)
        self.assertEqual(anonymous.status_code, 401)

    def test_modular_dashboard_refuses_legacy_initializers_outside_lab(self):
        from core.dashboard import create_modular_dashboard_app
        from test_core_plugin_catalog import _services

        with self.assertRaisesRegex(ValueError, "explicit lab mode"):
            create_modular_dashboard_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                services=_services(), enabled_plugins=(),
                include_legacy_dashboard=True, initialize_legacy_modules=True,
                host_config={"FLAREBO_LAB": "0"},
            )

    def test_local_bootstrap_selector_preserves_legacy_default_and_synthetic_oauth(self):
        root = Path(__file__).resolve().parents[1]
        previous_env = {key: os.environ.get(key) for key in
                        ("FLAREBO_LAB", "FLAREBO_BOOTSTRAP", "FLAREBO_ADMIN_EMAIL")}
        socket_methods = (socket.create_connection, socket.socket.connect,
                          socket.socket.connect_ex, subprocess.Popen)
        original_path = list(sys.path)
        os.environ["FLAREBO_LAB"] = "1"
        os.environ["FLAREBO_ADMIN_EMAIL"] = "admin@example.test"
        try:
            os.environ.pop("FLAREBO_BOOTSTRAP", None)
            runner = (root / "dev" / "run_local.py").read_text(encoding="utf-8")
            self.assertIn('os.environ.get("FLAREBO_BOOTSTRAP", "legacy")', runner)
            self.assertIn('app = _legacy_app() if bootstrap == "legacy" else _modular_app()',
                          runner)

            os.environ["FLAREBO_BOOTSTRAP"] = "modular"
            import builtins
            original_import = builtins.__import__

            def reject_legacy_bootstrap(name, *args, **kwargs):
                if name == "auth":
                    raise AssertionError("modular runner imported auth.py")
                return original_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=reject_legacy_bootstrap):
                namespace = runpy.run_path(str(root / "dev" / "run_local.py"))
            app = namespace["app"]
            self.assertEqual(app.extensions["47flare.dashboard.bootstrap"], "modular-lab")
            self.assertEqual(app.extensions["47flare.dashboard.shell"], "core-host")
            runner_client = app.test_client()
            login = runner_client.get("/__fixture/admin", follow_redirects=True)
            home = runner_client.get("/dashboard/")
            self.assertEqual(login.status_code, 200)
            self.assertEqual(home.status_code, 200)
            self.assertIn("Administração", home.get_data(as_text=True))
            self.assertIn("/dashboard/clients", home.get_data(as_text=True))
            self.assertIn("/dashboard/logout", home.get_data(as_text=True))
            with runner_client.session_transaction() as session:
                admin_csrf = session["csrf"]
            self.assertEqual(runner_client.post(
                "/dashboard/quick-actions", data={
                    "csrf": admin_csrf, "tool": "/dashboard/clients", "action": "pin",
                }).status_code, 303)
            self.assertIn("/dashboard/clients", runner_client.get(
                "/dashboard/").get_data(as_text=True))

            # The runner fixture uses the Core OAuth state/session path and the
            # same shell for a client; it does not redirect the home request.
            client_browser = app.test_client()
            client_login = client_browser.get("/__fixture/client", follow_redirects=True)
            client_home = client_browser.get("/dashboard/")
            self.assertEqual(client_login.status_code, 200)
            self.assertEqual(client_home.status_code, 200)
            self.assertIn("A tua conta 47Flare", client_home.get_data(as_text=True))
            self.assertEqual(client_home.request.path, "/dashboard/")
            client_html = client_home.get_data(as_text=True)
            self.assertIn("/dashboard/tickets", client_html)
            self.assertNotIn("/dashboard/clients", client_html)
            self.assertEqual(client_browser.get("/dashboard/tickets").status_code, 200)
            self.assertEqual(client_browser.get("/dashboard/clients").status_code, 403)
            with client_browser.session_transaction() as session:
                client_csrf = session["csrf"]
            self.assertEqual(client_browser.post(
                "/dashboard/quick-actions", data={
                    "csrf": client_csrf, "tool": "/dashboard/tickets", "action": "pin",
                }).status_code, 303)

            client_b_browser = app.test_client()
            client_b_browser.get("/__fixture/client-b", follow_redirects=True)
            self.assertEqual(client_b_browser.get(
                "/dashboard/tickets/" + "e" * 32).status_code, 404)

            delegate_browser = app.test_client()
            delegate_login = delegate_browser.get(
                "/__fixture/delegate", follow_redirects=True)
            self.assertEqual(delegate_login.status_code, 200,
                             delegate_login.get_data(as_text=True))
            self.assertEqual(delegate_browser.get("/dashboard/").status_code, 200,
                             delegate_browser.get("/dashboard/").get_data(as_text=True))
            selector = delegate_browser.get("/dashboard/select-account")
            self.assertEqual(selector.status_code, 200)
            with delegate_browser.session_transaction() as session:
                delegation_csrf = session["csrf"]
            wrong_context = delegate_browser.post(
                "/dashboard/select-account", data={
                    "csrf": delegation_csrf, "context_client_id": "b" * 32,
                    "access_client_id": "d" * 32,
                })
            self.assertEqual(wrong_context.status_code, 403)
            selected_context = delegate_browser.post(
                "/dashboard/select-account", data={
                    "csrf": delegation_csrf, "context_client_id": "a" * 32,
                    "access_client_id": "d" * 32,
                })
            self.assertEqual(selected_context.status_code, 303)
            self.assertEqual(delegate_browser.get("/dashboard/tickets").status_code, 200)
            with delegate_browser.session_transaction() as session:
                delegated_csrf = session["csrf"]
            self.assertEqual(delegate_browser.post(
                "/dashboard/quick-actions", data={
                    "csrf": delegated_csrf, "tool": "/dashboard/tickets", "action": "pin",
                }).status_code, 303)
            import clients
            with app.app_context(), clients.connect() as db:
                delegated_user = db.execute(
                    "SELECT user_id FROM user_identities "
                    "WHERE subject='synthetic-delegate-subject'"
                ).fetchone()["user_id"]
                self.assertTrue(db.execute(
                    "SELECT 1 FROM dashboard_pins WHERE principal=? AND context_id=? "
                    "AND access_id=? AND tool_path=?",
                    (delegated_user, "a" * 32, "d" * 32, "/dashboard/tickets"),
                ).fetchone())
                db.execute(
                    "UPDATE client_ticket_delegations SET can_view=0,can_manage=0 "
                    "WHERE owner_client_id=? AND delegate_client_id=?",
                    ("a" * 32, "d" * 32),
                )
            self.assertEqual(delegate_browser.get("/dashboard/tickets").status_code, 403)

            expired_browser = app.test_client()
            expired_browser.get("/__fixture/client", follow_redirects=True)
            with expired_browser.session_transaction() as session:
                session["_lab_auth_expires_at"] = 0
            self.assertEqual(expired_browser.get("/dashboard/").status_code, 401)

            replay_browser = app.test_client()
            start = replay_browser.get("/__lab/login/admin")
            self.assertEqual(start.status_code, 303)
            callback_url = start.headers["Location"]
            self.assertEqual(replay_browser.get(callback_url).status_code, 303)
            replay = replay_browser.get(callback_url)
            self.assertEqual(replay.status_code, 400)
            self.assertEqual(replay.get_json()["error"], "invalid_state")
            self.assertEqual(replay_browser.get(
                "/__lab/callback?state=invalid-state&code=lab:admin").status_code, 400)

            escalation_browser = app.test_client()
            client_start = escalation_browser.get("/__lab/login/client")
            from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
            callback = urlsplit(client_start.headers["Location"])
            query = dict(parse_qsl(callback.query))
            _prefix, _fixture, proof = query["code"].split(":")
            query["code"] = "lab:admin:" + proof
            forged_callback = urlunsplit((callback.scheme, callback.netloc, callback.path,
                                          urlencode(query), callback.fragment))
            self.assertEqual(escalation_browser.get(forged_callback).status_code, 400)
            self.assertEqual(escalation_browser.get("/dashboard/").status_code, 401)

            renewal_browser = app.test_client()
            renewal_browser.get("/__fixture/admin", follow_redirects=True)
            with renewal_browser.session_transaction() as session:
                original_csrf = session["csrf"]
                old_expiry = session["_lab_auth_expires_at"]
            self.assertEqual(renewal_browser.post("/auth/session/renew").status_code, 400)
            renewed = renewal_browser.post(
                "/auth/session/renew", data={"csrf": original_csrf})
            self.assertEqual(renewed.status_code, 200)
            with renewal_browser.session_transaction() as session:
                self.assertNotEqual(session["csrf"], original_csrf)
                self.assertGreater(session["_lab_auth_expires_at"], old_expiry)

            logout_browser = app.test_client()
            logout_browser.get("/__fixture/admin", follow_redirects=True)
            self.assertEqual(logout_browser.post("/dashboard/logout").status_code, 400)
            with logout_browser.session_transaction() as session:
                logout_csrf = session["csrf"]
            self.assertEqual(logout_browser.post(
                "/dashboard/logout", data={"csrf": logout_csrf}).status_code, 303)
            self.assertEqual(logout_browser.get("/dashboard/").status_code, 401)
            response = app.test_client().get("/auth/google/callback")
            self.assertEqual(response.status_code, 403)
            self.assertIn("OAuth real desativado", response.get_data(as_text=True))
        finally:
            (socket.create_connection, socket.socket.connect,
             socket.socket.connect_ex, subprocess.Popen) = socket_methods
            sys.path[:] = original_path
            for key, value in previous_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

