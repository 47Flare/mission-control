"""Black-box G47/G48 comparisons with matched synthetic access contexts."""
import json
import hashlib
import os
import runpy
import sqlite3
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

PRISM_ROOT = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ.get("G48_TARGET_ROOT", PRISM_ROOT)).resolve()
if os.environ.get("G48_TARGET_ROOT"):
    # Run the product under test from the integrated worktree while keeping
    # Prism's frozen comparator and fixture files as the evidence reference.
    import sys
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    import core
    core.__path__.append(str(PRISM_ROOT / "core"))
    import importlib.util
    comparator_path = PRISM_ROOT / "core" / "composition_parity.py"
    comparator_spec = importlib.util.spec_from_file_location(
        "core.composition_parity", comparator_path)
    comparator_module = importlib.util.module_from_spec(comparator_spec)
    sys.modules["core.composition_parity"] = comparator_module
    comparator_spec.loader.exec_module(comparator_module)

from core.composition_parity import (compare_http_evidence,
                                     functional_evidence_from_content,
                                     snapshot_composition)

BASELINE_FILE = PRISM_ROOT / "tests" / "fixtures" / "g48_http_baseline.json"
TICKET_ID = "e" * 32
INCIDENT_ID = "c" * 32
SERVICES = "g48-synthetic-monitor-hosting-tickets-v1"
CLIENT_IDS = {"client_a": "a" * 32, "client_b": "b" * 32,
              "delegate": "d" * 32}
PROFILES = {
    "admin": {"permissions": ["superadmin"], "context": "global"},
    "client_a": {"permissions": ["tickets:view"], "context": "account-a"},
    "client_b": {"permissions": [], "context": "account-b"},
    "delegate": {"permissions": ["tickets:view", "delegation:account-a"],
                 "context": "owner-a/access-delegate"},
}


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.paths = set()

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href", "")
            if isinstance(href, str) and href.startswith("/dashboard"):
                self.paths.add(href)


class G48BlackBoxParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        import test_panel as fixture
        cls.fixture = fixture
        import auth
        cls.original_auth_monitor_command = auth.monitor_command
        lab_root = Path(os.environ.get("FLAREBO_LAB_ROOT", ROOT / "devdata"))
        if not lab_root.is_absolute() or not lab_root.is_dir() or lab_root.is_symlink():
            raise RuntimeError("FLAREBO_LAB_ROOT must be an existing local directory")
        cls.backup_dir = tempfile.TemporaryDirectory(prefix="g48-legacy-backup-",
                                                      dir=str(lab_root))
        cls.legacy_db = fixture.app.config["CLIENTS_DB"]
        cls.backup_db = str(Path(cls.backup_dir.name) / "before.sqlite")
        source = sqlite3.connect(cls.legacy_db)
        backup = sqlite3.connect(cls.backup_db)
        try:
            source.backup(backup)
        finally:
            backup.close()
            source.close()

        previous = os.environ.get("FLAREBO_BOOTSTRAP")
        try:
            fixture.prepare()
            cls.apps = {"legacy": fixture.app}
            os.environ["FLAREBO_BOOTSTRAP"] = "modular"
            runner = runpy.run_path(str(ROOT / "dev" / "run_local.py"),
                                    run_name="g48_http_modular_runner")
            cls.apps["modular"] = runner["app"]
        finally:
            if previous is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = previous

        if os.environ.get("G48_INCLUDE_LEGACY_MONITORING") == "1":
            cls.apps["modular"] = cls._create_opt_in_monitoring_app(
                cls.apps["modular"])

        cls.monitor_events = []
        cls.monitor_state = {"loja.example": {"alerts_enabled": False,
                                             "notify_scope": "admin"}}
        cls.monitor_provider = cls.make_monitor_provider()
        cls.original_app_config = {
            app: {
                key: (key in app.config, app.config.get(key))
                for key in ("MONITOR_COMMAND", "HOSTING_INVENTORY")
            }
            for app in cls.apps.values()
        }
        cls.original_app_extension = {
            app: app.extensions.get("47flare.g48.synthetic_services")
            for app in cls.apps.values()
        }
        cls._seed_access_and_ticket_fixture()
        cls._install_synthetic_services()
        cls.capture = cls._capture_http_evidence()
        if os.environ.get("G48_REPORT_FIXTURE_PROVENANCE") == "1":
            print("G48 fixture provenance:", json.dumps(
                cls._fixture_provenance(), sort_keys=True))
        output = os.environ.get("G48_HTTP_CAPTURE_OUTPUT")
        if output:
            target = Path(output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(cls.capture, ensure_ascii=False,
                                         indent=2) + "\n", encoding="utf-8")
        if os.environ.get("G48_WRITE_HTTP_BASELINE") == "1":
            BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
            BASELINE_FILE.write_text(json.dumps(cls.capture, ensure_ascii=False,
                                                indent=2) + "\n", encoding="utf-8")
        structure_output = os.environ.get("G48_STRUCTURE_CAPTURE_OUTPUT")
        if structure_output:
            snapshots = {
                name: snapshot_composition(
                    app, navigation=cls._navigation_for_bootstrap(name))
                for name, app in cls.apps.items()
            }
            target = Path(structure_output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(snapshots, ensure_ascii=False,
                                         indent=2) + "\n", encoding="utf-8")

    @classmethod
    def _navigation_for_bootstrap(cls, bootstrap):
        cases = cls.capture["cases"]
        result = {}
        for role, profile in (("admin", "admin"), ("client", "client_a")):
            match = next((case for case in cases
                          if case["bootstrap"] == bootstrap
                          and case["profile"] == profile
                          and case["group"] == "navigation"
                          and case["method"] == "GET"), None)
            if match:
                result[role] = match["navigation"]
        return result

    @classmethod
    def _fixture_provenance(cls):
        import sys

        def source(module):
            path = Path(module.__file__).resolve()
            return {"path": str(path),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest().upper()}

        result = {"test_panel": source(cls.fixture)}
        legacy_composition = sys.modules.get("legacy_dashboard_composition")
        if legacy_composition is not None:
            result["legacy_dashboard_composition"] = source(legacy_composition)
        result["activity_activation"] = {}
        for name, app in cls.apps.items():
            manager = app.extensions.get("47flare.plugin_manager")
            if manager is None:
                continue
            activity_source = manager.sources.get("legacy-activity")
            result["activity_activation"][name] = {
                "state": manager.states.get("legacy-activity"),
                "diagnostic_code": manager.diagnostics.get(
                    "legacy-activity", {}).get("code"),
                "error_type": manager.diagnostics.get(
                    "legacy-activity", {}).get("error_type"),
                "source_port_keys": list(activity_source.port_keys)
                if activity_source else None,
                "host_port_available": "legacy-activity" in manager._plugin_ports,
            }
        return result

    @classmethod
    def _create_opt_in_monitoring_app(cls, default_app):
        """Recompose the same synthetic modular database with monitoring opted in."""
        from core.audit_sqlite_lab import SQLiteLabAuditSink
        import core.dashboard_lab as dashboard_lab

        database = default_app.config["CLIENTS_DB"]
        lab_root = str(Path(database).parent)
        provider = cls.make_monitoring_read_port()
        original_factory = dashboard_lab.create_modular_dashboard_app

        def opt_in_factory(*args, **kwargs):
            kwargs["include_legacy_monitoring"] = True
            return original_factory(*args, **kwargs)

        dashboard_lab.create_modular_dashboard_app = opt_in_factory
        try:
            return dashboard_lab.create_modular_dashboard_lab_app(
                secret_key="synthetic-modular-dashboard-key-32-bytes",
                clients_db=database,
                template_folder=str((ROOT / "templates").resolve()),
                plugin_ports={"legacy-monitoring-monitor": provider},
                enabled_plugins={"legacy-support"},
                audit_sink=SQLiteLabAuditSink("core-audit.sqlite", lab_root=lab_root),
                enable_synthetic_auth=True,
                initialize_dashboard_preferences=True,
                synthetic_auth_fixtures={
                    "admin": "synthetic-admin",
                    "client-a": "synthetic-client-subject",
                    "client-b": "synthetic-client-b-subject",
                    "delegate": "synthetic-delegate-subject",
                },
            )
        finally:
            dashboard_lab.create_modular_dashboard_app = original_factory

    @staticmethod
    def make_monitoring_read_port():
        now = datetime.now(timezone.utc).isoformat()

        class SyntheticMonitoringReadPort:
            def get_status(self):
                return {"checked_at": now, "checks": [{
                    "domain": "loja.example", "scope": "local", "status": "ok",
                    "checked_at": now, "alerts_enabled": False,
                    "notify_scope": "admin", "client_configured": False,
                }]}

            def get_history(self):
                return [{"id": INCIDENT_ID, "domain": "loja.example",
                         "status": "RECOVERED", "confirmed_at": now,
                         "is_test": True}]

            def get_domain_context(self):
                return ([{"id": CLIENT_IDS["client_a"],
                          "name": "Conta A sintética"}], {})

            def get_incident(self, incident_id):
                return {"id": incident_id, "domain": "loja.example",
                        "client": "Conta A sintética", "status": "RECOVERED",
                        "is_test": True, "first_failure_at": now,
                        "confirmed_at": now, "recovered_at": now,
                        "duration_seconds": 1, "error": None}

        return SyntheticMonitoringReadPort()

    @classmethod
    def tearDownClass(cls):
        import auth
        auth.monitor_command = cls.original_auth_monitor_command
        for app, values in cls.original_app_config.items():
            for key, (present, value) in values.items():
                if present:
                    app.config[key] = value
                else:
                    app.config.pop(key, None)
            original = cls.original_app_extension[app]
            if original is None:
                app.extensions.pop("47flare.g48.synthetic_services", None)
            else:
                app.extensions["47flare.g48.synthetic_services"] = original
        if getattr(cls, "backup_db", None):
            source = sqlite3.connect(cls.backup_db)
            destination = sqlite3.connect(cls.legacy_db)
            try:
                source.backup(destination)
            finally:
                destination.close()
                source.close()
            cls.backup_dir.cleanup()

    @staticmethod
    def make_monitor_provider():
        from test_panel import NOW
        state = {"checked_at": NOW, "checks": [{
            "domain": "loja.example", "scope": "local", "status": "ok",
            "checked_at": NOW, "alerts_enabled": False,
            "notify_scope": "admin", "client_configured": False,
        }]}

        def provider(*args):
            command, *values = args
            if command == "status":
                state["checks"][0].update(
                    G48BlackBoxParityTests.monitor_state["loja.example"])
                return json.dumps(state)
            if command == "history":
                return "[]"
            if command == "incident":
                return json.dumps({
                    "id": values[0] if values else INCIDENT_ID,
                    "domain": "loja.example", "status": "OFFLINE",
                    "client": "synthetic-account-a", "is_test": False,
                    "first_failure_at": NOW, "confirmed_at": NOW,
                    "recovered_at": None, "duration_seconds": None,
                    "error": None,
                })
            if command == "alerts":
                domain, choice = values
                G48BlackBoxParityTests.monitor_state.setdefault(
                    domain, {"alerts_enabled": False, "notify_scope": "admin"})
                G48BlackBoxParityTests.monitor_state[domain]["alerts_enabled"] = (
                    choice == "on")
                G48BlackBoxParityTests.monitor_events.append((command, domain, choice))
                return "ok"
            if command == "recipients":
                domain, choice = values
                G48BlackBoxParityTests.monitor_state.setdefault(
                    domain, {"alerts_enabled": False, "notify_scope": "admin"})
                G48BlackBoxParityTests.monitor_state[domain]["notify_scope"] = choice
                G48BlackBoxParityTests.monitor_events.append((command, domain, choice))
                return "ok"
            raise AssertionError("Unexpected operation in synthetic monitor provider")
        return provider

    @classmethod
    def _seed_access_and_ticket_fixture(cls):
        import clients
        import support
        now = datetime.now(timezone.utc).isoformat()
        for bootstrap, app in cls.apps.items():
            with app.app_context():
                clients.initialise()
                support.initialise()
                with clients.connect() as db:
                    if not db.execute("SELECT 1 FROM clients WHERE id=?",
                                      (CLIENT_IDS["delegate"],)).fetchone():
                        db.execute(
                            "INSERT INTO clients(id,name,email,google_sub,active,session_version,created_at) "
                            "VALUES(?,?,?, ?,1,1,?)",
                            (CLIENT_IDS["delegate"], "Synthetic delegate",
                             "delegate@example.test", "g48-delegate-subject", now),
                        )
                    delegate = db.execute(
                        "SELECT id,email,google_sub,created_at FROM clients WHERE id=?",
                        (CLIENT_IDS["delegate"],),
                    ).fetchone()
                    identity = db.execute(
                        "SELECT id,user_id FROM user_identities WHERE provider='google' AND subject=?",
                        (delegate["google_sub"],),
                    ).fetchone()
                    if not identity:
                        user_id, identity_id = uuid.uuid4().hex, uuid.uuid4().hex
                        db.execute("INSERT INTO users(id,active,created_at) VALUES(?,1,?)",
                                   (user_id, now))
                        db.execute(
                            "INSERT INTO user_identities(id,user_id,provider,subject,email,created_at,last_seen_at) "
                            "VALUES(?,?,'google',?,?,?,?)",
                            (identity_id, user_id, delegate["google_sub"],
                             delegate["email"], now, now),
                        )
                    else:
                        user_id = identity["user_id"]
                    db.execute(
                        "INSERT OR IGNORE INTO user_client_memberships "
                        "(user_id,client_id,active,created_at,created_by) "
                        "VALUES(?,?,1,?,'g48-fixture')",
                        (user_id, CLIENT_IDS["delegate"], delegate["created_at"] or now),
                    )
                with clients.connect() as db:
                    for client_id, can_view in (
                            (CLIENT_IDS["client_a"], 1),
                            (CLIENT_IDS["client_b"], 0),
                            (CLIENT_IDS["delegate"], 1)):
                        membership = db.execute(
                            "SELECT user_id FROM user_client_memberships "
                            "WHERE client_id=? AND active=1 ORDER BY user_id LIMIT 1",
                            (client_id,),
                        ).fetchone()
                        if not membership:
                            raise RuntimeError(
                                f"Synthetic membership missing for {bootstrap}:{client_id}")
                        db.execute(
                            "INSERT INTO user_client_ticket_permissions "
                            "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                            "VALUES(?,?,?,0,?,'g48-fixture') "
                            "ON CONFLICT(user_id,client_id) DO UPDATE SET "
                            "can_view=excluded.can_view,can_manage=0,updated_at=excluded.updated_at",
                            (membership["user_id"], client_id, can_view, now),
                        )
                    db.execute(
                        "INSERT INTO client_ticket_delegations "
                        "(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by) "
                        "VALUES(?,?,1,0,?,'g48-fixture') "
                        "ON CONFLICT(owner_client_id,delegate_client_id) DO UPDATE SET "
                        "can_view=1,can_manage=0,updated_at=excluded.updated_at",
                        (CLIENT_IDS["client_a"], CLIENT_IDS["delegate"], now),
                    )
                    db.execute("DELETE FROM ticket_notifications WHERE ticket_id=?", (TICKET_ID,))
                    db.execute("DELETE FROM ticket_messages WHERE ticket_id=?", (TICKET_ID,))
                    db.execute("DELETE FROM ticket_events WHERE ticket_id=?", (TICKET_ID,))
                    db.execute("DELETE FROM tickets WHERE id=?", (TICKET_ID,))
                    db.execute(
                        "INSERT INTO tickets "
                        "(id,owner_client_id,subject,service,priority,status,created_by_admin,created_at,updated_at) "
                        "VALUES(?,?,?,'other','normal','open',1,?,?)",
                        (TICKET_ID, CLIENT_IDS["client_a"],
                         "Pedido sintético G48", now, now),
                    )

    @classmethod
    def _install_synthetic_services(cls):
        import auth
        for app in cls.apps.values():
            app.config["MONITOR_COMMAND"] = cls.monitor_provider
            app.config["HOSTING_INVENTORY"] = lambda: cls.fixture.SNAP
            app.extensions["47flare.g48.synthetic_services"] = {
                "monitor": "g48-synthetic-monitor-v1",
                "hosting": "g48-synthetic-hosting-v1",
                "tickets": "g48-synthetic-tickets-v1",
            }
        auth.monitor_command = cls.monitor_provider

    @classmethod
    def _client_for_profile(cls, bootstrap, profile):
        app = cls.apps[bootstrap]
        browser = app.test_client()
        browser.environ_base["HTTP_X_FLAREBO_PROXY"] = "fixture-proxy"
        if profile == "admin":
            session = {"admin_sub": "synthetic-admin", "csrf": "g48-synthetic-csrf"}
        else:
            client_id = CLIENT_IDS[profile]
            with app.app_context():
                import clients
                with clients.connect() as db:
                    row = db.execute(
                        "SELECT google_sub,session_version FROM clients WHERE id=?",
                        (client_id,),
                    ).fetchone()
                    identity = db.execute(
                        "SELECT id,user_id FROM user_identities WHERE provider='google' AND subject=?",
                        (row["google_sub"],),
                    ).fetchone() if row else None
            if not row:
                raise RuntimeError("Synthetic profile account is missing")
            if not identity:
                raise RuntimeError("Synthetic profile identity is missing")
            owner_id = CLIENT_IDS["client_a"] if profile == "delegate" else client_id
            session = {
                "user_id": identity["user_id"], "identity_id": identity["id"],
                "client_id": client_id, "client_sub": row["google_sub"],
                "client_version": 1, "context_client_id": owner_id,
                "access_client_id": client_id, "csrf": "g48-synthetic-csrf",
            }
        with browser.session_transaction() as stored:
            stored.update(session)
        return browser

    @classmethod
    def _capture_http_evidence(cls):
        cases = []
        paths = (
            ("/dashboard/", "navigation"),
            ("/dashboard/clients", "clients_page"),
            ("/dashboard/tickets/" + TICKET_ID, "tickets_isolation"),
            ("/dashboard/domains", "domains_read"),
            ("/dashboard/incidents/" + INCIDENT_ID, "incident_read"),
        )
        for bootstrap in ("legacy", "modular"):
            for profile in PROFILES:
                for path, group in paths:
                    browser = cls._client_for_profile(bootstrap, profile)
                    with patch("auth.monitor_command", cls.monitor_provider):
                        response = browser.get(path)
                    cases.append(cls._case(bootstrap, profile, path, group,
                                           "GET", response, browser))
                for path, group in (("/dashboard/domains", "domains_read"),
                                    ("/dashboard/incidents/" + INCIDENT_ID,
                                     "incident_read")):
                    for method in ("HEAD", "OPTIONS"):
                        browser = cls._client_for_profile(bootstrap, profile)
                        response = browser.open(path, method=method)
                        cases.append(cls._case(bootstrap, profile, path, group,
                                               method, response, browser))

                for path, group in (("/dashboard/quick-actions", "quick_actions_csrf"),
                                    ("/dashboard/domains/alerts", "domains_alerts"),
                                    ("/dashboard/domains/recipients", "domains_recipients")):
                    browser = cls._client_for_profile(bootstrap, profile)
                    payload = {"csrf": "invalid"}
                    if group == "quick_actions_csrf":
                        payload.update(tool="/dashboard/clients", action="pin")
                    else:
                        payload.update(
                            domain="loja.example",
                            choice="on" if group == "domains_alerts" else "admin_client",
                        )
                    with patch("auth.monitor_command", cls.monitor_provider):
                        response = browser.post(path, data=payload)
                    cases.append(cls._case(bootstrap, profile, path, group,
                                           "POST", response, browser,
                                           probe="csrf-invalid"))

                if profile == "admin":
                    for path, group, payload in (
                            ("/dashboard/quick-actions", "quick_actions_csrf",
                             {"tool": "/dashboard/tickets", "action": "pin"}),
                            ("/dashboard/domains/alerts", "domains_alerts",
                             {"domain": "loja.example", "choice": "on"}),
                            ("/dashboard/domains/recipients", "domains_recipients",
                             {"domain": "loja.example", "choice": "admin_client"})):
                        browser = cls._client_for_profile(bootstrap, profile)
                        with browser.session_transaction() as stored:
                            token = stored.get("csrf", "")
                        with patch("auth.monitor_command", cls.monitor_provider):
                            response = browser.post(path, data={**payload, "csrf": token})
                        cases.append(cls._case(bootstrap, profile, path, group,
                                               "POST", response, browser,
                                               probe="valid-admin-action"))
        return {"schema_version": 1, "source": "G47 synthetic HTTP baseline",
                "cases": cases}

    @classmethod
    def _case(cls, bootstrap, profile, path, group, method, response, browser,
              *, probe="read"):
        body = response.get_data(as_text=True) if method != "HEAD" else ""
        links = _Links()
        links.feed(body)
        markers = []
        for marker, literals in {
                "account_a": ("Cliente Exemplo", "Conta A sintética"),
                "account_b": ("Outro Exemplo", "Conta B sintética"),
                "ticket_a": ("Pedido sintético G48",),
                "domain_a": ("loja.example",),
        }.items():
            if any(literal in body for literal in literals):
                markers.append(marker)
        if "/dashboard/clients" in links.paths:
            markers.append("admin_navigation")
        if any(item.startswith("/dashboard/client/") for item in links.paths):
            markers.append("client_navigation")

        status = response.status_code
        location = response.headers.get("Location", "")
        if status in (401, 403) or (status in (302, 303) and "login" in location):
            authorization = "deny"
        elif method == "OPTIONS":
            authorization = "not_applicable"
        elif status in (200, 303):
            authorization = "allow"
        elif status == 404:
            authorization = "not_mounted"
        elif status == 503:
            authorization = "unavailable"
        else:
            authorization = "unverified"
        csrf = "not_applicable"
        if method == "POST":
            if probe == "csrf-invalid":
                csrf = "rejected" if status in (400, 403) else (
                    "not_mounted" if status == 404 else "unverified")
            elif status in (200, 303, 503):
                csrf = "accepted"
            elif status == 404:
                csrf = "not_mounted"
            else:
                csrf = "unverified"
        isolation = None
        if group == "tickets_isolation":
            visible = profile in {"admin", "client_a", "delegate"}
            isolation = ((status == 200 and "ticket_a" in markers) if visible
                         else status in (403, 404) and "ticket_a" not in markers)
        try:
            endpoint = browser.application.url_map.bind("localhost").match(
                path, method=method)[0]
        except Exception:
            endpoint = None
        return {
            "bootstrap": bootstrap, "profile": profile,
            "permissions": PROFILES[profile]["permissions"],
            "context": PROFILES[profile]["context"], "services": SERVICES,
            "method": method, "path": path, "probe": probe, "group": group,
            "status": status, "endpoint": endpoint,
            "content": sorted(markers), "authorization": authorization,
            "csrf": csrf, "isolation": isolation,
            "navigation": sorted(links.paths),
            "functional_evidence": functional_evidence_from_content(
                group, path, body),
        }

    def test_http_results_compare_against_frozen_g47_baseline(self):
        if not BASELINE_FILE.is_file():
            self.fail("G47 HTTP baseline is missing; create it once with G48_WRITE_HTTP_BASELINE=1")
        baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
        comparison = compare_http_evidence(baseline, self.capture)
        self.assertTrue(comparison["cases"])

        for case in self.capture["cases"]:
            if case["profile"] != "admin" and case["path"] in {
                    "/dashboard/clients", "/dashboard/domains",
                    "/dashboard/incidents/" + INCIDENT_ID}:
                self.assertNotEqual(case["authorization"], "allow",
                                    (case["bootstrap"], case["profile"], case["path"]))
            if case["probe"] == "csrf-invalid":
                self.assertNotEqual(case["csrf"], "accepted",
                                    (case["bootstrap"], case["path"]))
        self.assertTrue(all(case["isolation"] is True
                            for case in self.capture["cases"]
                            if case["group"] == "tickets_isolation"))
        self.assertTrue(comparison["summary"])
        if os.environ.get("G48_INCLUDE_LEGACY_MONITORING") == "1":
            resolved = [case for case in comparison["cases"]
                        if case["result"] == "resolved"]
            self.assertEqual(len(resolved), 1)
            self.assertEqual(resolved[0]["group"], "domains_read")
            self.assertEqual(resolved[0]["profile"], "admin")
            incident = next(case for case in comparison["cases"]
                            if case["group"] == "incident_read"
                            and case["profile"] == "admin"
                            and case["method"] == "GET")
            self.assertNotEqual(incident["result"], "resolved")
            self.assertEqual(incident["functional_evidence_status"],
                             "missing:incident_id")
            enforced = [case for case in comparison["cases"]
                        if case["result"] == "policy_enforced"]
            self.assertEqual({case["profile"] for case in enforced},
                             {"client_a", "client_b", "delegate"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
