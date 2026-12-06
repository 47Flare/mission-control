"""Vertical synthetic Backup Manager test against an explicit Core candidate.

Run with MC_CORE_CANDIDATE_ROOT pointing at an Atlas/Core worktree. This is a
cross-worktree integration test and never activates the plugin catalog or uses
real hosting/database resources.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile


CORE_ROOT = os.environ.get("MC_CORE_CANDIDATE_ROOT")
ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(CORE_ROOT, "set MC_CORE_CANDIDATE_ROOT to a Core candidate")
class BackupManagerCoreActionVerticalTests(unittest.TestCase):
    def test_synthetic_create_ledger_replay_account_isolation_and_revocation(self):
        sys.path.insert(0, str(Path(CORE_ROOT).resolve()))
        sys.path.insert(1, str(ROOT / "plugins"))

        from flask import Flask
        from core.assistant_actions import (ActionDenied, ActionUnavailable,
            AssistantActionBroker)
        from core.assistant_action_store import SQLiteActionStateStore
        from core.account_directory import OAuthAccountResolver
        from core.authorization_coordinator import CoreAuthorizationCoordinator
        from core.contracts import (AuthorizationDecision, AuthorizationRequest,
            ClientContext, CoreServices, Identity)
        from core.csrf import SessionCSRF
        from core.customer_storage import SQLiteCustomerStorage
        from core.plugin_registry import manifest_from_mapping
        from core.plugins import PluginManager, PluginSource
        from core.resource_registry import SQLiteResourceRegistry
        from backup_manager.artifact_store import PrivateArtifactStore
        from backup_manager.plugin import BackupManagerPlugin

        class LiveContext:
            account = "acct-a"
            role = "client"
            def current_identity(self):
                if self.role == "superadmin":
                    return Identity("synthetic-admin", None, "superadmin", True)
                # The synthetic actor has membership in both accounts. Account
                # context changes independently through Core's server-held picker.
                return Identity("user-a", self.account,
                                self.role, True)
            def client_context(self):
                return ClientContext(self.account, self.account)

        class Audit:
            def __init__(self):
                self.events = []
            def emit(self, event, fields, *, context=None):
                self.events.append((event, dict(fields)))
            def emit_plugin_event(self, **fields):
                self.events.append((fields["event"], dict(fields)))

        class SettingsView:
            def get(self, _key, default=None):
                return default
            def get_secret(self, _key):
                return None

        class SettingsProvider:
            def for_plugin(self, _plugin_id, _fields):
                return SettingsView()

        class Executor:
            def stream_backup(self, site_id, database_ids):
                output = io.BytesIO()
                with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("site/index.html", ("synthetic " + site_id).encode())
                    for database_id in database_ids:
                        archive.writestr(
                            "database/" + database_id + ".sql",
                            b"CREATE TABLE synthetic(id INT);\\nINSERT INTO synthetic VALUES (7);\\n")
                payload = output.getvalue()
                for offset in range(0, len(payload), 19):
                    yield payload[offset:offset + 19]

        class RegistryOnlyPlugin:
            def register(self, _context):
                return None
            def initialize(self, _context):
                return None
            def shutdown(self, _context):
                return None

        @contextmanager
        def synthetic_handler_context_scope(_action, _principal, _client):
            class Lease:
                active = True
            lease = Lease()
            try:
                yield lease
            finally:
                lease.active = False

        class Auth:
            owner_by_resource = {}
            services = {}
            inactive_services = set()
            create_grants = {("user-a", "acct-a"), ("user-a", "acct-b")}
            requests = []
            def authorize(self, request):
                self.requests.append(request)
                if (not isinstance(request, AuthorizationRequest)
                        or not request.identity.authenticated):
                    return AuthorizationDecision(False, "synthetic_policy_denied")
                if (request.permission == "backup:manage"
                        and request.identity.role == "superadmin"):
                    return AuthorizationDecision(True, "allowed")
                if (request.permission not in {"backup:view", "backup:create"}
                        or request.identity.role != "client"
                        or not request.identity.authenticated
                        or request.client is None
                        or request.client.access_account_id != request.identity.account_id):
                    return AuthorizationDecision(False, "synthetic_policy_denied")
                account = request.client.access_account_id
                if (request.permission == "backup:create"
                        and (request.identity.subject_id, account) not in self.create_grants):
                    return AuthorizationDecision(False, "synthetic_create_grant_missing")
                if request.resource_type == "account":
                    allowed = request.resource_id == account
                elif request.resource_type == "service":
                    allowed = (self.services.get((account, request.resource_id)) ==
                               "backup-manager"
                               and (account, request.resource_id) not in self.inactive_services)
                elif request.resource_id is None:
                    allowed = True
                else:
                    allowed = self.owner_by_resource.get(request.resource_id) == account
                return AuthorizationDecision(bool(allowed),
                    "allowed" if allowed else "synthetic_scope_denied")

        with tempfile.TemporaryDirectory(prefix="backup-core-action-") as temp_name:
            temp = Path(temp_name)
            audit = Audit()
            live = LiveContext()
            auth = Auth()
            service_rows = {account: [
                {"id": "inventory-" + account, "name": "Synthetic inventory",
                 "service_type": "hosting", "status": "active",
                 "catalog_status": "active", "plugin_id": "servers-manager",
                 "service_key": "servers-manager.inventory"},
                {"id": "archives-" + account, "name": "Synthetic archives",
                 "service_type": "backup_storage", "status": "active",
                 "catalog_status": "active", "plugin_id": "backup-manager",
                 "service_key": "backup-manager.archives"},
            ] for account in ("acct-a", "acct-b")}
            for account, rows in service_rows.items():
                for row in rows:
                    auth.services[(account, row["id"])] = row["plugin_id"]

            def service_active(account, service_id, provider_id):
                return auth.services.get((account, service_id)) == provider_id and (
                    account, service_id) not in auth.inactive_services

            registry = SQLiteResourceRegistry(
                temp / "registry.sqlite3", service_is_active=service_active,
                services_for_account=lambda account: tuple(service_rows.get(account, ())),
                core_servers_for_account=lambda _account: ())
            registry.initialize_schema()
            registry.synchronize_lifecycle({
                "core": True, "servers-manager": True, "backup-manager": True})

            storage_audit = []
            storage = SQLiteCustomerStorage(
                temp / "registry.sqlite3", service_is_active=service_active,
                plugin_is_active=lambda plugin: plugin in {"servers-manager", "backup-manager"},
                plugin_port_is_approved=lambda plugin, key: (
                    plugin == "backup-manager" and key == "core.customer_storage"),
                account_is_active=lambda account: account in {"acct-a", "acct-b"},
                audit=lambda *row: storage_audit.append(row))
            storage.initialize_schema()

            def registry_manifest(name, types, relations, services):
                return manifest_from_mapping({
                    "name": name, "version": "1.0.0",
                    "entrypoint": name.replace("-", "_") + ":create_plugin",
                    "api_min": "1.1.0", "api_max": "1.1.0",
                    "permissions": ["backup:view"], "services": services,
                    "resource_registry": {"version": 1,
                        "types": types, "relations": relations}})

            server_types = [
                {"id": kind, "version": "1.0.0", "metadata": {"name": "string"}}
                for kind in ("server", "hosting", "site", "database")]
            relation_defs = [
                {"id": "servers-manager.server.hosts_hosting",
                 "source_type": "server", "target_type": "hosting"},
                {"id": "servers-manager.hosting.contains_site",
                 "source_type": "hosting", "target_type": "site"},
                {"id": "servers-manager.site.uses_database",
                 "source_type": "site", "target_type": "database"},
            ]
            server_manifest = registry_manifest(
                "servers-manager", server_types, relation_defs,
                ["servers-manager.inventory"])
            admin_view = registry.for_plugin(
                "servers-manager", server_manifest, identity=live,
                client_context=live.client_context,
                authorization=type("A", (), {"authorize": lambda *_args:
                    AuthorizationDecision(True)})(),
                active_plugin=lambda _plugin: True)
            sites = {}
            server_ids = {}
            for account in ("acct-a", "acct-b"):
                live.account = account
                live.role = "client"
                service_id = "inventory-" + account
                ids = {}
                for kind, external in (
                    ("server", "server-" + account),
                    ("hosting", "hosting-" + account),
                    ("site", "site-" + account),
                    ("database", "database-" + account),
                ):
                    resource = admin_view.register(
                        account, service_id, kind, external,
                        {"name": account + " synthetic " + kind})
                    ids[kind] = resource.id
                    auth.owner_by_resource[resource.id] = account
                admin_view.relate(ids["server"], relation_defs[0]["id"], ids["hosting"])
                admin_view.relate(ids["hosting"], relation_defs[1]["id"], ids["site"])
                admin_view.relate(ids["site"], relation_defs[2]["id"], ids["database"])
                sites[account] = ids["site"]
                server_ids[account] = ids["server"]
            live.account = "acct-a"

            plugin_manifest = manifest_from_mapping(json.loads(
                (ROOT / "plugins" / "backup_manager" / "manifest.json").read_text(
                    encoding="utf-8")))
            app = Flask("backup-manager-core-action-vertical")
            app.secret_key = "synthetic-only-backup-e2e-key"
            services = CoreServices(
                identity=live, authorization=auth, audit=audit,
                client_context=live.client_context,
                resource_registry=registry,
                plugin_configuration=SettingsProvider(),
                plugin_ports={"core.customer_storage": storage})
            store = PrivateArtifactStore(temp / "archives")
            manager = PluginManager(app, services,
                                    trusted_plugins={"servers-manager", "backup-manager"},
                                    csrf_protector=SessionCSRF())
            app.jinja_env.globals["core_csrf_token"] = manager.csrf.token
            manager.discover((PluginSource(
                server_manifest, RegistryOnlyPlugin,
            ), PluginSource(
                plugin_manifest,
                lambda: BackupManagerPlugin(store=store),
                port_keys=("core.customer_storage",),
                approved_assistant_actions=("sites.list", "archives.list", "archives.create"),
                resource_read_types=("server", "hosting", "site", "database"),
                resource_read_relations=tuple(item["id"] for item in relation_defs)),))
            states = manager.activate({"servers-manager", "backup-manager"})
            self.assertEqual(states["servers-manager"], "enabled")
            self.assertEqual(states["backup-manager"], "enabled")
            plugin = manager._instances["backup-manager"][0]
            plugin._executor_map = {server_ids["acct-a"]: {"synthetic": True},
                                    server_ids["acct-b"]: {"synthetic": True}}
            plugin._executor_factory = lambda _config: Executor()
            def host_resource_row(account, resource_type, resource_id):
                db = registry._connect()
                try:
                    return db.execute("""SELECT r.revision,r.resource_type
                        FROM core_resources r JOIN resource_registry_providers p
                          ON p.plugin_id=r.provider_id
                        WHERE r.id=? AND r.account_id=? AND r.resource_type=?
                          AND r.status='active' AND p.active=1
                          AND r.provider_epoch=p.epoch""",
                        (resource_id, account, resource_type)).fetchone()
                finally:
                    db.close()

            action_id = "backup-manager.archives.create"
            action_store = SQLiteActionStateStore(
                temp / "assistant-actions.sqlite3", key=b"synthetic-action-ledger-key-32bytes!")
            action_store.initialize_schema()
            coordinator = CoreAuthorizationCoordinator(
                temp / "assistant-action-coordinator.sqlite3")
            broker = AssistantActionBroker.from_manager(
                manager,
                identity=live.current_identity,
                client_context=live.client_context, authorization=auth, audit=audit,
                confirmation_store=action_store,
                availability_check=lambda action, client: (
                    client is not None and (service_id := next((row["id"]
                        for row in service_rows[client.access_account_id]
                        if row["service_key"] == action.service), None)) is not None
                    and service_active(client.access_account_id, service_id,
                                       "backup-manager")),
                resource_check=lambda _action, _kind, rid, client: (
                    client is not None and
                    host_resource_row(client.access_account_id, _kind, rid) is not None),
                audit_reference=lambda value: hashlib.sha256(
                    value.encode("utf-8")).hexdigest(),
                oauth_context=lambda: {"client_id": "synthetic-client",
                    "scopes": ["mcp:write"], "session_version": 1,
                    "account_ids": ["acct-a", "acct-b"],
                    "family_id": "synthetic-family"},
                oauth_family_is_active=lambda _family, _client: True,
                oauth_account_context=lambda _principal, account: ClientContext(
                    account, account),
                oauth_active_account=lambda _principal: live.account,
                resource_revision=lambda action, resource_id, client: (
                    str(resource["revision"]) if (resource := host_resource_row(
                        client.access_account_id, action.resource_type,
                        resource_id)) is not None else None),
                authorization_coordinator=coordinator,
                handler_context_scope=synthetic_handler_context_scope,
                require_durable_ledger=True)

            action_parameters = {"archive_contents": "site_files_and_associated_sql"}

            def run_create(account, resource_id, key):
                live.account = account
                ticket = broker.request_confirmation(
                    action_id, action_parameters, resource_id=resource_id,
                    idempotency_key=key)
                if not ticket.replayed:
                    self.assertTrue(action_store.approve_pending(
                        ticket.operation_id,
                        approver_actor_id=live.current_identity().subject_id,
                        approver_session_version=1))
                return broker.invoke(
                    action_id, action_parameters, resource_id=resource_id,
                    idempotency_key=key, confirmation_token=ticket.token,
                    correlation_id=hashlib.sha256(key.encode()).hexdigest()[:32])

            # Service-inactive and revoked-target paths fail before the handler.
            service_b = "archives-acct-b"
            auth.inactive_services.add(("acct-b", service_b))
            with self.assertRaises(ActionUnavailable):
                run_create("acct-b", sites["acct-b"], "synthetic_inactive_0001")
            auth.inactive_services.remove(("acct-b", service_b))
            live.account = "acct-a"
            revoked_site = admin_view.update(sites["acct-a"], expected_revision=1,
                                             status="revoked")
            with self.assertRaises(ActionDenied):
                run_create("acct-a", sites["acct-a"], "synthetic_revoked_0001")
            admin_view.update(sites["acct-a"], expected_revision=revoked_site.revision,
                              status="active")

            result_a = run_create("acct-a", sites["acct-a"], "synthetic_create_a_0001")
            self.assertEqual(result_a["state"], "created")
            # Same operation key replays the archive without a second ledger write.
            replay_a = run_create("acct-a", sites["acct-a"], "synthetic_create_a_0001")
            self.assertTrue(replay_a["replayed"])
            result_b = run_create("acct-b", sites["acct-b"], "synthetic_create_b_0001")
            self.assertEqual(result_b["state"], "created")
            with self.assertRaises(ActionDenied):
                run_create("acct-a", sites["acct-b"], "synthetic_cross_ab_0001")
            with self.assertRaises(ActionDenied):
                run_create("acct-b", sites["acct-a"], "synthetic_cross_ba_0001")

            records_a = store.list_metadata(account_id="acct-a", cleanup=False)
            records_b = store.list_metadata(account_id="acct-b", cleanup=False)
            self.assertEqual(len(records_a), 1)
            self.assertEqual(len(records_b), 1)
            record_a = records_a[0]
            with store.open_read(record_a["id"], account_id="acct-a") as stream:
                archive_bytes = stream.read()
            self.assertIsNone(store.open_read(record_a["id"], account_id="acct-b"))
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.read("site/index.html"),
                                 ("synthetic " + sites["acct-a"]).encode())
                database_id = json.loads(record_a["database_ids"])[0]
                self.assertIn(b"INSERT INTO synthetic VALUES (7)",
                              archive.read("database/" + database_id + ".sql"))

            db = registry._connect()
            try:
                active_a = db.execute("""SELECT id FROM core_resources WHERE
                    account_id='acct-a' AND provider_id='backup-manager'
                    AND resource_type='backup_archive' AND status='active'""").fetchall()
                active_b = db.execute("""SELECT id FROM core_resources WHERE
                    account_id='acct-b' AND provider_id='backup-manager'
                    AND resource_type='backup_archive' AND status='active'""").fetchall()
                history = db.execute("""SELECT account_id,resource_type,usage_bytes,state,measured_at
                    FROM core_customer_storage_measurement_history
                    WHERE resource_type='backup_archive' ORDER BY measurement_id""").fetchall()
                registry_audit_count = db.execute("""SELECT COUNT(*) FROM core_resource_audit
                    WHERE actor_plugin='backup-manager' AND event='resource.registered'""").fetchone()[0]
            finally:
                db.close()
            self.assertEqual(len(active_a), 1)
            self.assertEqual(len(active_b), 1)
            self.assertEqual(len(history), 2)
            self.assertEqual(registry_audit_count, 2)
            action_db = action_store._connect()
            try:
                completed_actions = action_db.execute("""SELECT COUNT(*) FROM
                    assistant_action_invocations WHERE state='completed'""").fetchone()[0]
            finally:
                action_db.close()
            self.assertEqual(completed_actions, 2)
            measured_by_account = {row["account_id"]: row for row in history}
            self.assertEqual(measured_by_account["acct-a"]["state"], "measured")
            self.assertEqual(measured_by_account["acct-a"]["usage_bytes"], len(archive_bytes))
            self.assertIsNotNone(measured_by_account["acct-a"]["measured_at"])
            summary_a = storage.account_summary("acct-a")
            summary_b = storage.account_summary("acct-b")
            self.assertEqual(summary_a["backup_usage"]["known_bytes"], len(archive_bytes))
            self.assertEqual(summary_b["backup_usage"]["known_bytes"],
                             records_b[0]["size_bytes"])
            self.assertEqual(summary_a["usage"]["known_bytes"], 0)
            self.assertEqual(summary_b["usage"]["known_bytes"], 0)
            self.assertFalse(plugin_manifest.events,
                             "Backup Manager has no Core plugin outbox declaration")
            self.assertEqual(len(storage_audit), 2)
            self.assertEqual(sum(event == "assistant_action_executed"
                                 for event, _fields in audit.events), 2)
            self.assertEqual(sum(event == "backup-manager.backup.created"
                                 for event, _fields in audit.events), 2)
            self.assertEqual(sum(event == "customer_storage.measurement_recorded"
                                 for event, *_rest in storage_audit), 2)
            # Backup Manager declares no Core event/outbox contract; durable effects
            # here are the Registry audit and Customer Storage append-only ledger.

            def exercise_dashboard_routes():
                # Exercise the actual authenticated Dashboard download route through
                # Flask's host guards, using the synthetic Core identity provider above.
                artifact_a = records_a[0]
                artifact_b = records_b[0]
                download_a = "/dashboard/client/backups/download/" + artifact_a["id"]
                download_b = "/dashboard/client/backups/download/" + artifact_b["id"]
                live.account = "acct-a"
                response_a = dashboard.get(download_a)
                self.assertEqual(response_a.status_code, 200)
                self.assertEqual(response_a.mimetype, "application/zip")
                self.assertEqual(int(response_a.headers["Content-Length"]),
                                 artifact_a["size_bytes"])
                with zipfile.ZipFile(io.BytesIO(response_a.data)) as archive:
                    self.assertIsNone(archive.testzip())
                response_a.close()
                live.account = "acct-b"
                self.assertEqual(dashboard.get(download_a).status_code, 404)
                response_b = dashboard.get(download_b)
                self.assertEqual(response_b.status_code, 200)
                response_b.close()

                # Expire another A archive through the plugin's normal cleanup path.
                live.account = "acct-a"
                expiry_result = run_create(
                    "acct-a", sites["acct-a"], "synthetic_expiry_a_0001")
                expiry_record = store.metadata(expiry_result["id"], account_id="acct-a")
                self.assertIsNotNone(expiry_record)
                # Move only A's synthetic expiry into the past; B remains unexpired.
                db = store._connect()
                try:
                    db.execute("UPDATE artifacts SET expires_at=? WHERE id=? AND account_id=?",
                               (int(time.time()) - 1, expiry_record["id"], "acct-a"))
                finally:
                    db.close()
                expired_response = dashboard.get(
                    "/dashboard/client/backups/download/" + expiry_record["id"])
                self.assertIn(expired_response.status_code, (404, 410))
                self.assertFalse((store.root / expiry_record["filename"]).exists())
                self.assertTrue(any(event == "backup-manager.backup.artifact_expired"
                                    for event, _fields in audit.events))
                remaining_a = store.list_metadata(account_id="acct-a", cleanup=False)
                self.assertEqual(
                    storage.account_summary("acct-a")["backup_usage"]["known_bytes"],
                    sum(row["size_bytes"] for row in remaining_a))
                db = registry._connect()
                try:
                    expired_resource = db.execute(
                        "SELECT status FROM core_resources WHERE id=?",
                        (expiry_record["storage_resource_id"],)).fetchone()
                    history_count = db.execute(
                        "SELECT COUNT(*) FROM core_customer_storage_measurement_history "
                        "WHERE account_id='acct-a' AND resource_type='backup_archive'").fetchone()[0]
                finally:
                    db.close()
                self.assertEqual(expired_resource["status"], "revoked")
                self.assertGreaterEqual(history_count, 2)
                live.account = "acct-b"
                response_b_after_expiry = dashboard.get(download_b)
                self.assertEqual(response_b_after_expiry.status_code, 200)
                response_b_after_expiry.close()

            # The first HTTP request must happen only after all Core OAuth
            # routes are registered on this Flask app.

            # Compose the real Core External OAuth/action runtime over the same
            # disposable PluginManager and Registry. All browser and OAuth state
            # remains in this Flask test client's signed session cookie.
            from urllib.parse import parse_qs, urlsplit
            from core.external_oauth import register_external_oauth

            class OAuthLabStore:
                session_id = "synthetic-browser-session-000000000000000000000000"

                @staticmethod
                def account_for_subject(subject):
                    return {"user-a": "acct-a", "user-b": "acct-b"}.get(subject)

                @staticmethod
                def accounts_for_subject(subject):
                    return {"user-a": ("acct-a", "acct-b"),
                            "user-b": ("acct-b",)}.get(subject, ())

                def client_contexts(self, subject):
                    return [{"account_id": account, "name": "Synthetic " + account}
                            for account in self.accounts_for_subject(subject)]

                def client_identity(self, subject, version, account_id=None):
                    accounts = self.accounts_for_subject(subject)
                    return (subject if accounts and version == 1
                            and (account_id is None or account_id in accounts) else None)

                def validate_client_session_hash(self, subject, version, session_hash,
                                                *, max_age_seconds=None):
                    del max_age_seconds
                    expected = hashlib.sha256(self.session_id.encode()).hexdigest()
                    return (self.account_for_subject(subject) is not None
                            and version == 1
                            and isinstance(session_hash, str)
                            and hmac.compare_digest(session_hash, expected))

                @staticmethod
                def account_is_active(account_id):
                    return account_id in {"acct-a", "acct-b"}

                def has_permission(self, subject, account_id, permission, resource_id=None):
                    if (account_id not in self.accounts_for_subject(subject)
                            or permission not in {"backup:view", "backup:create",
                                                  "backup:manage"}):
                        return False
                    if resource_id is None:
                        return True
                    if resource_id == account_id:
                        return True
                    if (account_id, resource_id) in auth.services:
                        return auth.services[(account_id, resource_id)] in {
                            "backup-manager", "servers-manager"}
                    return auth.owner_by_resource.get(resource_id) == account_id

                def permission_details_for_user(self, account_id, subject, capabilities):
                    return [{"capability": capability,
                             "effective": self.has_permission(
                                 subject, account_id, capability)}
                            for capability in capabilities]

                def resource_services_for_account(self, account_id):
                    return list(service_rows.get(account_id, ()))

                def resource_service_id_for_key(self, account_id, service_key, plugin_id):
                    return next((row["id"] for row in service_rows.get(account_id, ())
                                 if row["service_key"] == service_key
                                 and row["plugin_id"] == plugin_id
                                 and service_active(account_id, row["id"], plugin_id)), None)

                def resource_service_is_active(self, account_id, service_id, plugin_id):
                    return service_active(account_id, service_id, plugin_id)

            class OAuthAdminStore:
                @staticmethod
                def get_active_admin(_subject):
                    return None

            class OAuthAccountDirectory:
                @staticmethod
                def for_plugin(_plugin_id):
                    return type("Directory", (), {"list_active": lambda _self: []})()

            class OAuthLocalAuthorization:
                @staticmethod
                def authorize_admin_subject(*_args):
                    return AuthorizationDecision(False, "admin_test_only")

            oauth_lab_store = OAuthLabStore()
            oauth_account_resolver = OAuthAccountResolver(
                OAuthLocalAuthorization(),
                lambda account: {"id": account, "name": "Synthetic " + account},
                oauth_lab_store.account_is_active)
            app.extensions["47flare.plugin_manager"] = manager
            dashboard = app.test_client()
            oauth_csrf = SessionCSRF(form_token_fields=("csrf", "csrf_token"))
            dashboard.testing = True
            with dashboard.session_transaction() as session:
                session["standalone_client_version"] = 1
                session["standalone_client_session_id"] = oauth_lab_store.session_id
            oauth_root = temp / "external-oauth"
            oauth_root.mkdir(mode=0o700)
            oauth_adapter = register_external_oauth(
                app, root=oauth_root, issuer="https://core.synthetic.test",
                rate_key=b"synthetic-oauth-rate-key-32bytes!",
                introspection_secret="synthetic-oauth-introspection-secret-32b",
                identity_service=live, sessions=object(), store=oauth_lab_store,
                auth_store=OAuthAdminStore(), local_authorization=OAuthLocalAuthorization(),
                plugin_manager=manager, resource_registry=registry,
                account_directory=OAuthAccountDirectory(),
                oauth_account_resolver=oauth_account_resolver, account_context=object(),
                audit=audit, csrf=oauth_csrf,
                action_store_key=b"synthetic-action-store-key-32b!!",
                authorization_coordinator=coordinator)
            self.assertIsNotNone(oauth_adapter.action_runtime)
            self.assertIs(oauth_adapter.action_runtime.broker.authorization_coordinator,
                          coordinator)
            self.assertIn("backup-manager.archives.create",
                          oauth_adapter.action_runtime.broker.receipt_resolvers)
            exercise_dashboard_routes()

            def authorize_synthetic_client(account):
                live.account = account
                verifier = ("a" if account == "acct-a" else "b") * 48
                challenge = base64.urlsafe_b64encode(hashlib.sha256(
                    verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
                redirect_uri = "https://client.synthetic.test/callback"
                registered = dashboard.post("/oauth/register", json={
                    "client_name": "47Flare DEV Backup synthetic E2E",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"]})
                self.assertEqual(registered.status_code, 201, registered.get_data(as_text=True))
                client_id = registered.json["client_id"]
                oauth_query = {"response_type": "code", "client_id": client_id,
                    "redirect_uri": redirect_uri, "scope": "mcp:read mcp:write",
                    "state": "synthetic-state-" + account[-1],
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "resource": "https://core.synthetic.test/mcp"}
                consent_page = dashboard.get("/oauth/authorize", query_string=oauth_query)
                self.assertEqual(consent_page.status_code, 200,
                                 consent_page.get_data(as_text=True))
                csrf_match = re.search(rb'name=csrf value="([^"]+)"', consent_page.data)
                self.assertIsNotNone(csrf_match)
                consent = dashboard.post("/oauth/authorize", data={
                    **oauth_query, "csrf": csrf_match.group(1).decode("ascii"),
                    "decision": "allow", "account_id": ["acct-a", "acct-b"]})
                self.assertEqual(consent.status_code, 302, consent.get_data(as_text=True))
                code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
                token_response = dashboard.post("/oauth/token", data={
                    "grant_type": "authorization_code", "client_id": client_id,
                    "redirect_uri": redirect_uri, "code": code,
                    "code_verifier": verifier})
                self.assertEqual(token_response.status_code, 200,
                                 token_response.get_data(as_text=True))
                select_synthetic_account(account)
                return {"Authorization": "Bearer " + token_response.json["access_token"]}

            def select_synthetic_account(account):
                live.account = account
                context_url = "/dashboard/assistant-actions/account-context"
                context_page = dashboard.get(context_url)
                self.assertEqual(context_page.status_code, 200,
                                 context_page.get_data(as_text=True))
                context_csrf = re.search(
                    rb'name="csrf" value="([^\"]+)"', context_page.data)
                family_selector = re.search(
                    rb'name="family" value="([^\"]+)"', context_page.data)
                account_selector = re.search(
                    rb'<option value="([^\"]+)">Synthetic ' +
                    re.escape(account.encode("ascii")) + rb'</option>',
                    context_page.data)
                self.assertIsNotNone(context_csrf)
                self.assertIsNotNone(family_selector)
                self.assertIsNotNone(account_selector)
                selected = dashboard.post(context_url, data={
                    "csrf": context_csrf.group(1).decode("ascii"),
                    "family": family_selector.group(1).decode("ascii"),
                    "account": account_selector.group(1).decode("ascii")})
                self.assertEqual(selected.status_code, 303,
                                 selected.get_data(as_text=True))

            def call_action(headers, action_suffix, parameters, *, key, resource_id=None):
                payload = {"parameters": parameters, "idempotency_key": key}
                if resource_id is not None:
                    payload["resource_id"] = resource_id
                return dashboard.post("/oauth/mcp/v1/actions/backup-manager." + action_suffix,
                                     headers=headers, json=payload)

            def confirm_and_execute(headers, account, site_id, key,
                                    *, simulate_lost_ack=False):
                live.account = account
                before_ids = {row["id"] for row in store.list_metadata(
                    account_id=account, cleanup=False)}
                requested = call_action(headers, "archives.create", {
                    "archive_contents": "site_files_and_associated_sql"},
                    key=key, resource_id=site_id)
                self.assertEqual(requested.status_code, 202, requested.get_json())
                operation_id = requested.json["operation_id"]
                self.assertEqual({row["id"] for row in store.list_metadata(
                    account_id=account, cleanup=False)}, before_ids)
                confirmation_url = "/dashboard/assistant-actions/" + operation_id + "/confirm"
                confirmation_page = dashboard.get(confirmation_url)
                self.assertEqual(confirmation_page.status_code, 200,
                                 confirmation_page.get_data(as_text=True))
                csrf_match = re.search(rb'name="csrf" value="([^"]+)"',
                                        confirmation_page.data)
                self.assertIsNotNone(csrf_match)
                confirmation_csrf = csrf_match.group(1).decode("ascii")
                approved = dashboard.post(confirmation_url,
                                          data={"csrf": confirmation_csrf})
                self.assertEqual(approved.status_code, 303,
                                 approved.get_data(as_text=True))
                execute_url = "/oauth/mcp/v1/actions/execute-approved"
                if simulate_lost_ack:
                    original_create = plugin._create_single_archive
                    effect_calls = 0

                    def lose_handler_ack(*args, **kwargs):
                        nonlocal effect_calls
                        original_create(*args, **kwargs)
                        effect_calls += 1
                        raise RuntimeError("synthetic_response_lost_after_archive_commit")

                    with patch.object(plugin, "_create_single_archive",
                                      side_effect=lose_handler_ack):
                        interrupted = dashboard.post(execute_url,
                            headers=headers, json={"operation_id": operation_id})
                    self.assertIn(interrupted.status_code, (500, 502, 503),
                                  interrupted.get_json())
                    state_db = oauth_adapter.action_store._connect()
                    try:
                        operation_state = state_db.execute(
                            "SELECT state FROM assistant_action_invocations "
                            "WHERE operation_id=?", (operation_id,)).fetchone()
                    finally:
                        state_db.close()
                    self.assertIsNotNone(operation_state)
                    self.assertEqual(operation_state["state"], "uncertain")
                    authorization_claim = coordinator.claim_for_request(operation_id)
                    self.assertIsNotNone(authorization_claim)
                    self.assertNotIn(authorization_claim.command_id,
                                     interrupted.get_data(as_text=True))
                    after_effect_ids = {row["id"] for row in store.list_metadata(
                        account_id=account, cleanup=False)}
                    self.assertEqual(len(after_effect_ids - before_ids), 1)
                    # The next approved execution resolves the durable plugin receipt;
                    # it must not dispatch the archive handler a second time.
                    resolver_calls = 0
                    original_resolver = store.assistant_action_receipt

                    def count_resolver_call(**kwargs):
                        nonlocal resolver_calls
                        resolver_calls += 1
                        return original_resolver(**kwargs)

                    with patch.object(store, "assistant_action_receipt",
                                      side_effect=count_resolver_call):
                        completed = dashboard.post(execute_url, headers=headers,
                            json={"operation_id": operation_id})
                    self.assertEqual(effect_calls, 1)
                    self.assertEqual(resolver_calls, 1)
                    self.assertEqual(after_effect_ids, {row["id"] for row in
                        store.list_metadata(account_id=account, cleanup=False)})
                    self.assertNotIn(authorization_claim.command_id,
                                     completed.get_data(as_text=True))
                    self.assertNotIn(authorization_claim.binding_digest,
                                     completed.get_data(as_text=True))
                else:
                    completed = dashboard.post(execute_url,
                        headers=headers, json={"operation_id": operation_id})
                self.assertEqual(completed.status_code, 200, completed.get_json())
                self.assertEqual(completed.json["status"], "completed")
                return completed.json["result"], confirmation_csrf

            headers_a = authorize_synthetic_client("acct-a")
            catalog_a = dashboard.get("/oauth/mcp/v1/actions", headers=headers_a)
            self.assertEqual(catalog_a.status_code, 200, catalog_a.get_json())
            catalog_ids_a = {row["id"] for row in catalog_a.json["actions"]}
            self.assertTrue({"backup-manager.sites.list", "backup-manager.archives.list",
                             "backup-manager.archives.create"}.issubset(catalog_ids_a))
            listed_sites_a = call_action(headers_a, "sites.list",
                {"limit": 20, "offset": 0}, key="synthetic_sites_list_a_0001")
            self.assertEqual(listed_sites_a.status_code, 200, listed_sites_a.get_json())
            self.assertEqual([row["id"] for row in listed_sites_a.json["result"]["sites"]],
                             [sites["acct-a"]])
            listed_archives_a = call_action(headers_a, "archives.list", {"limit": 10},
                key="synthetic_archives_list_a_0001")
            self.assertEqual(listed_archives_a.status_code, 200, listed_archives_a.get_json())
            account_a_archive_ids = {row["id"] for row in store.list_metadata(
                account_id="acct-a", cleanup=False)}
            account_b_archive_ids = {row["id"] for row in store.list_metadata(
                account_id="acct-b", cleanup=False)}
            returned_archive_ids = {row["id"] for row in
                listed_archives_a.json["result"]["archives"]}
            self.assertTrue(returned_archive_ids.issubset(account_a_archive_ids))
            self.assertTrue(returned_archive_ids.isdisjoint(account_b_archive_ids))
            cross_account_action = call_action(headers_a, "archives.create", {
                "archive_contents": "site_files_and_associated_sql"},
                key="synthetic_oauth_cross_ab_0001", resource_id=sites["acct-b"])
            self.assertEqual(cross_account_action.status_code, 403,
                             cross_account_action.get_json())
            result_a_core, core_csrf = confirm_and_execute(
                headers_a, "acct-a", sites["acct-a"], "synthetic_core_confirm_a_0001",
                simulate_lost_ack=True)
            oauth_artifact_a_id = result_a_core["id"]
            self.assertEqual(result_a_core["state"], "created")
            artifacts_a_before_replay = len(store.list_metadata(
                account_id="acct-a", cleanup=False))
            replay_a_core = call_action(headers_a, "archives.create", {
                "archive_contents": "site_files_and_associated_sql"},
                key="synthetic_core_confirm_a_0001", resource_id=sites["acct-a"])
            self.assertEqual(replay_a_core.status_code, 200, replay_a_core.get_json())
            self.assertTrue(replay_a_core.json.get("replayed"))
            self.assertEqual(len(store.list_metadata(account_id="acct-a", cleanup=False)),
                             artifacts_a_before_replay)

            live.account = "acct-a"
            oauth_download_url_a = (
                "/dashboard/client/backups/download/" + oauth_artifact_a_id)
            oauth_download_a = dashboard.get(oauth_download_url_a)
            self.assertEqual(oauth_download_a.status_code, 200)
            self.assertEqual(oauth_download_a.mimetype, "application/zip")
            with zipfile.ZipFile(io.BytesIO(oauth_download_a.data)) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.read("site/index.html"),
                                 ("synthetic " + sites["acct-a"]).encode())
            oauth_download_a.close()

            # The Core issued CSRF value from the authenticated confirmation page
            # is also accepted by the modular plugin's host-guarded admin route.
            live.role = "superadmin"
            revoked_oauth_artifact = dashboard.post(
                "/dashboard/admin/backups/artifacts/" + oauth_artifact_a_id + "/revoke",
                headers={"X-CSRF-Token": core_csrf})
            self.assertEqual(revoked_oauth_artifact.status_code, 204,
                             revoked_oauth_artifact.get_data(as_text=True))
            self.assertTrue(any(event == "backup-manager.backup.revoked"
                                for event, _fields in audit.events))
            live.role = "client"
            live.account = "acct-a"
            self.assertEqual(dashboard.get(oauth_download_url_a).status_code, 404)

            # One OAuth family consented to both synthetic accounts. Switch the
            # Core-held account context while reusing the same bearer family.
            select_synthetic_account("acct-b")
            headers_b = headers_a
            catalog_b = dashboard.get("/oauth/mcp/v1/actions", headers=headers_b)
            self.assertEqual(catalog_b.status_code, 200, catalog_b.get_json())
            listed_sites_b = call_action(headers_b, "sites.list",
                {"limit": 20, "offset": 0}, key="synthetic_sites_list_b_0001")
            self.assertEqual(listed_sites_b.status_code, 200, listed_sites_b.get_json())
            self.assertEqual([row["id"] for row in listed_sites_b.json["result"]["sites"]],
                             [sites["acct-b"]])
            listed_archives_b = call_action(headers_b, "archives.list", {"limit": 10},
                key="synthetic_archives_list_b_0001")
            self.assertEqual(listed_archives_b.status_code, 200, listed_archives_b.get_json())
            account_b_archive_ids = {row["id"] for row in store.list_metadata(
                account_id="acct-b", cleanup=False)}
            returned_b_archive_ids = {row["id"] for row in
                listed_archives_b.json["result"]["archives"]}
            self.assertTrue(returned_b_archive_ids.issubset(account_b_archive_ids))
            result_b_core, _csrf_b = confirm_and_execute(
                headers_b, "acct-b", sites["acct-b"], "synthetic_core_confirm_b_0001")
            self.assertEqual(result_b_core["state"], "created")
            live.account = "acct-b"
            self.assertEqual(dashboard.get(oauth_download_url_a).status_code, 404)
            oauth_download_b = dashboard.get(
                "/dashboard/client/backups/download/" + result_b_core["id"])
            self.assertEqual(oauth_download_b.status_code, 200)
            oauth_download_b.close()

            self.assertGreaterEqual(sum(event == "assistant_action_confirmation_requested"
                                        for event, _fields in audit.events), 2)
            self.assertGreaterEqual(sum(event == "assistant_action_confirmation_approval_attempt"
                                        for event, _fields in audit.events), 2)
            self.assertGreaterEqual(sum(event == "assistant_action_executed"
                                        for event, _fields in audit.events), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
