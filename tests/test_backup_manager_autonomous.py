import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "plugins"))

from backup_manager.artifact_store import ArtifactStoreError, PrivateArtifactStore
from backup_manager.executor_agent import (BackupAgentHandler, BackupExecutor,
    BackupAgentHTTPServer, ExecutorError, canonical_json)
from backup_manager.transport import BackupExecutorClient
from backup_manager.plugin import BackupManagerPlugin
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
    ClientContext, Identity)
from core.plugin_registry import manifest_from_mapping
from core.resource_registry import SQLiteResourceRegistry
from flask import Flask, abort, request


def make_zip():
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("site/index.html", b"synthetic website")
        archive.writestr("database/db-a.sql", b"CREATE TABLE synthetic(id INT);\n")
    return target.getvalue()


class AutonomousBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mc-backup-autonomous-"))
        self.sites = self.tmp / "sites"
        self.creds = self.tmp / "credentials"
        self.state = self.tmp / "executor-state"
        self.sites.mkdir()
        self.creds.mkdir()
        (self.sites / "acct-a").mkdir()
        (self.sites / "acct-a" / "index.html").write_bytes(b"synthetic site")
        (self.sites / "acct-a" / ".env").write_text("synthetic-secret")
        (self.sites / "acct-a" / "wp-config.php").write_text("synthetic-secret")
        (self.creds / "db-a.cnf").write_text("[client]\nuser=synthetic\n")
        self.key = b"synthetic-backup-key-0123456789abcdef"
        self.config = {"sites_root": str(self.sites),
            "credentials_root": str(self.creds),
            "sites": {"site-a": {"path": "acct-a", "databases": {
                "db-a": {"name": "synthetic_a", "credentials_file": "db-a.cnf"}}}}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_signed_executor_streams_synthetic_site_and_sql_over_tls(self):
        def dump(db, output, remaining):
            data = b"CREATE TABLE synthetic(id INT);\n"
            if len(data) > remaining:
                raise ExecutorError("database_dump_limit")
            output.write(data)
            return len(data)

        executor = BackupExecutor(config=self.config, hmac_key=self.key,
            state_dir=self.state, dump_runner=dump)
        cert_pem, key_pem = self._certificate()
        (self.tmp / "tls.crt").write_bytes(cert_pem)
        (self.tmp / "tls.key").write_bytes(key_pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.tmp / "tls.crt", self.tmp / "tls.key")
        BackupAgentHandler.executor = executor
        server = BackupAgentHTTPServer(("127.0.0.1", 0), BackupAgentHandler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = BackupExecutorClient({"url": f"https://localhost:{server.server_port}",
                "ca_pem": cert_pem.decode(), "hmac_key": self.key.hex()})
            archive_data = b"".join(client.stream_backup("site-a", ["db-a"]))
            with zipfile.ZipFile(io.BytesIO(archive_data)) as archive:
                self.assertEqual(archive.namelist(), ["site/index.html", "database/db-a.sql"])
                self.assertEqual(archive.read("site/index.html"), b"synthetic site")
                self.assertIn(b"CREATE TABLE synthetic", archive.read("database/db-a.sql"))
                self.assertEqual(archive.testzip(), None)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_request_signature_replay_scope_and_fixed_path_are_enforced(self):
        executor = BackupExecutor(config=self.config, hmac_key=self.key,
                                  state_dir=self.state, dump_runner=lambda *_: 0)
        request = {"version": 1, "nonce": "n" * 32, "timestamp": int(time.time()),
                   "site_id": "site-a", "database_ids": ["db-a"]}
        body = canonical_json(request)
        signature = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        self.assertEqual(executor.verify_request(body, signature), request)
        with self.assertRaises(ExecutorError):
            executor.verify_request(body, signature)
        request["nonce"] = "x" * 32
        body = canonical_json(request)
        with self.assertRaises(ExecutorError):
            executor.verify_request(body, "0" * 64)
        with self.assertRaises(ExecutorError):
            executor.create_archive({"site_id": "site-a", "database_ids": ["foreign-db"]})
        invalid = {**self.config, "sites": {"site-a": {"path": "../outside",
            "databases": {}}}}
        with self.assertRaises(ExecutorError):
            BackupExecutor(config=invalid, hmac_key=self.key,
                           state_dir=self.tmp / "bad-state", dump_runner=lambda *_: 0)

    def test_executor_concurrency_limit_is_enforced(self):
        executor = BackupExecutor(config=self.config, hmac_key=self.key,
                                  state_dir=self.state, dump_runner=lambda *_: 0)
        self.assertTrue(executor.capacity.acquire(blocking=False))
        self.assertTrue(executor.capacity.acquire(blocking=False))
        try:
            with self.assertRaises(ExecutorError):
                executor.create_archive({"site_id": "site-a", "database_ids": ["db-a"]})
        finally:
            executor.capacity.release()
            executor.capacity.release()

    def test_disk_store_isolation_quota_revocation_and_expiry(self):
        store = PrivateArtifactStore(self.tmp / "archive-store")
        payload = make_zip()
        artifact = store.create(account_id="acct-a", service_id="svc-a", site_id="site-a",
            database_ids=["db-a"], expires_at=int(time.time()) + 60,
            chunks=(payload[index:index + 11] for index in range(0, len(payload), 11)),
            max_archive_bytes=len(payload), max_account_bytes=len(payload),
            max_global_bytes=len(payload), max_artifacts=3)
        metadata = store.metadata(artifact, account_id="acct-a")
        self.assertEqual(metadata["size_bytes"], len(payload))
        self.assertIsNone(store.metadata(artifact, account_id="acct-b"))
        with store.open_read(artifact, account_id="acct-a") as stream:
            self.assertEqual(stream.read(), payload)
        with self.assertRaises(ArtifactStoreError):
            store.create(account_id="acct-a", service_id="svc-a", site_id="site-a",
                database_ids=["db-a"], expires_at=int(time.time()) + 60,
                chunks=(payload,), max_archive_bytes=len(payload),
                max_account_bytes=len(payload), max_global_bytes=len(payload), max_artifacts=3)
        self.assertTrue(store.revoke(artifact, actor_id="synthetic-admin", reason="test"))
        self.assertIsNone(store.open_read(artifact, account_id="acct-a"))
        expired = store.create(account_id="acct-a", service_id="svc-a", site_id="site-a",
            database_ids=["db-a"], expires_at=int(time.time()) + 60,
            chunks=(payload,), max_archive_bytes=len(payload),
            max_account_bytes=len(payload), max_global_bytes=len(payload), max_artifacts=3)
        self.assertEqual(store.cleanup_expired(now=int(time.time()) + 61), 1)
        self.assertIsNone(store.metadata(expired, account_id="acct-a"))

    def test_assistant_create_idempotency_reuses_archive_and_binds_operation(self):
        store = PrivateArtifactStore(self.tmp / "assistant-idempotency-store")
        payload = make_zip()
        binding = {"action": "backup-manager.archives.create", "actor_id": "user-a",
                   "account_id": "acct-a", "service_id": "svc-a", "site_id": "site-a",
                   "database_ids": ["db-a"]}
        options = dict(account_id="acct-a", service_id="svc-a", site_id="site-a",
            database_ids=["db-a"], expires_at=int(time.time()) + 3600,
            max_archive_bytes=len(payload), max_account_bytes=2 * len(payload),
            max_global_bytes=2 * len(payload), max_artifacts=4,
            idempotency_key="synthetic_action_request_0001", idempotency_binding=binding)
        first = store.create(chunks=(payload,), **options)
        second_stream_consumed = []

        def duplicate_chunks():
            second_stream_consumed.append(True)
            yield payload

        duplicate = store.create(chunks=duplicate_chunks(), **options)
        self.assertEqual(duplicate, first)
        self.assertEqual(second_stream_consumed, [])
        self.assertEqual(store.count(account_id="acct-a"), 1)
        changed_binding = {**binding, "site_id": "site-b"}
        with self.assertRaisesRegex(ArtifactStoreError, "artifact_idempotency_conflict"):
            store.create(**{**options, "chunks": (payload,),
                            "idempotency_binding": changed_binding})
        self.assertEqual(store.count(account_id="acct-a"), 1)
        self.assertTrue(store.revoke(first, actor_id="synthetic-admin", reason="test"))
        store.cleanup_expired(now=int(time.time()) + 10 * 365 * 86400)
        with self.assertRaisesRegex(ArtifactStoreError, "artifact_idempotency_result_unavailable"):
            store.create(chunks=(payload,), **options)
        self.assertEqual(store.count(account_id="acct-a"), 0)

    def test_action_receipt_replays_after_post_commit_failure_without_second_zip(self):
        store = PrivateArtifactStore(self.tmp / "assistant-receipt-store")
        payload = make_zip()
        digest = "a" * 64
        binding = {"action": "backup-manager.archives.create", "actor_id": "user-a",
                   "account_id": "acct-a", "service_id": "svc-a", "site_id": "site-a",
                   "database_ids": ["db-a"]}
        options = dict(account_id="acct-a", service_id="svc-a", site_id="site-a",
            database_ids=["db-a"], expires_at=int(time.time()) + 3600,
            max_archive_bytes=len(payload), max_account_bytes=2 * len(payload),
            max_global_bytes=2 * len(payload), max_artifacts=4,
            idempotency_key="synthetic_receipt_request_0001", idempotency_binding=binding,
            action_command_id="synthetic-command-0001", action_binding_digest=digest,
            receipt_result_factory=lambda fields: {
                "id": fields["id"], "type": "individual", "state": "created",
                "size_bytes": fields["size_bytes"],
                "created_at": datetime.fromtimestamp(fields["created_at"], timezone.utc).isoformat(),
                "expires_at": datetime.fromtimestamp(fields["expires_at"], timezone.utc).isoformat(),
                "download_requires_dashboard_authorization": True,
            })

        created = store.create(chunks=(payload,), **options)
        # Model a process failure after the ZIP and its receipt committed but
        # before the broker received the handler response.
        with self.assertRaisesRegex(RuntimeError, "synthetic_handler_response_lost"):
            raise RuntimeError("synthetic_handler_response_lost")

        receipt = store.assistant_action_receipt(
            command_id="synthetic-command-0001", binding_digest=digest)
        self.assertEqual(receipt["status"], "completed")
        self.assertEqual(receipt["result"]["id"], created)
        consumed = []

        def duplicate_chunks():
            consumed.append(True)
            yield payload

        duplicate = store.create(chunks=duplicate_chunks(), **options)
        self.assertEqual(duplicate, created)
        self.assertEqual(consumed, [])
        self.assertEqual(store.count(account_id="acct-a"), 1)
        self.assertEqual(store.assistant_action_receipt(
            command_id="synthetic-command-0001", binding_digest=digest), receipt)

    def test_store_rejects_zip_slip_and_unlisted_database(self):
        store = PrivateArtifactStore(self.tmp / "archive-store")
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("site/../../outside.txt", b"escape")
            archive.writestr("database/db-a.sql", b"SELECT 1")
        data = payload.getvalue()
        with self.assertRaises(ArtifactStoreError):
            store.create(account_id="acct-a", service_id="svc-a", site_id="site-a",
                database_ids=["db-a"], expires_at=int(time.time()) + 60,
                chunks=(data,), max_archive_bytes=len(data),
                max_account_bytes=len(data), max_global_bytes=len(data))

    def test_store_rejects_archive_over_size_limit(self):
        store = PrivateArtifactStore(self.tmp / "archive-size-store")
        payload = make_zip()
        with self.assertRaises(ArtifactStoreError):
            store.create(account_id="acct-a", service_id="svc-a", site_id="site-a",
                database_ids=["db-a"], expires_at=int(time.time()) + 60,
                chunks=(payload,), max_archive_bytes=len(payload) - 1,
                max_account_bytes=len(payload), max_global_bytes=len(payload))

    def test_service_quota_is_shared_across_accounts(self):
        store = PrivateArtifactStore(self.tmp / "service-quota-store")
        payload = make_zip()
        kwargs = dict(service_id="shared-service", site_id="site-a", database_ids=["db-a"],
            expires_at=int(time.time()) + 60, chunks=(payload,),
            max_archive_bytes=len(payload), max_account_bytes=2 * len(payload),
            max_global_bytes=3 * len(payload), max_service_bytes=len(payload), max_artifacts=3)
        store.create(account_id="acct-a", **kwargs)
        with self.assertRaises(ArtifactStoreError):
            store.create(account_id="acct-b", **kwargs)

    def test_customer_dashboard_registry_authorization_and_download_flow(self):
        from types import SimpleNamespace
        from flask import jsonify

        account = {"id": "acct-a"}
        identity = Identity("customer-a", "acct-a", "client")
        client_context = lambda: ClientContext(account["id"], account["id"])
        services_map = {}
        service_rows = {"acct-a": [], "acct-b": []}
        active = {"core": True, "servers-manager": True, "backup-manager": True}
        registry = SQLiteResourceRegistry(self.tmp / "registry.sqlite3",
            service_is_active=lambda acct, service, plugin:
                services_map.get((acct, service)) == plugin,
            services_for_account=lambda acct: tuple(service_rows.get(acct, ())),
            core_servers_for_account=lambda _acct: ())
        registry.initialize_schema()
        registry.synchronize_lifecycle(active)
        def reg_manifest(name, types=(), relations=()):
            return manifest_from_mapping({"name": name, "version": "1.0.0",
                "entrypoint": f"{name.replace('-', '_')}:create_plugin",
                "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
                "permissions": [], "services": [], "resource_registry": {
                    "version": 1, "types": list(types), "relations": list(relations)}})
        servers_manager_manifest = reg_manifest("servers-manager", (
            {"id": "server", "version": "1.0.0", "metadata": {"name": "string"}},
            {"id": "hosting", "version": "1.0.0", "metadata": {"name": "string"}},
            {"id": "site", "version": "1.0.0", "metadata": {"name": "string"}},
            {"id": "database", "version": "1.0.0", "metadata": {"name": "string"}},), (
            {"id": "servers-manager.server.hosts_hosting", "source_type": "server", "target_type": "hosting"},
            {"id": "servers-manager.hosting.contains_site", "source_type": "hosting", "target_type": "site"},
            {"id": "servers-manager.site.uses_database", "source_type": "site", "target_type": "database"},))
        audit = SimpleNamespace(events=[], emit=lambda event, fields:
            audit.events.append((event, dict(fields))))
        authorize = SimpleNamespace(authorize=lambda _req: AuthorizationDecision(True))
        identity_service = SimpleNamespace(current_identity=lambda: identity)
        for account_id in ("acct-a", "acct-b"):
            services_map[(account_id, "servers-manager.inventory")] = "servers-manager"
        for account_id, service_id in (("acct-a", "backup-archives-a"),
                                       ("acct-b", "backup-archives-b")):
            services_map[(account_id, service_id)] = "backup-manager"
            service_rows[account_id].append({
                "id": service_id, "name": "Synthetic Backup Archives",
                "service_type": "backup_storage", "status": "active",
                "catalog_status": "active", "plugin_id": "backup-manager",
                "service_key": "backup-manager.archives"})
        common = dict(identity=identity_service, client_context=client_context,
            authorization=authorize, account_context_resolver=None,
            active_plugin=lambda plugin: active.get(plugin) is True)
        servers_manager = registry.for_plugin("servers-manager", servers_manager_manifest, **common)
        server = servers_manager.register("acct-a", "servers-manager.inventory", "server",
            "synthetic-server", {"name": "Synthetic server"})
        hosting = servers_manager.register("acct-a", "servers-manager.inventory", "hosting",
            "synthetic-hosting", {"name": "Synthetic hosting"})
        site = servers_manager.register("acct-a", "servers-manager.inventory", "site",
            "synthetic-site", {"name": "acct-a.example.test"})
        site2 = servers_manager.register("acct-a", "servers-manager.inventory", "site",
            "synthetic-site-2", {"name": "site2.example.test"})
        site3 = servers_manager.register("acct-a", "servers-manager.inventory", "site",
            "synthetic-site-3", {"name": "site3.example.test"})
        database = servers_manager.register("acct-a", "servers-manager.inventory", "database",
            "synthetic-database", {"name": "Synthetic database"})
        database2 = servers_manager.register("acct-a", "servers-manager.inventory", "database",
            "synthetic-database-2", {"name": "Synthetic database 2"})
        database3 = servers_manager.register("acct-a", "servers-manager.inventory", "database",
            "synthetic-database-3", {"name": "Synthetic database 3"})
        database4 = servers_manager.register("acct-a", "servers-manager.inventory", "database",
            "synthetic-database-4", {"name": "Synthetic database 4"})
        servers_manager.relate(server.id, "servers-manager.server.hosts_hosting", hosting.id)
        servers_manager.relate(hosting.id, "servers-manager.hosting.contains_site", site.id)
        servers_manager.relate(hosting.id, "servers-manager.hosting.contains_site", site2.id)
        servers_manager.relate(hosting.id, "servers-manager.hosting.contains_site", site3.id)
        servers_manager.relate(site.id, "servers-manager.site.uses_database", database.id)
        servers_manager.relate(site.id, "servers-manager.site.uses_database", database2.id)
        servers_manager.relate(site2.id, "servers-manager.site.uses_database", database3.id)
        servers_manager.relate(site3.id, "servers-manager.site.uses_database", database4.id)
        for folder, content in (("acct-a2", b"synthetic site two"), ("acct-a3", b"synthetic site three")):
            path = self.sites / folder
            path.mkdir()
            (path / "index.html").write_bytes(content)
        foreign_hosting = servers_manager.register("acct-b", "servers-manager.inventory", "hosting",
            "foreign-hosting", {"name": "Foreign hosting"})
        foreign_site = servers_manager.register("acct-b", "servers-manager.inventory", "site",
            "foreign-site", {"name": "acct-b.example.test"})
        foreign_database = servers_manager.register("acct-b", "servers-manager.inventory", "database",
            "foreign-database", {"name": "Foreign database"})
        servers_manager.relate(foreign_hosting.id, "servers-manager.hosting.contains_site", foreign_site.id)
        servers_manager.relate(foreign_site.id, "servers-manager.site.uses_database", foreign_database.id)
        manifest_data = json.loads(
            (ROOT / "plugins" / "backup_manager" / "manifest.json").read_text(encoding="utf-8"))
        # The local Core fixture parser predates assistant-action service and
        # receipt-result schema extensions; those are validated by the vertical
        # candidate-Core test.
        for action in manifest_data["assistant_actions"]:
            action.pop("service", None)
            action.pop("result_schema", None)
        backup_manifest = manifest_from_mapping(manifest_data)
        resources = registry.for_plugin("backup-manager", backup_manifest,
            readable_types=("server", "hosting", "site", "database"),
            readable_relations=("servers-manager.server.hosts_hosting",
                "servers-manager.hosting.contains_site", "servers-manager.site.uses_database"), **common)

        class CustomerStoragePort:
            def __init__(inner):
                inner.measurements = []
            def record(inner, **measurement):
                resource_id = measurement["resource_id"]
                assert registry.is_active_resource(
                    account_id="acct-a", plugin_id="backup-manager",
                    service_id="backup-archives-a", resource_type="backup_archive",
                    resource_id=resource_id,
                    active_plugin=lambda name: active.get(name) is True)
                inner.measurements.append(dict(measurement))

        customer_storage = CustomerStoragePort()

        def dump(db, output, remaining):
            data = b"CREATE TABLE synthetic_site(id INT);\n"
            if len(data) > remaining:
                raise ExecutorError("database_dump_limit")
            output.write(data)
            return len(data)
        executor = BackupExecutor(config={"sites_root": str(self.sites),
            "credentials_root": str(self.creds), "sites": {
                site.id: {"path": "acct-a", "databases": {
                    database.id: {"name": "synthetic_a", "credentials_file": "db-a.cnf"},
                    database2.id: {"name": "synthetic_a_aux", "credentials_file": "db-a.cnf"}}},
                site2.id: {"path": "acct-a2", "databases": {
                    database3.id: {"name": "synthetic_b", "credentials_file": "db-a.cnf"}}},
                site3.id: {"path": "acct-a3", "databases": {
                    database4.id: {"name": "synthetic_c", "credentials_file": "db-a.cnf"}}}}},
            hmac_key=self.key, state_dir=self.state, dump_runner=dump)
        cert_pem, key_pem = self._certificate()
        (self.tmp / "flow.crt").write_bytes(cert_pem)
        (self.tmp / "flow.key").write_bytes(key_pem)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.tmp / "flow.crt", self.tmp / "flow.key")
        BackupAgentHandler.executor = executor
        server_http = BackupAgentHTTPServer(("127.0.0.1", 0), BackupAgentHandler)
        server_http.socket = tls.wrap_socket(server_http.socket, server_side=True)
        worker = threading.Thread(target=server_http.serve_forever, daemon=True)
        worker.start()
        executor_map = {server.id: {"url": f"https://localhost:{server_http.server_port}",
            "ca_pem": cert_pem.decode(), "hmac_key": self.key.hex()}}
        class Settings:
            def get(self, _key): return None
            def get_secret(self, _key): return json.dumps(executor_map)
        app = Flask("backup-manager-e2e", template_folder=str(ROOT / "templates"))
        app.secret_key = "synthetic-only"
        app.jinja_env.globals["core_csrf_token"] = lambda: "synthetic-csrf"
        permissions = {}
        context = SimpleNamespace(services=SimpleNamespace(identity=identity_service, client_context=client_context,
            authorization=authorize, audit=audit,
            plugin_ports={"core.customer_storage": customer_storage}), resources=resources,
            settings=Settings(), add_blueprint=lambda bp, policies:
                (permissions.update(policies), app.register_blueprint(bp)),
            add_menu_item=lambda _item: None, add_permission=lambda _permission: None,
            register_periodic_task=lambda *_: None)
        store = PrivateArtifactStore(self.tmp / "customer-store")
        plugin = BackupManagerPlugin(store=store)
        plugin.register(context)
        @app.before_request
        def core_route_guard():
            if request.endpoint and request.endpoint.startswith("backup_manager."):
                policy = permissions.get(request.endpoint.rsplit(".", 1)[-1], {})
                if request.method not in policy:
                    abort(403)
                if request.method == "POST" and request.headers.get("X-CSRF-Token") != "synthetic-csrf":
                    abort(400)
        http = app.test_client()
        try:
            page = http.get("/dashboard/client/backups")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"acct-a.example.test", page.data)
            self.assertNotIn(b"acct-b.example.test", page.data)
            self.assertEqual(http.post(f"/dashboard/client/backups/{foreign_site.id}",
                headers={"X-CSRF-Token": "synthetic-csrf"}).status_code, 404)
            requested = http.post(f"/dashboard/client/backups/{site.id}",
                headers={"X-CSRF-Token": "synthetic-csrf"})
            self.assertEqual(requested.status_code, 201, requested.data)
            downloaded = http.get(requested.json["download"])
            self.assertEqual(downloaded.status_code, 200)
            self.assertEqual(len(customer_storage.measurements), 1)
            self.assertEqual(customer_storage.measurements[0]["usage_bytes"], len(downloaded.data))
            self.assertEqual(customer_storage.measurements[0]["state"], "measured")
            self.assertIsNone(customer_storage.measurements[0]["assigned_bytes"])
            self.assertTrue(any(row["id"] == customer_storage.measurements[0]["resource_id"]
                                and row["type"] == "backup_archive"
                                and row["provider_id"] == "backup-manager"
                                for row in registry.admin_account_snapshot("acct-a")["resources"]))
            self.assertFalse(any(row["type"] == "backup_archive"
                                 for row in registry.admin_account_snapshot("acct-b")["resources"]))
            with zipfile.ZipFile(io.BytesIO(downloaded.data)) as archive:
                self.assertEqual(archive.read("site/index.html"), b"synthetic site")
                self.assertIn(b"CREATE TABLE synthetic_site", archive.read(
                    "database/" + database.id + ".sql"))
            downloaded.close()
            missing_site_config = executor.sites.pop(site3.id)
            failed_bundle = http.post("/dashboard/client/backups/all",
                headers={"X-CSRF-Token": "synthetic-csrf"})
            self.assertEqual(failed_bundle.status_code, 503)
            self.assertEqual(store.count(account_id="acct-a"), 1)
            executor.sites[site3.id] = missing_site_config
            resolver = plugin._resolve_site
            resolution_count = {"value": 0}
            def revoke_during_generation(*args, **kwargs):
                resolution_count["value"] += 1
                if resolution_count["value"] == 4:
                    raise LookupError("synthetic_permission_revoked_during_generation")
                return resolver(*args, **kwargs)
            plugin._resolve_site = revoke_during_generation
            denied_partial = http.post("/dashboard/client/backups/all",
                headers={"X-CSRF-Token": "synthetic-csrf"})
            self.assertEqual(denied_partial.status_code, 404)
            self.assertEqual(store.count(account_id="acct-a"), 1)
            plugin._resolve_site = resolver
            bundle_response = http.post("/dashboard/client/backups/all",
                headers={"X-CSRF-Token": "synthetic-csrf"})
            self.assertEqual(bundle_response.status_code, 303)
            bundle_download_url = bundle_response.headers["Location"]
            bundle_download = http.get(bundle_download_url)
            self.assertEqual(bundle_download.status_code, 200)
            with zipfile.ZipFile(io.BytesIO(bundle_download.data)) as archive:
                names = set(archive.namelist())
                self.assertEqual(archive.testzip(), None)
                self.assertIn("acct-a.example.test/files/index.html", names)
                self.assertIn("acct-a.example.test/synthetic-database.sql", names)
                self.assertIn("acct-a.example.test/synthetic-database-2.sql", names)
                self.assertIn("site2.example.test/files/index.html", names)
                self.assertIn("site2.example.test/database.sql", names)
                self.assertIn("site3.example.test/files/index.html", names)
                self.assertNotIn("acct-b.example.test/files/index.html", names)
                self.assertEqual(len([name for name in names if name.endswith(".sql")]), 4)
            bundle_download.close()
            bundle_artifact_id = bundle_download_url.rsplit("/", 1)[-1]
            identity = Identity("synthetic-admin", None, "superadmin")
            self.assertEqual(http.post(
                f"/dashboard/admin/backups/artifacts/{bundle_artifact_id}/revoke",
                headers={"X-CSRF-Token": "synthetic-csrf"}).status_code, 204)
            identity = Identity("customer-a", "acct-a", "client")
            self.assertEqual(http.get(bundle_download_url).status_code, 404)
            artifact_id = requested.json["id"]
            identity = Identity("synthetic-admin", None, "superadmin")
            revoked = http.post(f"/dashboard/admin/backups/artifacts/{artifact_id}/revoke",
                headers={"X-CSRF-Token": "synthetic-csrf"})
            self.assertEqual(revoked.status_code, 204)
            identity = Identity("customer-a", "acct-a", "client")
            self.assertEqual(http.get(requested.json["download"]).status_code, 404)
            account["id"] = "acct-b"
            self.assertEqual(http.get(requested.json["download"]).status_code, 404)
        finally:
            server_http.shutdown()
            server_http.server_close()
            worker.join(timeout=2)
            plugin.shutdown(context)

    def _certificate(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        from datetime import datetime, timedelta, timezone
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(private_key, hashes.SHA256()))
        return (cert.public_bytes(serialization.Encoding.PEM),
                private_key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
