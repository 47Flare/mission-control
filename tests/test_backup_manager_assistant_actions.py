from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, Mock

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "plugins"))

from backup_manager.plugin import BackupManagerPlugin
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.plugin_registry import manifest_from_mapping


class AuditRecorder:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, *, context=None):
        self.events.append((event, dict(fields)))


class StoreRecorder:
    def __init__(self):
        self.account_queries = []
        self.rows = []

    def list_metadata(self, *, account_id, limit=32, cleanup=True):
        self.account_queries.append((account_id, limit))
        self.cleanup_options = getattr(self, "cleanup_options", []) + [cleanup]
        return self.rows[:limit]


class BackupManagerAssistantActionTests(unittest.TestCase):
    def setUp(self):
        self.identity = Identity("synthetic-user-a", "synthetic-account-a", "client", True)
        self.client = ClientContext("synthetic-account-a", "synthetic-account-a")
        self.audit = AuditRecorder()
        self.store = StoreRecorder()
        self.calls = []
        self.permission_decisions = {}
        self.permission_calls = []
        self.context = SimpleNamespace(
            services=SimpleNamespace(
                identity=SimpleNamespace(current_identity=lambda: self.identity),
                client_context=lambda: self.client,
                authorization=SimpleNamespace(
                    authorize=self._authorize),
            ),
            resources=SimpleNamespace(
                resolve_service_id=Mock(return_value="svc-backup-account-a")),
        )
        self.handlers = {}
        self.receipt_resolvers = {}
        self.context.register_assistant_action = self._register_action
        self.plugin = BackupManagerPlugin(store=self.store)
        self.plugin._audit = self.audit
        self.plugin._context = self.context
        self.plugin._eligible_sites = lambda _context: [{
            "id": "site-a", "domain": "a.example.test", "database_count": 1,
            "executor_ready": True,
        }]
        self.plugin._authorized_archive_summary = lambda _context, record, account_id: {
            "id": record["id"], "label": "a.example.test", "site_labels": ["a.example.test"],
            "type": "individual", "site_count": 1, "database_count": 1,
            "size_bytes": 128,
            "created_at": datetime(2026, 12, 1, 10, tzinfo=timezone.utc),
            "expires_at": datetime(2026, 12, 1, 11, tzinfo=timezone.utc),
            "state": "available",
        }
        self.plugin._create_single_archive = Mock(return_value=self._archive_record())
        self.plugin._create_bundle_archive = Mock(return_value=self._archive_record())
        self.plugin._register_assistant_actions(self.context)
        self.principal = SimpleNamespace(identity=self.identity, client=self.client)

    def _authorize(self, request):
        self.permission_calls.append(request.permission)
        allowed = self.permission_decisions.get(request.permission, True)
        return AuthorizationDecision(allowed,
                                     "allowed" if allowed else "synthetic_permission_denied")

    def _register_action(self, action_id, handler, *, receipt_resolver=None):
        self.handlers[action_id] = handler
        if receipt_resolver is not None:
            self.receipt_resolvers[action_id] = receipt_resolver
        return True

    @staticmethod
    def _archive_record():
        return {"id": "archive-" + "a" * 32, "size_bytes": 128,
                "created_at": 1796128800, "expires_at": 1796132400,
                "bundle_json": None}

    def _invoke(self, action, *, resource_id=None):
        parameters = ({"limit": 10, "offset": 0} if action == "sites.list"
                      else {"limit": 10} if action == "archives.list"
                      else {"archive_contents": "site_files_and_associated_sql"})
        return self.handlers[action](parameters=parameters, principal=self.principal,
                                     client=self.client,
                                     resource_id=resource_id,
                                     idempotency_key="synthetic_request_0001",
                                     correlation_id="a" * 32,
                                     assistant_action_context=self._action_context(
                                         action, resource_id=resource_id))

    def _action_context(self, action, *, resource_id=None, client=None, **overrides):
        create = action == "archives.create"
        values = {
            "plugin_id": "backup-manager",
            "action_id": "backup-manager." + action,
            "action_version": "1.0.0",
            "capability": "backup:create" if create else "backup:view",
            "scope": "resource" if create else "account",
            "client": self.client if client is None else client,
            "service_key": "backup-manager.archives" if create else None,
            "resource_type": "site" if create else None,
            "resource_id": resource_id if create else None,
            "require_current": Mock(return_value=True),
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_manifest_declares_only_supported_client_actions_and_requires_confirmation_for_writes(self):
        data = json.loads((ROOT / "plugins" / "backup_manager" / "manifest.json").read_text())
        actions = {item["id"]: item for item in data["assistant_actions"]}
        self.assertEqual(actions["archives.create"]["service"], "backup-manager.archives")
        self.assertEqual(actions["archives.create"]["capability"], "backup:create")
        self.assertIsNotNone(actions["archives.create"]["result_schema"])
        # This worktree's bundled v1 parser predates the service and result schema
        # extensions. The vertical Core candidate validates the complete manifest.
        for action in data["assistant_actions"]:
            action.pop("service", None)
            action.pop("result_schema", None)
        manifest = manifest_from_mapping(data)
        actions = {item["id"]: item for item in manifest.assistant_actions}
        self.assertEqual(set(actions), {
            "sites.list", "archives.list", "archives.create"})
        for action_id in ("archives.create",):
            self.assertEqual(actions[action_id]["effect"], "write")
            self.assertTrue(actions[action_id]["confirmation_required"])
        self.assertNotIn("archives.download", actions)
        self.assertNotIn("archives.create_all", actions)
        self.assertNotIn("archives.revoke", actions)
        self.assertEqual(actions["archives.create"]["resource_type"], "site")
        self.assertIn("backup:create", manifest.permissions)
        self.assertEqual(actions["archives.create"]["capability"], "backup:create")

    def test_oauth_create_requires_host_action_context_and_service_binding(self):
        self.principal.oauth_scopes = frozenset({"mcp:write"})
        self.principal.account_ids = ("synthetic-account-a",)
        self.principal.client = None
        with self.assertRaises(PermissionError):
            self.handlers["archives.create"](
                parameters={"archive_contents": "site_files_and_associated_sql"},
                principal=self.principal, client=self.client, resource_id="site-a",
                idempotency_key="synthetic_request_0001")
        self.plugin._create_single_archive.assert_not_called()

    def test_oauth_create_revalidates_action_service_entitlement_in_handler(self):
        self.principal.oauth_scopes = frozenset({"mcp:write"})
        self.principal.account_ids = ("synthetic-account-a",)
        self.principal.client = None
        action_context = self._action_context("archives.create", resource_id="site-a")
        result = self.handlers["archives.create"](
            parameters={"archive_contents": "site_files_and_associated_sql"},
            principal=self.principal, client=self.client, resource_id="site-a",
            idempotency_key="synthetic_request_0001",
            assistant_action_context=action_context)

        self.assertEqual(result["state"], "created")
        action_context.require_current.assert_called()
        self.assertEqual(self.permission_calls[-2:], ["backup:view", "backup:create"])

    def test_oauth_create_rejects_mismatched_host_service_binding(self):
        self.principal.oauth_scopes = frozenset({"mcp:write"})
        self.principal.account_ids = ("synthetic-account-a",)
        self.principal.client = None
        action_context = self._action_context(
            "archives.create", resource_id="site-a", service_key="other.service")
        with self.assertRaises(PermissionError):
            self.handlers["archives.create"](
                parameters={"archive_contents": "site_files_and_associated_sql"},
                principal=self.principal, client=self.client, resource_id="site-a",
                idempotency_key="synthetic_request_0001",
                assistant_action_context=action_context)
        self.plugin._create_single_archive.assert_not_called()

    def test_oauth_create_rejects_revoked_service_entitlement(self):
        self.principal.oauth_scopes = frozenset({"mcp:write"})
        self.principal.account_ids = ("synthetic-account-a",)
        self.principal.client = None
        action_context = self._action_context("archives.create", resource_id="site-a")
        action_context.require_current.side_effect = PermissionError("service revoked")
        with self.assertRaises(PermissionError):
            self.handlers["archives.create"](
                parameters={"archive_contents": "site_files_and_associated_sql"},
                principal=self.principal, client=self.client, resource_id="site-a",
                idempotency_key="synthetic_request_0001",
                assistant_action_context=action_context)
        self.plugin._create_single_archive.assert_not_called()

    def test_backup_view_alone_cannot_create_archive(self):
        self.permission_decisions["backup:create"] = False
        with self.assertRaises(PermissionError):
            self._invoke("archives.create", resource_id="site-a")
        self.plugin._create_single_archive.assert_not_called()
        self.assertEqual(self.permission_calls[-1], "backup:create")

    def test_action_registration_exposes_durable_receipt_resolver(self):
        self.assertIn("archives.create", self.receipt_resolvers)
        self.assertIs(self.receipt_resolvers["archives.create"].__self__, self.plugin)

    def test_create_binds_core_receipt_to_shared_archive_creation(self):
        command_id = "synthetic-command-0001"
        binding_digest = "a" * 64
        self.handlers["archives.create"](
            parameters={"archive_contents": "site_files_and_associated_sql"},
            principal=self.principal, client=self.client, resource_id="site-a",
            idempotency_key="synthetic_request_0001", correlation_id="c" * 32,
            command_id=command_id, binding_digest=binding_digest,
            assistant_action_context=self._action_context(
                "archives.create", resource_id="site-a"))
        self.plugin._create_single_archive.assert_called_once_with(
            self.context, "site-a",
            (self.identity, self.client),
            idempotency_key="synthetic_request_0001",
            command_id=command_id, binding_digest=binding_digest,
            assistant_action_context=ANY)

    def test_registration_is_opt_in_and_read_actions_use_core_account_context(self):
        self.assertEqual(set(self.handlers), {
            "sites.list", "archives.list", "archives.create"})
        self.assertEqual(self._invoke("sites.list")["sites"][0]["id"], "site-a")
        self.assertEqual(self._invoke("archives.list"), {"archives": []})
        self.assertEqual(self.store.account_queries, [("synthetic-account-a", 10)])

    def test_archive_history_action_does_not_run_cleanup_or_publish_measurements(self):
        self.store.rows = [{"id": "archive-a"}]
        self.plugin._cleanup_task = Mock()
        self.plugin._authorized_archive_summary = Mock(return_value={
            "id": "archive-a", "created_at": datetime(2026, 12, 1, 10, tzinfo=timezone.utc),
            "expires_at": datetime(2026, 12, 1, 11, tzinfo=timezone.utc),
        })
        result = self._invoke("archives.list")
        self.assertEqual(result["archives"][0]["id"], "archive-a")
        self.assertEqual(self.store.cleanup_options, [False])
        self.plugin._cleanup_task.assert_not_called()
        self.plugin._authorized_archive_summary.assert_called_once_with(
            self.context, self.store.rows[0], "synthetic-account-a",
            record_measurement=False)

    def test_foreign_principal_and_resource_are_rejected_against_live_context(self):
        self.identity = Identity("synthetic-user-b", "synthetic-account-b", "client", True)
        self.client = ClientContext("synthetic-account-b", "synthetic-account-b")
        with self.assertRaises(PermissionError):
            self._invoke("sites.list")
        with self.assertRaises(PermissionError):
            self._invoke("archives.create", resource_id="site-b")
        self.plugin._create_single_archive.assert_not_called()
        self.assertIn(self.audit.events[-1][0], {"backup.list_denied", "backup.request_denied"})
        self.assertNotIn("site-b", repr(self.audit.events[-1][1]))

    def test_create_actions_reuse_shared_business_methods_and_return_no_file_or_url(self):
        individual = self._invoke("archives.create", resource_id="site-a")
        self.plugin._create_single_archive.assert_called_once()
        self.assertEqual(individual["state"], "created")
        self.assertEqual(individual["size_bytes"], 128)
        self.assertNotIn("url", individual)
        self.assertTrue(individual["download_requires_dashboard_authorization"])
        self.assertNotIn("content", individual)
        self.assertNotIn("path", individual)

    def test_candidate_core_handler_context_must_match_live_client(self):
        with self.assertRaises(PermissionError):
            self.handlers["sites.list"](
                parameters={"limit": 10, "offset": 0}, principal=self.principal,
                client=ClientContext("synthetic-account-b", "synthetic-account-b"),
                resource_id=None, idempotency_key="synthetic_request_0002",
                correlation_id="b" * 32,
                assistant_action_context=self._action_context(
                    "sites.list", client=ClientContext(
                        "synthetic-account-b", "synthetic-account-b")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
