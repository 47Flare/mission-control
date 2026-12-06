import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Flask
from jinja2 import ChoiceLoader, DictLoader

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "plugins"))

from backup_manager.artifact_store import PrivateArtifactStore
from backup_manager.plugin import BackupManagerPlugin
from core.contracts import AuthorizationDecision, ClientContext, Identity


class ContractAuditRecorder:
    """Strict V1 sink double: rejects payloads the Core sink would reject."""
    categories = {"authentication", "invitations", "authorization", "registry",
                  "plugin_lifecycle", "administration", "operations"}
    results = {"success", "allowed", "denied", "revoked", "issued", "created",
               "updated", "deleted", "failed", "pending", "applied", "recorded",
               "accepted", "rejected", "expired", "unavailable", "rotated",
               "disabled", "enabled", "consumed", "sent", "uncertain", "blocked"}
    reasons = {"issued", "allowed", "denied", "authorization_revoked", "authorization_expired",
               "authorization_state_unavailable", "request_context_missing", "operation_not_approved",
               "identity_inactive", "superadmin_session_required", "authorization_reference_invalid",
               "authorization_reference_not_found", "authorization_not_found", "identity_mismatch",
               "session_binding_mismatch", "session_version_mismatch", "plugin_mismatch",
               "service_mismatch", "resource_type_mismatch", "operation_mismatch", "resource_mismatch",
               "permission_mismatch", "account_context_invalid", "account_inactive", "account_not_found",
               "plugin_unavailable", "permission_not_declared", "service_association_unavailable",
               "service_unavailable", "resource_unavailable", "admin_authorization_denied",
               "gateway_operation_not_approved", "authorization_capability_not_approved",
               "authorization_unavailable", "authentication_required", "authorization_revoke_denied",
               "permission_policy_mismatch", "plugin_inactive", "admin_authorization_revoked",
               "service_association_changed", "service_inactive", "resource_inactive_or_unowned",
               "authorization_revalidation_denied", "resource_not_found", "resource_inactive",
               "provider_unavailable", "integration_not_configured", "upstream_unavailable"}
    metadata_fields = {"resource_type", "resource_hash", "operation", "permission", "target",
                       "service", "state", "feature", "status_code", "duration_ms", "count", "bytes"}
    values = re.compile(r"^[a-z][a-z0-9:._-]{0,95}$")

    def __init__(self):
        self.events = []

    def emit(self, event, fields, *, context=None):
        del context
        assert re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", event), "invalid event name"
        assert set(fields) <= {"category", "result", "severity", "reason_code", "metadata"}
        assert fields.get("category") in self.categories
        assert fields.get("result") in self.results
        assert fields.get("severity") in {"debug", "info", "warning", "error", "critical"}
        if "reason_code" in fields:
            assert fields["reason_code"] in self.reasons
        metadata = fields.get("metadata", {})
        assert set(metadata) <= self.metadata_fields
        for key, value in metadata.items():
            if key in {"status_code", "duration_ms", "count", "bytes"}:
                assert type(value) is int and value >= 0
            elif key == "resource_hash":
                assert re.fullmatch(r"sha256/[a-f0-9]{24}", value)
            else:
                assert isinstance(value, str) and self.values.fullmatch(value)
        self.events.append((event, dict(fields)))


class BackupAuditContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="backup-audit-contract-test-")
        self.addCleanup(self.temp.cleanup)
        self.audit = ContractAuditRecorder()
        self.identity = None
        self.client = None
        services = SimpleNamespace(
            audit=self.audit,
            identity=SimpleNamespace(current_identity=lambda: self.identity),
            client_context=lambda: self.client,
            authorization=SimpleNamespace(authorize=lambda _request: AuthorizationDecision(True)),
        )
        settings = SimpleNamespace(get=lambda _key: None, get_secret=lambda _key: None)
        self.app = Flask(__name__)
        self.app.jinja_loader = ChoiceLoader([
            self.app.jinja_loader,
            DictLoader({"client_base.html": "<html lang='en'><head>{% block title %}{% endblock %}</head><body>{% block content %}{% endblock %}</body></html>"}),
        ])
        self.plugin = BackupManagerPlugin(store=PrivateArtifactStore(Path(self.temp.name) / "archives"))
        context = SimpleNamespace(services=services, settings=settings, resources=None,
                                  add_blueprint=lambda bp, policies: self.app.register_blueprint(bp),
                                  add_menu_item=lambda _item: None,
                                  add_permission=lambda _permission: None,
                                  register_periodic_task=lambda *_args: None)
        self.plugin.register(context)
        self.http = self.app.test_client()

    def test_audit_events_use_only_v1_envelope_and_hash_resource_ids(self):
        for event, result, operation in (
            ("backup.requested", "accepted", "backup:create"),
            ("backup.created", "created", "backup:create"),
            ("backup.bundle_requested", "accepted", "backup:create"),
            ("backup.bundle_created", "created", "backup:create"),
            ("backup.downloaded", "success", "backup:download"),
            ("backup.revoked", "revoked", "backup:revoke"),
            ("backup.artifact_expired", "expired", "backup:expire"),
        ):
            self.plugin._audit_event(event, result=result, operation=operation,
                                     resource_type="archive", resource_id="raw-synthetic-id",
                                     count=1)
        for _event, fields in self.audit.events:
            self.assertEqual(set(fields), {"category", "result", "severity", "metadata"})
            metadata = fields["metadata"]
            self.assertEqual(metadata["resource_hash"], "sha256/" + hashlib.sha256(
                b"raw-synthetic-id").hexdigest()[:24])
            serialized = repr(fields)
            self.assertNotIn("raw-synthetic-id", serialized)
            for forbidden in ("account_id", "site_id", "service_id", "artifact_id", "expires_at"):
                self.assertNotIn(forbidden, serialized)

    def test_identity_absence_is_audited_for_client_routes(self):
        response = self.http.get("/dashboard/client/backups")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.audit.events[-1][0], "backup.list_denied")
        response = self.http.post("/dashboard/client/backups/synthetic-site")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.audit.events[-1][0], "backup.request_denied")
        response = self.http.get("/dashboard/client/backups/download/" + "a" * 32)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.audit.events[-1][0], "backup.download_denied")
        self.assertTrue(all(fields["reason_code"] == "authentication_required"
                            for _event, fields in self.audit.events))

    def test_missing_foreign_and_expired_downloads_are_owner_scoped_and_sanitized(self):
        self.identity = Identity("synthetic-client", "acct-a", "client", True)
        self.client = ClientContext("acct-a", "acct-a")

        class Store:
            state = "missing"
            def lookup_state(inner, artifact_id, *, account_id):
                assert account_id == "acct-a"
                return inner.state
            def metadata(inner, artifact_id, *, account_id):
                return None

        self.plugin._store = Store()
        absent = self.http.get("/dashboard/client/backups/download/" + "a" * 32)
        self.assertEqual(absent.status_code, 404)
        absent_event = self.audit.events[-1]
        self.assertEqual(absent_event[0], "backup.download_denied")
        self.assertEqual(absent_event[1]["reason_code"], "resource_not_found")

        self.plugin._store.state = "expired"
        expired = self.http.get("/dashboard/client/backups/download/" + "b" * 32)
        self.assertEqual(expired.status_code, 410)
        self.assertIn(b"This backup has expired", expired.data)
        expired_event = self.audit.events[-1]
        self.assertEqual(expired_event[0], "backup.download_expired")
        self.assertEqual(expired_event[1]["reason_code"], "resource_not_found")
        self.assertEqual(set(absent_event[1]), set(expired_event[1]))
        self.assertEqual(absent_event[1]["metadata"]["operation"], "backup:download")

    def test_resource_refusal_and_cross_account_artifact_are_audited_without_disclosure(self):
        self.identity = Identity("synthetic-client", "acct-a", "client", True)
        self.client = ClientContext("acct-a", "acct-a")
        self.plugin._resolve_site = lambda *_args, **_kwargs: (_ for _ in ()).throw(
            PermissionError("synthetic authorization denial"))
        refused = self.http.post("/dashboard/client/backups/synthetic-site",
                                 headers={"X-CSRF-Token": "synthetic-csrf"})
        self.assertEqual(refused.status_code, 404)
        event, fields = self.audit.events[-1]
        self.assertEqual(event, "backup.request_denied")
        self.assertEqual(fields["reason_code"], "authorization_revalidation_denied")
        self.assertNotIn("synthetic-site", repr(fields))

        class Store:
            def lookup_state(self, _artifact_id, *, account_id):
                assert account_id == "acct-a"
                return "missing"
            def metadata(self, _artifact_id, *, account_id):
                return None

        self.plugin._store = Store()
        foreign = self.http.get("/dashboard/client/backups/download/" + "c" * 32)
        self.assertEqual(foreign.status_code, 404)
        self.assertIn(b"may have expired, been revoked", foreign.data)
        self.assertEqual(self.audit.events[-1][0], "backup.download_denied")
        self.assertEqual(self.audit.events[-1][1]["reason_code"], "resource_not_found")

    def test_revocation_and_expiration_cleanup_are_audited(self):
        class Store:
            def count_expired(self, *, now):
                assert now == 1234
                return 2
            def cleanup_expired(self, *, now):
                assert now == 1234
                return 2
            def metadata_for_admin(self, _artifact_id):
                return {"account_id": "acct-a", "site_id": "site-private"}
            def revoke(self, _artifact_id, *, actor_id, reason):
                assert actor_id == "synthetic-admin" and reason == "admin_revocation"
                return True

        self.plugin._store = Store()
        self.plugin._now = lambda: 1234
        self.plugin._cleanup_task()
        self.assertEqual(self.audit.events[-1][0], "backup.artifact_expired")
        self.assertEqual(self.audit.events[-1][1]["metadata"], {
            "operation": "backup:expire", "resource_type": "archive", "count": 2})

        self.identity = Identity("synthetic-admin", None, "superadmin", True)
        response = self.http.post("/dashboard/admin/backups/artifacts/" + "d" * 32 + "/revoke")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.audit.events[-1][0], "backup.revoked")
        self.assertEqual(self.audit.events[-1][1]["result"], "revoked")
        self.assertNotIn("site-private", repr(self.audit.events[-1][1]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
