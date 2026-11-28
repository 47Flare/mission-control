from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3
import unittest
from unittest.mock import patch

from flare_sql_manager.signon_broker import (BrokerError, CredentialBroker,
                                             migration_1, migration_2)
from flare_sql_manager.broker_http import (BrokerRevokerClient, GatewayReceiptClient,
                                           create_broker_app)


class MemoryLeaseStorage:
    def __init__(self):
        self.rows = {}

    def create_pending(self, lease):
        if lease["lease_id"] in self.rows:
            raise RuntimeError("duplicate")
        self.rows[lease["lease_id"]] = dict(lease)

    def activate(self, lease_id):
        row = self.rows[lease_id]
        if row["state"] != "pending":
            raise RuntimeError("bad state")
        row["state"] = "active"

    def set_state(self, lease_id, state):
        self.rows[lease_id]["state"] = state

    def get(self, lease_id):
        row = self.rows.get(lease_id)
        return dict(row) if row else None

    def active_for_session(self, session_ref):
        return tuple(dict(row) for row in self.rows.values()
                     if row["gateway_session_ref"] == session_ref
                     and row["state"] in {"pending", "active", "revoking"})

    def expired(self, now, limit):
        return tuple(dict(row) for row in self.rows.values()
                     if row["state"] in {"pending", "active", "revoking"}
                     and row["expires_at"] <= now)[:limit]


class FakeAdapter:
    def __init__(self):
        self.config = type("Config", (), {"server_id": "server-a", "sql_user_prefix": "a_",
                                            "sql_user_host": "10.0.0.7", "host": "db.test", "port": 3306})()
        self.created = []
        self.grants = []
        self.revoked = []
        self.fail_create = False
        self.list_calls = 0

    def get_sql_user_privileges(self, username, database):
        if username not in {"a_client", "a_pma" + "a" * 20} or database != "a_demo":
            raise PermissionError("not owned")
        return {"privileges": ["SELECT", "INSERT", "GRANT OPTION"]}

    def list_sql_users(self):
        self.list_calls += 1
        return ([{"username": "a_client", "host": "10.0.0.7"}]
                + [{"username": username, "host": "10.0.0.7"}
                   for username, _password in self.created])

    def create_sql_user(self, username, password):
        if self.fail_create:
            raise RuntimeError("db down")
        self.created.append((username, password))

    def create_signon_user(self, username, password):
        self.create_sql_user(username, password)

    def set_database_privileges(self, username, database, privileges):
        self.grants.append((username, database, tuple(privileges)))

    def set_signon_database_privileges(self, username, database, privileges):
        self.set_database_privileges(username, database, privileges)

    def set_signon_write_database_privileges(self, username, database, privileges):
        self.set_database_privileges(username, database, privileges)

    def revoke_temporary_user(self, username):
        self.revoked.append(username)
        self.created = [(name, password) for name, password in self.created
                        if name != username]


class FakeProvider:
    def __init__(self, adapter):
        self.adapter = adapter
        self.calls = []

    def for_server(self, account_id, server_id):
        self.calls.append((account_id, server_id))
        if account_id != "account-a" or server_id != "server-a":
            raise PermissionError("server not owned")
        return self.adapter


class StrictAudit:
    allowed_fields = {"category", "result", "severity", "reason_code", "metadata"}
    allowed_results = {"success", "allowed", "denied", "revoked", "issued", "created",
                       "updated", "deleted", "failed", "pending", "applied", "recorded",
                       "accepted", "rejected", "expired", "unavailable", "rotated",
                       "disabled", "enabled", "consumed", "sent", "uncertain", "blocked"}
    metadata_fields = {"resource_type", "resource_hash", "operation", "permission", "target",
                       "service", "state", "feature", "status_code", "duration_ms", "count",
                       "bytes"}

    def __init__(self, events):
        self.events = events
        self.fail_result = None

    def emit(self, event, fields, *, context=None):
        if set(fields) - self.allowed_fields or fields.get("result") not in self.allowed_results:
            raise ValueError("plugin audit contract violation")
        if set(fields.get("metadata", {})) - self.metadata_fields:
            raise ValueError("plugin audit metadata contract violation")
        if fields.get("result") == self.fail_result:
            raise RuntimeError("synthetic audit sink failure")
        self.events.append((event, dict(fields)))


class SignonBrokerTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 18, 12, 0, 0, tzinfo=timezone.utc)
        self.adapter = FakeAdapter()
        self.storage = MemoryLeaseStorage()
        self.receipts = {"R" * 48: self.claims()}
        self.events = []
        self.audit = StrictAudit(self.events)
        self.broker = CredentialBroker(
            receipt_redeemer=self.redeem,
            database_resolver=self.resolve_database,
            sql_provider=FakeProvider(self.adapter), storage=self.storage,
            audit=self.audit,
            clock=lambda: self.now, lease_seconds=60, phpmyadmin_host="10.0.0.7")

    def claims(self):
        return {
            "plugin_id": "sql-manager", "service_key": "sql-manager.sql",
            "service_id": "service-a", "subject_id": "user-a", "account_id": "account-a",
            "resource_id": "resource-a", "resource_type": "database",
            "permission": "sql-manager:view", "gateway_session_ref": "S" * 48,
            "broker_claims_expires_at": (self.now + timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
            "gateway_session_expires_at": (self.now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
        }

    def redeem(self, receipt):
        if receipt not in self.receipts:
            raise PermissionError("receipt denied")
        return self.receipts.pop(receipt)

    def resolve_database(self, account, resource, service):
        return {"account_id": account, "resource_id": resource, "service_id": service,
                "resource_type": "database", "status": "active", "database_name": "a_demo",
                "server_id": "server-a"}

    def test_issue_uses_only_effective_database_privileges_and_does_not_persist_password(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.assertEqual(self.adapter.grants, [(result["username"], "a_demo", ("SELECT",))])
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "active")
        self.assertNotIn("password", self.storage.get(result["lease_id"]))
        self.assertTrue(result["password"])
        self.assertRegex(result["username"], r"^a_pma[0-9a-f]{20}$")
        self.assertEqual([fields["result"] for _event, fields in self.events],
                         ["pending", "success"])
        self.assertNotIn("resource-a", repr(self.events))
        self.assertTrue(self.events[0][1]["metadata"]["resource_hash"].startswith("sha256/"))

    def test_required_audit_failure_blocks_temporary_user_creation(self):
        self.audit.fail_result = "pending"
        with self.assertRaisesRegex(BrokerError, "audit_unavailable"):
            self.broker.issue("R" * 48, "a_client")
        self.assertEqual(self.adapter.created, [])

    def test_completion_audit_failure_revokes_new_temporary_lease(self):
        self.audit.fail_result = "success"
        with self.assertRaisesRegex(BrokerError, "audit_unavailable"):
            self.broker.issue("R" * 48, "a_client")
        self.assertEqual(self.adapter.created, [])
        self.assertEqual(len(self.adapter.revoked), 1)

    def test_write_target_uses_bounded_effective_privileges_and_binds_lease(self):
        write_claims = {**self.claims(), "permission": "sql-manager:sql-write",
                        "broker_id": "sql-manager-broker",
                        "gateway_id": "gateway-sql-lab",
                        "target_id": "sql-manager.database.write"}
        self.receipts["W" * 48] = write_claims
        result = self.broker.issue("W" * 48, "a_client")
        self.assertEqual(set(self.adapter.grants[-1][2]), {"SELECT", "INSERT"})
        lease = self.storage.get(result["lease_id"])
        self.assertEqual(lease["subject_id"], "user-a")
        self.assertEqual(lease["permission"], "sql-manager:sql-write")

    def test_write_permission_requires_write_target_binding(self):
        claims = {**self.claims(), "permission": "sql-manager:sql-write",
                  "broker_id": "sql-manager-broker", "gateway_id": "gateway-sql-lab",
                  "target_id": "sql-manager.database"}
        self.receipts["X" * 48] = claims
        with self.assertRaises(BrokerError):
            self.broker.issue("X" * 48, "a_client")
        self.assertEqual(self.adapter.created, [])

    def test_gateway_12_admin_claims_get_only_operation_bounded_database_privileges(self):
        admin_view = {**self.claims(), "actor_role": "superadmin",
                      "authorization_mode": "admin_scoped", "operation": "view",
                      "broker_id": "sql-manager-broker", "gateway_id": "gateway-sql-lab",
                      "target_id": "sql-manager.database"}
        self.receipts["A" * 48] = admin_view
        listed = self.broker.list_principals("A" * 48)
        self.assertEqual(listed, {"database": "a_demo", "admin_scoped": True,
                                  "principals": [{"username": "atlas_admin_scoped",
                                                  "privileges": ["SELECT", "SHOW VIEW"]}]})
        self.receipts["R" * 48] = admin_view
        issued = self.broker.issue("R" * 48, "atlas_admin_scoped")
        self.assertEqual(self.adapter.grants[-1][1:], ("a_demo", ("SELECT", "SHOW VIEW")))
        self.assertNotIn("password", self.storage.get(issued["lease_id"]))

        admin_write = {**self.claims(), "permission": "sql-manager:sql-write",
                       "actor_role": "superadmin", "authorization_mode": "admin_scoped",
                       "operation": "sql-write", "broker_id": "sql-manager-broker",
                       "gateway_id": "gateway-sql-lab",
                       "target_id": "sql-manager.database.write"}
        self.receipts["W" * 48] = admin_write
        self.broker.issue("W" * 48, "atlas_admin_scoped")
        self.assertEqual(set(self.adapter.grants[-1][2]),
                         {"SELECT", "SHOW VIEW", "INSERT", "UPDATE", "DELETE",
                          "CREATE", "ALTER", "DROP", "INDEX"})

    def test_gateway_12_admin_claims_reject_permission_target_mismatch(self):
        claims = {**self.claims(), "actor_role": "superadmin",
                  "authorization_mode": "admin_scoped", "operation": "view",
                  "broker_id": "sql-manager-broker", "gateway_id": "gateway-sql-lab",
                  "target_id": "sql-manager.database.write"}
        self.receipts["M" * 48] = claims
        with self.assertRaises(BrokerError):
            self.broker.list_principals("M" * 48)
        self.assertEqual(self.adapter.created, [])

    def test_lease_metadata_migration_preserves_legacy_rows_as_read_only(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        migration_1(db)
        fields = ("lease_id", "gateway_session_ref", "account_id", "resource_id",
                  "service_id", "server_id", "database_name", "temporary_username",
                  "sql_host", "expires_at", "state", "created_at")
        db.execute("INSERT INTO sql_signon_leases (" + ",".join(fields) + ") VALUES (" +
                   ",".join("?" for _ in fields) + ")",
                   ("lease-id", "S" * 48, "account-a", "resource-a", "service-a",
                    "server-a", "a_demo", "a_pma" + "a" * 20, "10.0.0.7",
                    "2026-11-18T12:01:00Z", "active", "2026-11-18T12:00:00Z"))
        migration_2(db)
        row = db.execute("SELECT subject_id,permission FROM sql_signon_leases WHERE lease_id=?",
                         ("lease-id",)).fetchone()
        self.assertEqual(dict(row), {"subject_id": "", "permission": "sql-manager:view"})
        migration_2(db)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM sql_signon_leases").fetchone()[0], 1)
        db.close()

    def test_cross_account_or_database_resource_mismatch_is_denied_before_sql(self):
        self.receipts["B" * 48] = {**self.claims(), "account_id": "account-b"}
        with self.assertRaises(BrokerError):
            self.broker.issue("B" * 48, "a_client")
        self.assertEqual(self.adapter.created, [])

    def test_expired_claims_and_failed_receipts_are_denied(self):
        self.receipts["E" * 48] = {**self.claims(),
            "broker_claims_expires_at": (self.now - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")}
        with self.assertRaises(BrokerError):
            self.broker.issue("E" * 48, "a_client")
        with self.assertRaises(BrokerError):
            self.broker.issue("missing-receipt", "a_client")
        self.assertEqual(self.adapter.created, [])

    def test_principal_lookup_measures_short_claim_lifetime_after_redemption(self):
        # The Core starts the five-second claims lifetime after receiving the
        # mTLS redemption request. Simulate that network/processing latency.
        self.receipts["L" * 48] = self.claims()

        def delayed_redeem(receipt):
            self.now += timedelta(seconds=1.5)
            claims = self.receipts.pop(receipt)
            claims["broker_claims_expires_at"] = (
                self.now + timedelta(seconds=5)
            ).isoformat().replace("+00:00", "Z")
            return claims

        self.broker._redeem = delayed_redeem
        result = self.broker.list_principals("L" * 48)
        self.assertEqual(result["database"], "a_demo")
        self.assertEqual([item["username"] for item in result["principals"]],
                         ["a_client"])

    def test_receipt_is_one_use(self):
        self.broker.issue("R" * 48, "a_client")
        with self.assertRaises(BrokerError):
            self.broker.issue("R" * 48, "a_client")

    def test_current_gateway_redemption_bindings_are_accepted_but_validated(self):
        core_shape = {**self.claims(), "broker_id": "sql-manager-broker",
                      "gateway_id": "gateway-sql-lab",
                      "target_id": "sql-manager.database"}
        self.receipts["C" * 48] = core_shape
        result = self.broker.issue("C" * 48, "a_client")
        self.assertEqual(result["database"], "a_demo")

        for index, overrides in enumerate((
                {"broker_id": "other-broker"},
                {"target_id": "other.target"},
                {"unexpected_claim": "value"},
        ), start=1):
            token = str(index) * 48
            self.receipts[token] = {**core_shape, **overrides}
            with self.assertRaises(BrokerError):
                self.broker.issue(token, "a_client")
        self.assertEqual(len(self.adapter.created), 1)

    def test_current_gateway_receipt_redemption_shape(self):
        self.receipts["G" * 48] = {
            **self.claims(), "broker_id": "sql-manager-broker",
            "gateway_id": "gateway-sql-lab", "target_id": "sql-manager.database",
        }
        peer_der = b"synthetic phpMyAdmin receipt-shape certificate"

        class PeerSocket:
            def getpeercert(self, binary_form=False):
                return peer_der if binary_form else {}

        app = create_broker_app(
            broker=self.broker,
            phpmyadmin_fingerprints={hashlib.sha256(peer_der).hexdigest()},
            core_fingerprints={hashlib.sha256(b"synthetic Core receipt-shape certificate").hexdigest()},
        )
        response = app.test_client().post(
            "/v1/principals", json={"receipt": "G" * 48},
            environ_overrides={"werkzeug.socket": PeerSocket()})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["database"], "a_demo")
        self.assertEqual(response.json["principals"][0]["username"], "a_client")

    def test_principals_diagnostics_identify_safe_stage_without_claim_values(self):
        token = "D" * 48
        self.receipts[token] = {**self.claims(), "unexpected_claim": "private-value"}
        with self.assertLogs("flare_sql_manager.signon_broker", level="WARNING") as captured:
            with self.assertRaises(BrokerError):
                self.broker.list_principals(token)
        message = "\n".join(captured.output)
        self.assertIn("stage=claims_validation", message)
        self.assertIn("code=gateway_claims_invalid", message)
        self.assertNotIn(token, message)
        self.assertNotIn("private-value", message)

        self.receipts["E" * 48] = self.claims()
        self.broker._database = lambda *_args: (_ for _ in ()).throw(
            RuntimeError("private-registry-value"))
        with self.assertLogs("flare_sql_manager.signon_broker", level="WARNING") as captured:
            with self.assertRaises(BrokerError):
                self.broker.list_principals("E" * 48)
        message = "\n".join(captured.output)
        self.assertIn("stage=resource_resolver", message)
        self.assertIn("code=unexpected_failure", message)
        self.assertNotIn("private-registry-value", message)

        self.receipts["F" * 48] = self.claims()
        self.broker._database = self.resolve_database

        class BrokenProvider:
            def for_server(self, *_args):
                raise RuntimeError("private-sql-endpoint")

        self.broker._sql = BrokenProvider()
        with self.assertLogs("flare_sql_manager.signon_broker", level="WARNING") as captured:
            with self.assertRaises(BrokerError):
                self.broker.list_principals("F" * 48)
        message = "\n".join(captured.output)
        self.assertIn("stage=sql_provider", message)
        self.assertIn("code=unexpected_failure", message)
        self.assertNotIn("private-sql-endpoint", message)

    def test_principal_picker_exposes_only_database_view_privileges(self):
        self.receipts["L" * 48] = self.claims()
        result = self.broker.list_principals("L" * 48)
        self.assertEqual(result, {"database": "a_demo", "principals": [
            {"username": "a_client", "privileges": ["SELECT"]}]})

    def test_principal_picker_excludes_reserved_temporary_users(self):
        self.adapter.list_sql_users = lambda: [
            {"username": "a_client", "host": "10.0.0.7"},
            {"username": "a_pma" + "a" * 20, "host": "10.0.0.7"},
        ]
        self.receipts["P" * 48] = self.claims()
        result = self.broker.list_principals("P" * 48)
        self.assertEqual([row["username"] for row in result["principals"]], ["a_client"])

    def test_issued_and_revoked_lease_principals_never_enter_picker(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.receipts["L" * 48] = self.claims()
        listed = self.broker.list_principals("L" * 48)
        self.assertEqual([row["username"] for row in listed["principals"]], ["a_client"])
        self.assertTrue(self.broker.revoke_lease(result["lease_id"]))
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoked")
        self.assertEqual(self.adapter.revoked, [result["username"]])

    def test_cross_account_principal_discovery_fails_before_sql_listing(self):
        self.receipts["B" * 48] = {**self.claims(), "account_id": "account-b"}
        with self.assertRaises(BrokerError):
            self.broker.list_principals("B" * 48)
        self.assertEqual(self.adapter.list_calls, 0)
        self.assertEqual(self.adapter.created, [])

    def test_reserved_temporary_user_cannot_be_selected_as_source(self):
        with self.assertRaisesRegex(BrokerError, "temporary_sql_principal_reserved"):
            self.broker.issue("R" * 48, "a_pma" + "a" * 20)
        self.assertEqual(self.adapter.created, [])

    def test_revoke_session_kills_each_temporary_principal_idempotently(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.assertTrue(self.broker.revoke_session("S" * 48))
        self.assertEqual(self.adapter.revoked, [result["username"]])
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoked")
        self.assertTrue(self.broker.revoke_session("S" * 48))
        self.assertEqual(len(self.adapter.revoked), 1)

    def test_revoking_one_browser_lease_does_not_invalidate_another_session(self):
        first = self.broker.issue("R" * 48, "a_client")
        other_claims = {**self.claims(), "subject_id": "user-b",
                        "gateway_session_ref": "T" * 48}
        self.receipts["U" * 48] = other_claims
        second = self.broker.issue("U" * 48, "a_client")

        self.assertTrue(self.broker.revoke_lease(first["lease_id"]))

        self.assertEqual(self.storage.get(first["lease_id"])["state"], "revoked")
        self.assertEqual(self.storage.get(second["lease_id"])["state"], "active")
        self.assertEqual(self.adapter.revoked, [first["username"]])
        self.assertTrue(self.broker.revoke_session("T" * 48))
        self.assertEqual(self.storage.get(second["lease_id"])["state"], "revoked")

    def test_phpmyadmin_lease_revoke_http_is_idempotent_and_fails_closed(self):
        result = self.broker.issue("R" * 48, "a_client")
        pma_der = b"synthetic phpMyAdmin lease revoke certificate"

        class PeerSocket:
            def getpeercert(self, binary_form=False):
                return pma_der if binary_form else {}

        app = create_broker_app(
            broker=self.broker,
            phpmyadmin_fingerprints={hashlib.sha256(pma_der).hexdigest()},
            core_fingerprints={hashlib.sha256(b"core").hexdigest()},
        )
        client = app.test_client()
        first = client.post("/v1/leases/revoke", json={"lease_id": result["lease_id"]},
                            environ_overrides={"werkzeug.socket": PeerSocket()})
        second = client.post("/v1/leases/revoke", json={"lease_id": result["lease_id"]},
                             environ_overrides={"werkzeug.socket": PeerSocket()})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json, {"status": "revoked"})
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json, {"status": "revoked"})
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoked")
        self.assertEqual(self.adapter.revoked, [result["username"]])

        failing = type("PendingBroker", (), {
            "revoke_lease": lambda _self, _lease_id: False,
        })()
        pending_app = create_broker_app(
            broker=failing,
            phpmyadmin_fingerprints={hashlib.sha256(pma_der).hexdigest()},
            core_fingerprints={hashlib.sha256(b"core").hexdigest()},
        )
        pending = pending_app.test_client().post(
            "/v1/leases/revoke", json={"lease_id": result["lease_id"]},
            environ_overrides={"werkzeug.socket": PeerSocket()},
        )
        self.assertEqual(pending.status_code, 503)
        self.assertEqual(pending.json, {"error": "revoke_pending"})

    def test_expiry_reaper_revokes_expired_lease(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.now += timedelta(minutes=2)
        self.assertEqual(self.broker.cleanup_expired(), 1)
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoked")
        self.assertEqual(self.adapter.revoked, [result["username"]])

    def test_database_failure_is_generic_and_attempts_cleanup(self):
        self.adapter.fail_create = True
        with self.assertRaises(BrokerError) as caught:
            self.broker.issue("R" * 48, "a_client")
        self.assertEqual(str(caught.exception), "signon_unavailable")
        self.assertTrue(all(not row["state"] == "active" for row in self.storage.rows.values()))

    def test_mtls_http_boundary_separates_phpmyadmin_and_core_revoke_roles(self):
        pma_der = b"synthetic phpMyAdmin client certificate"
        core_der = b"synthetic Atlas Core client certificate"
        self.receipts["L" * 48] = self.claims()
        pma_fingerprint = hashlib.sha256(pma_der).hexdigest()
        core_fingerprint = hashlib.sha256(core_der).hexdigest()

        class PeerSocket:
            def __init__(self, der):
                self.der = der

            def getpeercert(self, binary_form=False):
                return self.der if binary_form else {}

        app = create_broker_app(broker=self.broker,
                                phpmyadmin_fingerprints={pma_fingerprint},
                                core_fingerprints={core_fingerprint})
        client = app.test_client()
        no_peer = client.post("/v1/principals", json={"receipt": "R" * 48})
        self.assertEqual(no_peer.status_code, 401)
        with self.assertLogs("flare_sql_manager.broker_http", level="WARNING") as captured:
            core_peer = client.post("/v1/principals", json={"receipt": "R" * 48},
                                    environ_overrides={"werkzeug.socket": PeerSocket(core_der)})
        self.assertEqual(core_peer.status_code, 403)
        self.assertIn("stage=peer_authorization", "\n".join(captured.output))
        self.assertNotIn("R" * 48, "\n".join(captured.output))
        pma_peer = client.post("/v1/principals", json={"receipt": "L" * 48},
                               environ_overrides={"werkzeug.socket": PeerSocket(pma_der)})
        self.assertEqual(pma_peer.status_code, 200)
        self.assertEqual(pma_peer.json["principals"][0]["privileges"], ["SELECT"])
        self.assertEqual(pma_peer.headers["Cache-Control"], "no-store, private, max-age=0")
        core_revoke = client.post("/v1/sessions/revoke", json={
            "broker_id": "sql-manager-broker", "gateway_session_ref": "S" * 48,
            "reason": "authorization_revoked"},
            environ_overrides={"werkzeug.socket": PeerSocket(core_der)})
        self.assertEqual(core_revoke.status_code, 200)
        pma_revoke = client.post("/v1/sessions/revoke", json={
            "broker_id": "sql-manager-broker", "gateway_session_ref": "S" * 48,
            "reason": "authorization_revoked"},
            environ_overrides={"werkzeug.socket": PeerSocket(pma_der)})
        self.assertEqual(pma_revoke.status_code, 403)

    def test_mtls_cleanup_is_core_only_bounded_and_sanitized(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.now += timedelta(minutes=2)
        pma_der = b"synthetic phpMyAdmin cleanup client certificate"
        core_der = b"synthetic Atlas Core cleanup client certificate"

        class PeerSocket:
            def __init__(self, der):
                self.der = der

            def getpeercert(self, binary_form=False):
                return self.der if binary_form else {}

        app = create_broker_app(
            broker=self.broker,
            phpmyadmin_fingerprints={hashlib.sha256(pma_der).hexdigest()},
            core_fingerprints={hashlib.sha256(core_der).hexdigest()},
        )
        client = app.test_client()
        anonymous = client.post("/v1/leases/cleanup", json={"limit": 1})
        self.assertEqual(anonymous.status_code, 401)
        pma = client.post("/v1/leases/cleanup", json={"limit": 1},
                          environ_overrides={"werkzeug.socket": PeerSocket(pma_der)})
        self.assertEqual(pma.status_code, 403)
        for invalid in (True, 0, 1001, 1.5, "1"):
            response = client.post("/v1/leases/cleanup", json={"limit": invalid},
                                   environ_overrides={"werkzeug.socket": PeerSocket(core_der)})
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json, {"error": "cleanup_limit_invalid"})
        core = client.post("/v1/leases/cleanup", json={"limit": 1},
                           environ_overrides={"werkzeug.socket": PeerSocket(core_der)})
        self.assertEqual(core.status_code, 200)
        self.assertEqual(core.json, {"status": "ok", "cleaned": 1})
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoked")
        self.assertEqual(core.headers["Cache-Control"], "no-store, private, max-age=0")

    def test_cleanup_http_returns_sanitized_retryable_error(self):
        core_der = b"synthetic Atlas Core failing cleanup certificate"

        class PeerSocket:
            def getpeercert(self, binary_form=False):
                return core_der if binary_form else {}

        app = create_broker_app(
            broker=type("BrokenBroker", (), {
                "cleanup_expired": lambda _self, *, limit: (_ for _ in ()).throw(RuntimeError("secret"))
            })(),
            phpmyadmin_fingerprints={hashlib.sha256(b"pma").hexdigest()},
            core_fingerprints={hashlib.sha256(core_der).hexdigest()},
        )
        response = app.test_client().post(
            "/v1/leases/cleanup", json={"limit": 50},
            environ_overrides={"werkzeug.socket": PeerSocket()})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json, {"error": "cleanup_unavailable"})

    def test_no_create_or_dml_privileges_are_inferred_from_view_permission(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.assertEqual(self.adapter.grants[-1][2], ("SELECT",))
        self.assertNotIn("CREATE", self.adapter.grants[-1][2])
        self.assertNotIn("INSERT", self.adapter.grants[-1][2])
        self.assertNotIn("DROP", self.adapter.grants[-1][2])
        self.assertTrue(self.broker.revoke_lease(result["lease_id"]))

    def test_revocation_failure_is_reported_for_gateway_outbox_retry(self):
        result = self.broker.issue("R" * 48, "a_client")
        self.adapter.revoke_temporary_user = lambda _username: (_ for _ in ()).throw(RuntimeError())
        self.assertFalse(self.broker.revoke_session("S" * 48))
        self.assertEqual(self.storage.get(result["lease_id"])["state"], "revoking")


class GatewayClientConfigurationTests(unittest.TestCase):
    class TLSContext:
        def load_cert_chain(self, certificate, private_key):
            self.client_identity = (certificate, private_key)

    def test_gateway_clients_require_origin_and_append_contract_route_once(self):
        for client_type, route, error in (
                (GatewayReceiptClient, "/application-gateway/v1/receipts/redeem",
                 "gateway_mtls_configuration_invalid_use_origin_only"),
                (BrokerRevokerClient, "/v1/sessions/revoke",
                 "broker_mtls_configuration_invalid_use_origin_only")):
            with self.subTest(client=client_type.__name__):
                with self.assertRaisesRegex(ValueError, error):
                    client_type(endpoint=f"https://core.example{route}", ca_file="ca",
                                certificate="client.crt", private_key="client.key")

                context = self.TLSContext()
                with patch("flare_sql_manager.broker_http.ssl.create_default_context",
                           return_value=context), \
                        patch("flare_sql_manager.broker_http.build_opener", return_value=object()):
                    client = client_type(endpoint="https://core.example/", ca_file="ca",
                                         certificate="client.crt", private_key="client.key")
                self.assertEqual(client._endpoint, f"https://core.example{route}")


if __name__ == "__main__":
    unittest.main()
