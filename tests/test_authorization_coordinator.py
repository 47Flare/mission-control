import sqlite3
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

from core.assistant_action_store import (ActionClaim, ActionOutcomeUncertain,
                                        ActionReceipt)
from core.assistant_actions import (ActionUnavailable, AssistantActionBroker,
                                    parse_assistant_action)
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.authorization_coordinator import (
    AuthorizationCoordinatorError,
    AuthorizationClaimConflict,
    AuthorizationClaimUnavailable,
    CoreAuthorizationCoordinator,
    coordinated_sqlite_connect,
)
from core.resource_authorization import (
    AssistantActionTargetBinding, AuthorizedActionTargets,
    PluginResourceAuthorizationPolicy, ResourceOperationPolicy)
from core.administration import AdministrationStore
from core.external_oauth import OAuthStore
from core.local_auth import LocalAuthStore
from core.resource_authorization import SQLiteResourceAuthorizationProvider
from core.password_recovery import PasswordRecoveryStore
from core.resource_registry import SQLiteResourceRegistry
from core.domain_ownership import DomainOwnershipStore


class CoreAuthorizationCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.coordinator = CoreAuthorizationCoordinator(
            self.root / "coordinator.sqlite3")
        self.source_path = self.root / "authorization-source.sqlite3"
        db = sqlite3.connect(self.source_path)
        db.execute("CREATE TABLE permission_state (allowed INTEGER NOT NULL)")
        db.execute("INSERT INTO permission_state VALUES (1)")
        db.commit()
        db.close()

    def tearDown(self):
        self.temp.cleanup()

    def _source(self):
        return coordinated_sqlite_connect(
            self.source_path, coordinator=self.coordinator,
            timeout=3, isolation_level=None)

    def _allowed(self):
        db = sqlite3.connect(self.source_path, timeout=3)
        try:
            return db.execute("SELECT allowed FROM permission_state").fetchone()[0] == 1
        finally:
            db.close()

    def _generation(self):
        db = sqlite3.connect(self.coordinator.path)
        try:
            return db.execute(
                "SELECT generation FROM authorization_generation WHERE singleton=1"
            ).fetchone()[0]
        finally:
            db.close()

    def test_revoke_committed_before_claim_is_observed_and_denied(self):
        db = self._source()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE permission_state SET allowed=0")
            db.execute("COMMIT")
        finally:
            db.close()

        with self.assertRaises(AuthorizationClaimUnavailable):
            self.coordinator.claim("command-revoked-first", {"targets": ["A", "B"]},
                                   self._allowed)
        self.assertIsNone(self.coordinator.claim_for_request("command-revoked-first"))
        claim = self.coordinator.claim("command-after-revoke", {"revision": 2},
                                       lambda: True)
        self.assertEqual(claim.authorization_generation, 1)

    def test_claim_commit_linearizes_before_competing_revoke(self):
        entered_validation = threading.Event()
        allow_claim = threading.Event()
        revoke_started = threading.Event()
        claim_results = []
        errors = []

        def validate():
            entered_validation.set()
            if not allow_claim.wait(3):
                return False
            return self._allowed()

        def run_claim():
            try:
                claim_results.append(self.coordinator.claim(
                    "command-claim-first", {"source": "A", "destination": "B"},
                    validate))
            except Exception as exc:  # captured for assertion in the test thread
                errors.append(exc)

        claim_thread = threading.Thread(target=run_claim)
        claim_thread.start()
        self.assertTrue(entered_validation.wait(2))

        def revoke():
            revoke_started.set()
            db = self._source()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE permission_state SET allowed=0")
                db.execute("COMMIT")
            except Exception as exc:
                errors.append(exc)
            finally:
                db.close()

        revoke_thread = threading.Thread(target=revoke)
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(2))
        allow_claim.set()
        claim_thread.join(3)
        revoke_thread.join(3)

        self.assertFalse(claim_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(claim_results), 1)
        self.assertTrue(claim_results[0].created)
        self.assertEqual(claim_results[0].state, "claimed")
        self.assertFalse(self._allowed())
        persisted = self.coordinator.claim_for_request("command-claim-first")
        self.assertEqual(persisted.state,
                         "claimed")
        self.assertEqual(persisted.authorization_generation, 0)
        self.assertNotEqual(persisted.command_id, "command-claim-first")

    def test_same_command_cannot_change_binding_or_reclaim_inflight_work(self):
        binding = {"source": "A", "destination": "B", "revision": 4}
        first = self.coordinator.claim("command-stable", binding, lambda: True)
        self.assertTrue(first.created)
        replay = self.coordinator.claim("command-stable", binding, lambda: True)
        self.assertFalse(replay.created)
        self.assertEqual(replay.state, "claimed")
        with self.assertRaises(AuthorizationClaimConflict):
            self.coordinator.claim("command-stable",
                                   {**binding, "destination": "C"}, lambda: True)

    def test_claim_transitions_are_durable_and_not_expiring(self):
        claim = self.coordinator.claim("command-outcome", {"binding": "x"}, lambda: True)
        self.coordinator.mark_dispatched(claim.command_id, claim.binding_digest)
        self.coordinator.mark_completed(claim.command_id, claim.binding_digest, "a" * 64)
        stored = self.coordinator.claim_state(claim.command_id)
        self.assertEqual(stored.state, "completed")
        self.assertEqual(stored.outcome_digest, "a" * 64)
        with self.assertRaises(AuthorizationClaimUnavailable):
            self.coordinator.mark_dispatched(claim.command_id, claim.binding_digest)

    def test_legacy_claim_handle_migration_fails_closed_without_reconciliation(self):
        legacy_path = self.root / "legacy-coordinator.sqlite3"
        digest = CoreAuthorizationCoordinator.binding_digest({"binding": "legacy"})
        db = sqlite3.connect(legacy_path)
        db.executescript("""
            CREATE TABLE authorization_generation (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                generation INTEGER NOT NULL CHECK(generation>=0));
            INSERT INTO authorization_generation VALUES(1,0);
            CREATE TABLE authorization_claims (
                command_id TEXT PRIMARY KEY, binding_digest TEXT NOT NULL,
                state TEXT NOT NULL, created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL, outcome_digest TEXT,
                authorization_generation INTEGER NOT NULL DEFAULT 0);
            INSERT INTO authorization_claims VALUES(
                'legacy-public-ref','{digest}','dispatched',1,1,NULL,0);
        """.format(digest=digest))
        db.commit()
        db.close()

        with self.assertRaisesRegex(
                AuthorizationCoordinatorError,
                "legacy_authorization_claims_require_reconciliation"):
            CoreAuthorizationCoordinator(legacy_path)
        db = sqlite3.connect(legacy_path)
        try:
            row = db.execute("SELECT command_id,state FROM authorization_claims").fetchone()
            self.assertEqual(row, ("legacy-public-ref", "dispatched"))
            self.assertNotIn("request_ref", {item[1] for item in
                db.execute("PRAGMA table_info(authorization_claims)")})
        finally:
            db.close()

    def test_empty_legacy_claim_ledger_migrates_without_reusing_public_handles(self):
        legacy_path = self.root / "empty-legacy-coordinator.sqlite3"
        db = sqlite3.connect(legacy_path)
        db.executescript("""
            CREATE TABLE authorization_generation (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                generation INTEGER NOT NULL CHECK(generation>=0));
            INSERT INTO authorization_generation VALUES(1,0);
            CREATE TABLE authorization_claims (
                command_id TEXT PRIMARY KEY, binding_digest TEXT NOT NULL,
                state TEXT NOT NULL, created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL, outcome_digest TEXT,
                authorization_generation INTEGER NOT NULL DEFAULT 0);
        """)
        db.commit()
        db.close()
        migrated = CoreAuthorizationCoordinator(legacy_path)
        claim = migrated.claim("new-request-reference", {"binding": "new"},
                               lambda: True)
        self.assertNotEqual(claim.command_id, "new-request-reference")
        self.assertEqual(claim.request_ref, "new-request-reference")

    def test_crash_reopen_and_uncertain_command_never_reclaims_execution(self):
        claim = self.coordinator.claim("command-crash", {"target_digest": "x"},
                                       lambda: True)
        self.coordinator.mark_dispatched(claim.command_id, claim.binding_digest)
        self.coordinator.mark_uncertain(claim.command_id, claim.binding_digest)
        reopened = CoreAuthorizationCoordinator(self.root / "coordinator.sqlite3")
        previous = reopened.claim("command-crash", {"target_digest": "x"}, lambda: True)
        self.assertFalse(previous.created)
        self.assertEqual(previous.state, "uncertain")
        with self.assertRaises(AuthorizationClaimUnavailable):
            reopened.mark_dispatched(previous.command_id, previous.binding_digest)

    def test_source_rollback_releases_lock_without_authorization_change(self):
        db = self._source()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE permission_state SET allowed=0")
            db.execute("ROLLBACK")
        finally:
            db.close()
        self.assertTrue(self._allowed())
        self.assertTrue(self.coordinator.claim(
            "command-after-rollback", {"revision": 1}, self._allowed).created)

    def test_source_commit_survives_coordinator_rollback_but_claim_revalidates(self):
        # Model a process crash after a source-store commit but before the
        # coordinator transaction can commit its advisory generation update.
        with self.assertRaises(RuntimeError):
            with self.coordinator._transaction(mode="writer"):
                db = self._source()
                try:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("UPDATE permission_state SET allowed=0")
                    db.execute("COMMIT")
                finally:
                    db.close()
                raise RuntimeError("simulated_crash_window")

        self.assertFalse(self._allowed())
        self.assertEqual(self._generation(), 0)
        with self.assertRaises(AuthorizationClaimUnavailable):
            self.coordinator.claim("command-after-source-crash",
                {"revision": 2}, self._allowed)
        self.assertEqual(self._generation(), 0)
        self.assertIsNone(self.coordinator.claim_for_request(
            "command-after-source-crash"))

    def test_nested_source_writers_hold_lock_until_outer_store_commit(self):
        # Two source databases may be written by one thread. Committing the
        # inner writer must not release the coordinator while the outer source
        # transaction still contains an uncommitted revocation.
        second_path = self.root / "second-authorization-source.sqlite3"
        db = sqlite3.connect(second_path)
        db.execute("CREATE TABLE marker (value INTEGER NOT NULL)")
        db.execute("INSERT INTO marker VALUES (0)")
        db.commit()
        db.close()

        inner_committed = threading.Event()
        release_outer = threading.Event()
        claim_started = threading.Event()
        validate_started = threading.Event()
        claim_finished = threading.Event()
        outcomes = []
        errors = []

        def write_both_sources():
            first = self._source()
            second = coordinated_sqlite_connect(
                second_path, coordinator=self.coordinator,
                timeout=3, isolation_level=None)
            try:
                first.execute("BEGIN IMMEDIATE")
                first.execute("UPDATE permission_state SET allowed=0")
                second.execute("BEGIN IMMEDIATE")
                second.execute("UPDATE marker SET value=1")
                second.execute("COMMIT")
                inner_committed.set()
                if not release_outer.wait(3):
                    raise TimeoutError("outer writer release timed out")
                first.execute("COMMIT")
            except Exception as exc:
                errors.append(exc)
            finally:
                first.close()
                second.close()

        def validate_live_permission():
            validate_started.set()
            return self._allowed()

        def run_claim():
            claim_started.set()
            try:
                outcomes.append(self.coordinator.claim(
                    "command-nested-source-revoke",
                    {"source": "first", "nested": "second"},
                    validate_live_permission))
            except AuthorizationClaimUnavailable:
                outcomes.append("denied")
            except Exception as exc:
                errors.append(exc)
            finally:
                claim_finished.set()

        writer = threading.Thread(target=write_both_sources)
        writer.start()
        self.assertTrue(inner_committed.wait(2))
        contender = threading.Thread(target=run_claim)
        contender.start()
        self.assertTrue(claim_started.wait(2))
        self.assertFalse(validate_started.wait(0.1),
                         "claim validation ran before the outer source commit")
        self.assertFalse(claim_finished.is_set(),
                         "claim passed the coordinator lock before outer commit")
        release_outer.set()
        writer.join(3)
        contender.join(3)

        self.assertFalse(writer.is_alive())
        self.assertFalse(contender.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(outcomes, ["denied"])
        self.assertTrue(validate_started.is_set())
        self.assertFalse(self._allowed())
        self.assertIsNone(self.coordinator.claim_for_request(
            "command-nested-source-revoke"))

    def test_all_authorization_stores_join_the_same_coordinator_transaction(self):
        admin_path = self.root / "admin.sqlite3"
        local_auth_path = self.root / "local-auth.sqlite3"
        oauth_path = self.root / "oauth.sqlite3"
        resource_auth_path = self.root / "resource-auth.sqlite3"
        resource_registry_path = self.root / "resource-registry.sqlite3"
        domain_ownership_path = self.root / "domain-ownership.sqlite3"
        password_recovery_path = self.root / "password-recovery.sqlite3"
        for path in (admin_path, local_auth_path, oauth_path, password_recovery_path):
            sqlite3.connect(path).close()

        policy = PluginResourceAuthorizationPolicy(
            "fixture", "fixture.service", "fixture_resource",
            {"view": ResourceOperationPolicy(
                permission="fixture:view", required_permissions=("fixture:view",),
                methods=("GET",))})
        resource_authorization = SQLiteResourceAuthorizationProvider(
            resource_auth_path, policies={"fixture": policy},
            identity=lambda: None, account_context_resolver=lambda: None,
            account_is_active=lambda _account: True,
            services_for_account=lambda _account: (),
            service_is_active=lambda *_args, **_kwargs: True,
            plugin_is_active=lambda _plugin: True,
            resource_is_active=lambda **_kwargs: True,
            admin_authorize=lambda **_kwargs: True,
            admin_authorization_is_live=lambda **_kwargs: True,
            plugin_permission_is_declared=lambda *_args: True,
            audit=lambda *_args: None,
            authorization_coordinator=self.coordinator)
        stores = (
            AdministrationStore(admin_path,
                authorization_coordinator=self.coordinator),
            LocalAuthStore(local_auth_path, rate_limit_key=b"k" * 32,
                authorization_coordinator=self.coordinator),
            OAuthStore(oauth_path, rate_key=b"r" * 32,
                authorization_coordinator=self.coordinator),
            PasswordRecoveryStore(password_recovery_path, key=b"p" * 32,
                authorization_coordinator=self.coordinator),
            resource_authorization,
            SQLiteResourceRegistry(resource_registry_path,
                service_is_active=lambda *_args, **_kwargs: True,
                services_for_account=lambda _account: (),
                authorization_coordinator=self.coordinator),
            DomainOwnershipStore(domain_ownership_path,
                account_is_active=lambda _account: True,
                authorization_coordinator=self.coordinator),
        )
        for store in stores:
            connection = store._connect(create=True) if isinstance(
                store, DomainOwnershipStore) else store._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self.assertIsNotNone(self.coordinator._state(),
                    type(store).__name__ + " writer was not coordinated")
                connection.execute("ROLLBACK")
                self.assertIsNone(self.coordinator._state())
            finally:
                connection.close()

    @staticmethod
    def _target_action():
        value = parse_assistant_action({
            "id": "associate", "name": {"pt": "Associar", "en": "Associate"},
            "description": {"pt": "Associa recurso", "en": "Associate resource"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "relation": {"type": "string", "minLength": 1, "maxLength": 24}},
                "required": ["relation"], "additionalProperties": False},
            "capability": "servers-manager:inventory.associate",
            "scope": "account", "resource_type": None, "risk": "critical",
            "effect": "write", "confirmation_required": True,
        }, plugin_id="servers-manager", plugin_permissions=(
            "servers-manager:inventory.associate",))
        return replace(value, operation="admin", oauth_scope="mcp:admin",
            result_schema={"type": "object", "properties": {
                "ok": {"type": "boolean"}}, "required": ["ok"],
                "additionalProperties": False})

    def _target_broker(self, handler, *, target_authorizer, store,
                       first_receipt_pending=False):
        action = self._target_action()
        receipts = {}
        resolver_calls = []

        def dispatch(**kwargs):
            result = handler(**kwargs)
            receipts[kwargs["command_id"]] = (kwargs["binding_digest"], result)
            return result

        def resolve(*, command_id, binding_digest):
            resolver_calls.append(command_id)
            if first_receipt_pending and len(resolver_calls) == 1:
                return {"status": "pending", "binding_digest": binding_digest}
            item = receipts.get(command_id)
            if item is None:
                return {"status": "pending", "binding_digest": binding_digest}
            if item[0] != binding_digest:
                return {"status": "conflict", "binding_digest": binding_digest}
            return {"status": "completed", "binding_digest": binding_digest,
                    "result": item[1]}

        return AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: dispatch},
            receipt_resolvers={action.id: resolve},
            plugin_states={"servers-manager": "enabled"},
            identity=lambda: Identity("synthetic-admin", None, "superadmin", True),
            client_context=lambda: None,
            authorization=type("Auth", (), {"authorize": staticmethod(
                lambda _request: AuthorizationDecision(True))})(),
            audit=type("Audit", (), {"emit": staticmethod(lambda *_a, **_kw: None)})(),
            confirmation_store=store,
            availability_check=lambda _action, _client: True,
            audit_reference=lambda value: "ref-" + str(value),
            oauth_context=lambda: {"client_id": "synthetic-client",
                "scopes": ["mcp:read", "mcp:admin"], "session_version": 3,
                "account_ids": ["account-a", "account-b"],
                "family_id": "synthetic-family"},
            oauth_family_is_active=lambda _family, _client: True,
            oauth_active_account=lambda _principal: "account-a",
            oauth_account_context=lambda _principal, account: ClientContext(
                account, account, True),
            superadmin_action_targets_authorizer=target_authorizer,
            authorization_claim_policy_revision=lambda _action: "fixture-policy-v1",
            authorization_coordinator=self.coordinator)

    def test_broker_denies_revocation_before_linearized_claim(self):
        action = self._target_action()
        calls = []
        effects = []

        class Store:
            def claim(self, _binding, **_kwargs):
                return ActionClaim("command-before-revoke", False, "executing")
            def finish(self, *_args, **_kwargs):
                return True

        def target_authorizer(*_args):
            calls.append(True)
            return len(calls) < 3

        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "server", "server-a",
                "account-a", "service-a", "r1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "service-a", "r2"),
        ))
        broker = self._target_broker(lambda **_kwargs: effects.append("ran") or {"ok": True},
                                     target_authorizer=target_authorizer, store=Store())
        with self.assertRaises(Exception):
            broker.invoke(action.id, {"relation": "account_resource"},
                idempotency_key="coordinator_request_before_01",
                authorized_targets=targets)
        self.assertEqual(len(calls), 3)
        self.assertEqual(effects, [])
        self.assertIsNone(self.coordinator.claim_for_request("command-before-revoke"))

    def test_broker_claim_allows_same_command_to_finish_after_revoke(self):
        effects = []
        dispatched = threading.Event()
        continue_handler = threading.Event()
        target_live = {"value": True}
        command_ids = []

        class Store:
            def claim(self, _binding, **_kwargs):
                return ActionClaim("command-claim-before-revoke", False, "executing")
            def finish(self, *_args, **_kwargs):
                return True
            def digest_result(self, _result):
                return "b" * 64

        def handler(**_kwargs):
            effects.append("ran")
            command_ids.append(_kwargs.get("command_id"))
            dispatched.set()
            if not continue_handler.wait(3):
                raise RuntimeError("test_handler_timeout")
            return {"ok": True}

        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "server", "server-a",
                "account-a", "service-a", "r1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "service-a", "r2"),
        ))
        broker = self._target_broker(handler,
            target_authorizer=lambda *_args: target_live["value"], store=Store())
        result = []
        errors = []

        def run_action():
            try:
                result.append(broker.invoke(action.id, {"relation": "account_resource"},
                    idempotency_key="coordinator_request_claim_first_01",
                    authorized_targets=targets))
            except Exception as exc:
                errors.append(exc)

        action = self._target_action()
        action_thread = threading.Thread(target=run_action)
        action_thread.start()
        self.assertTrue(dispatched.wait(2))
        target_live["value"] = False
        db = self._source()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE permission_state SET allowed=0")
            db.execute("COMMIT")
        finally:
            db.close()
        continue_handler.set()
        action_thread.join(3)
        self.assertFalse(action_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(result, [{"ok": True}])
        self.assertEqual(effects, ["ran"])
        self.assertEqual(len(command_ids), 1)
        self.assertTrue(command_ids[0])
        self.assertNotEqual(command_ids[0], "command-claim-before-revoke")
        self.assertNotIn(command_ids[0], repr(result))
        claim = self.coordinator.claim_for_request("command-claim-before-revoke")
        self.assertEqual(claim.state, "completed")

    def test_core_edge_capability_keeps_private_claim_fields_out_of_plugin_handler(self):
        from core.resource_registry import ResourceAccountEdgeCommand

        action = self._target_action()
        action = replace(action, result_schema={"type": "object", "properties": {
            "status": {"type": "string", "minLength": 1, "maxLength": 32,
                "enum": ["associated", "already_associated"]}},
            "required": ["status"], "additionalProperties": False})
        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "database", "db-ref-a",
                "account-a", "database-service-a", "rev-1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "database-service-b", "rev-2"),
        ))
        class Store:
            def claim(self, _binding, **_kwargs):
                return ActionClaim("edge-action-request", False, "executing")
            def finish(self, *_args, **_kwargs):
                return True
            def digest_result(self, value):
                import hashlib, json
                return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()

        store = Store()
        broker = self._target_broker(lambda **_kwargs: {},
            target_authorizer=lambda *_args: True, store=store)
        broker.actions[action.id] = action
        private_claims = {}
        seen_handler_kwargs = []
        resolver_calls = []

        def resolver(*, command_id, binding_digest):
            resolver_calls.append(True)
            receipt = private_claims.get(command_id)
            if receipt is None or receipt[0] != binding_digest:
                return {"status": "uncertain", "binding_digest": binding_digest}
            return {"status": "completed", "binding_digest": binding_digest,
                    "result": receipt[1]}

        def command_factory(**values):
            command_id, binding_digest = values["command_id"], values["binding_digest"]
            def apply_once():
                result = {"status": "associated"}
                private_claims[command_id] = (binding_digest, result)
                return result
            return ResourceAccountEdgeCommand(apply_once)

        def handler(**kwargs):
            seen_handler_kwargs.append(dict(kwargs))
            return kwargs["resource_account_edge_command"].apply()

        broker.handlers[action.id] = handler
        broker.host_receipt_resolvers[action.id] = resolver
        broker.receipt_resolvers[action.id] = resolver
        broker.host_command_factories[action.id] = command_factory
        audit_events = []
        broker.audit = type("Audit", (), {
            "emit": staticmethod(lambda event, fields:
                audit_events.append((event, dict(fields))))})()

        try:
            result = broker.invoke(action.id, {"relation": "account_resource"},
                idempotency_key="coordinator_edge_private_fields_01",
                authorized_targets=targets)
        except Exception as exc:
            self.fail("host-edge invocation failed: " + type(exc).__name__
                + "; handler_called=" + str(bool(seen_handler_kwargs))
                + "; keys=" + str(sorted(seen_handler_kwargs[0])
                    if seen_handler_kwargs else [])
                + "; resolver_called=" + str(bool(resolver_calls))
                + "; receipt_saved=" + str(bool(private_claims)))

        self.assertEqual(result, {"status": "associated"})
        self.assertEqual(len(seen_handler_kwargs), 1)
        kwargs = seen_handler_kwargs[0]
        self.assertIn("resource_account_edge_command", kwargs)
        self.assertNotIn("command_id", kwargs)
        self.assertNotIn("binding_digest", kwargs)
        self.assertNotIn("authorized_targets", kwargs)
        self.assertNotIn("command_id", repr(result))
        self.assertNotIn("account-b", repr(result))
        self.assertNotIn("db-ref-a", repr(result))
        audit_text = repr(audit_events)
        self.assertNotIn("account-b", audit_text)
        self.assertNotIn("db-ref-a", audit_text)
        self.assertNotIn("edge_", audit_text)
        self.assertTrue(any(event == "assistant_action_executed"
                            for event, _fields in audit_events))

    def test_handler_result_cannot_expose_private_command_handle(self):
        class Store:
            def claim(self, _binding, **_kwargs):
                return ActionClaim("confirmation-reference-opaque", False, "executing")
            def finish(self, *_args, **_kwargs):
                return True
            def digest_result(self, _result):
                return "c" * 64

        def leaking_handler(**kwargs):
            return {"debug": kwargs["command_id"]}

        action = self._target_action()
        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "server", "server-a",
                "account-a", "service-a", "r1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "service-a", "r2"),
        ))
        broker = self._target_broker(leaking_handler,
            target_authorizer=lambda *_args: True, store=Store())
        with self.assertRaises(ActionUnavailable):
            broker.invoke(action.id, {"relation": "account_resource"},
                idempotency_key="coordinator_request_private_id_01",
                authorized_targets=targets)
        claim = self.coordinator.claim_for_request("confirmation-reference-opaque")
        self.assertEqual(claim.state, "uncertain")
        self.assertNotEqual(claim.command_id, "confirmation-reference-opaque")

    def test_private_command_handle_substrings_in_values_and_keys_are_rejected(self):
        from core.assistant_actions import _contains_private_command_id
        private_id = "private-command-handle-7f4a"
        for value in (
            {"debug": "receipt=" + private_id},
            {"receipt:" + private_id: "completed"},
            [{"nested": ["prefix-" + private_id + "-suffix"]}],
            {"command_id": "redacted"},
            {"operation_command_id": "redacted"},
        ):
            with self.subTest(value=value):
                self.assertTrue(_contains_private_command_id(value, private_id))
        self.assertFalse(_contains_private_command_id(
            {"safe": "synthetic-only"}, private_id))

    def test_handler_exception_cannot_expose_private_command_handle(self):
        class Store:
            def claim(self, _binding, **_kwargs):
                return ActionClaim("confirmation-error-reference", False, "executing")
            def finish(self, *_args, **_kwargs):
                return True
            def digest_result(self, _result):
                return "d" * 64

        private_ids = []

        def leaking_handler(**kwargs):
            private_ids.append(kwargs["command_id"])
            raise RuntimeError("failed for command " + kwargs["command_id"])

        action = self._target_action()
        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "server", "server-a",
                "account-a", "service-a", "r1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "service-a", "r2"),
        ))
        broker = self._target_broker(leaking_handler,
            target_authorizer=lambda *_args: True, store=Store())
        with self.assertRaises(ActionUnavailable) as caught:
            broker.invoke(action.id, {"relation": "account_resource"},
                idempotency_key="coordinator_request_private_error_01",
                authorized_targets=targets)
        self.assertEqual(str(caught.exception), "action outcome requires reconciliation")
        self.assertEqual(len(private_ids), 1)
        self.assertNotIn(private_ids[0], str(caught.exception))
        claim = self.coordinator.claim_for_request("confirmation-error-reference")
        self.assertEqual(claim.state, "uncertain")

    def test_receipt_reconciliation_completes_after_crash_window_without_redispatch(self):
        effects = []

        class Store:
            calls = 0
            state = "executing"
            result_digest = None
            def claim(self, _binding, **_kwargs):
                self.calls += 1
                if self.calls == 1:
                    return ActionClaim("receipt-reconcile-operation", False, "executing")
                raise ActionOutcomeUncertain("uncertain")
            def finish(self, _operation_id, *, success, result_digest=None,
                       error_code=None, uncertain=False):
                self.state = "uncertain" if uncertain else "completed" if success else "failed"
                self.result_digest = result_digest
            def receipt(self, _binding):
                return ActionReceipt("receipt-reconcile-operation", self.state,
                                     self.result_digest)
            def digest_result(self, value):
                import hashlib, json
                return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            def complete_reconciled(self, operation_id, *, result_digest):
                if operation_id != "receipt-reconcile-operation":
                    raise AssertionError("wrong operation")
                if self.state not in {"uncertain", "completed"}:
                    raise AssertionError("not uncertain")
                self.state, self.result_digest = "completed", result_digest

        store = Store()
        action = self._target_action()
        targets = AuthorizedActionTargets((
            AssistantActionTargetBinding("source", "resource", "server", "server-a",
                "account-a", "service-a", "r1"),
            AssistantActionTargetBinding("destination", "account", "account", "account-b",
                "account-b", "service-a", "r2"),
        ))
        broker = self._target_broker(
            lambda **_kwargs: effects.append("effect") or {"ok": True},
            target_authorizer=lambda *_args: True, store=store,
            first_receipt_pending=True)
        arguments = {"relation": "account_resource"}
        key = "coordinator_receipt_reconcile_01"
        with self.assertRaises(ActionUnavailable):
            broker.invoke(action.id, arguments, idempotency_key=key,
                          authorized_targets=targets)
        pending = self.coordinator.claim_for_request("receipt-reconcile-operation")
        self.assertEqual(pending.state, "uncertain")
        self.assertEqual(len(effects), 1)

        result = broker.invoke(action.id, arguments, idempotency_key=key,
                               authorized_targets=targets)
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(len(effects), 1)
        self.assertEqual(store.state, "completed")
        reconciled = self.coordinator.claim_for_request("receipt-reconcile-operation")
        self.assertEqual(reconciled.state, "completed")

    def test_receipt_resolver_accepts_only_closed_status_and_binding_shapes(self):
        action = self._target_action()
        digest = "a" * 64
        for status in ("pending", "uncertain", "conflict", "failed"):
            value = AssistantActionBroker._validated_plugin_receipt(
                action, lambda **_kwargs: {"status": status,
                    "binding_digest": digest}, command_id="private-command",
                binding_digest=digest)
            self.assertEqual(value, (status, None))
        completed = AssistantActionBroker._validated_plugin_receipt(
            action, lambda **_kwargs: {"status": "completed",
                "binding_digest": digest, "result": {"ok": True}},
            command_id="private-command", binding_digest=digest)
        self.assertEqual(completed, ("completed", {"ok": True}))
        invalid_responses = (
            {"status": "completed", "binding_digest": digest,
             "result": {"ok": True}, "command_id": "private-command"},
            {"status": "completed", "binding_digest": "b" * 64,
             "result": {"ok": True}},
            {"status": "pending", "binding_digest": digest,
             "details": "not allowed"},
            {"status": "unknown", "binding_digest": digest},
        )
        for response in invalid_responses:
            with self.subTest(response=response), self.assertRaises(ActionUnavailable):
                AssistantActionBroker._validated_plugin_receipt(
                    action, lambda **_kwargs: response,
                    command_id="private-command", binding_digest=digest)


if __name__ == "__main__":
    unittest.main()
