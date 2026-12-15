from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
import json
from pathlib import Path

from core.domain_ownership import (
    DomainOwnershipDirectory,
    DomainOwnershipError,
    DomainOwnershipStore,
    emit_domain_core_audit,
    normalize_domain,
)
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.audit_center import _category, _event_source
from core.plugin_registry import manifest_from_mapping
from core.resource_registry import SQLiteResourceRegistry


class Clock:
    def __init__(self):
        self.value = datetime(2026, 11, 29, 12, tzinfo=timezone.utc)

    def __call__(self):
        return self.value


class FakeResolver:
    def __init__(self, values=()):
        self.values = tuple(values)

    def query(self, _name, _record_type):
        return type("Answer", (), {"records": tuple(
            type("Record", (), {"value": item}) for item in self.values)})()


class DomainOwnershipStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.accounts = {"acct-a", "acct-b"}
        self.clock = Clock()
        self.store = DomainOwnershipStore(
            Path(self.temp.name) / "domain-ownership.sqlite3",
            account_is_active=lambda account: account in self.accounts,
            clock=self.clock,
        )
        self.store.initialize_schema()

    def tearDown(self):
        self.temp.cleanup()

    def associate(self, account, domain):
        return self.store.associate_admin(
            account, domain, "synthetic-superadmin", "E2E synthetic account setup",
            confirmed=True)

    def test_normalizes_exact_fqdn_without_parent_inference(self):
        self.assertEqual(normalize_domain("WWW.Example.COM."), "www.example.com")
        self.assertEqual(normalize_domain("bücher.example"), "xn--bcher-kva.example")
        self.assertNotEqual(normalize_domain("example.com"), normalize_domain("www.example.com"))
        for value in ("https://example.com", "a..example.com", "*.example.com", "localhost"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)

    def test_domain_migration_crosswalk_resolution_history_is_append_only(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("""INSERT INTO core_domain_migration_snapshots
                (snapshot_id,operation_id,schema_version,created_at,expires_at,complete,
                 sections_json,checksum,created_by_ref)
                VALUES('snapshot-test','operation-test',1,'2026-12-15T00:00:00Z',
                       '2026-12-16T00:00:00Z',1,'{}',?,?)""",
                ("a" * 64, "actor-ref"))
            db.execute("""INSERT INTO core_domain_migration_crosswalk_staging
                (proposal_id,snapshot_id,plugin_domain_id,account_id,canonical_domain,
                 resource_id,state,reason_code,actor_hash,created_at)
                VALUES('proposal-test','snapshot-test','plugin-domain','acct-a',
                       'a.example.test','resource-a','pending_review','candidate_validated',
                       'actor-hash','2026-12-15T00:00:00Z')""")
            db.execute("""INSERT INTO core_domain_migration_crosswalk_resolutions
                (resolution_id,snapshot_id,proposal_id,source_domain_id,account_id,
                 canonical_domain,resource_id,state,actor_hash,reason,created_at)
                VALUES('resolution-test','snapshot-test','proposal-test','domain-test',
                       'acct-a','a.example.test','resource-a','linked','actor-hash',
                       'synthetic approval','2026-12-15T00:00:00Z')""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
                db.execute("UPDATE core_domain_migration_crosswalk_resolutions "
                           "SET state='linked' WHERE resolution_id='resolution-test'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
                db.execute("DELETE FROM core_domain_migration_crosswalk_resolutions "
                           "WHERE resolution_id='resolution-test'")

    def test_admin_association_is_confirmed_audited_and_account_unique(self):
        with self.assertRaises(DomainOwnershipError) as required:
            self.store.associate_admin("acct-a", "example.test", "admin",
                                       "E2E reason", confirmed=False)
        self.assertEqual(required.exception.code, "admin_association_confirmation_required")
        created = self.associate("acct-a", "Example.Test.")
        self.assertEqual(created["state"], "active")
        self.assertEqual(self.store.list_for_account("acct-a")["total"], 1)
        self.assertEqual(self.store.list_for_account("acct-b")["total"], 0)
        with self.assertRaises(DomainOwnershipError) as conflict:
            self.associate("acct-b", "example.test")
        self.assertEqual(conflict.exception.code, "domain_unavailable")
        events = self.store.history(created["id"], "acct-a")
        self.assertEqual(events[0]["event"], "association.created")
        self.assertNotEqual(events[0]["actor_hash"], "synthetic-superadmin")

    def test_client_verification_uses_one_time_hashed_token_and_dns_txt(self):
        request = self.store.request_client_verification(
            "acct-a", "owned.example.test", "synthetic-client-a")
        self.assertEqual(request["state"], "pending_verification")
        token = request["token"]
        with closing(sqlite3.connect(self.store.path)) as db:
            stored = db.execute("SELECT verification_token_hash FROM core_domain_ownership").fetchone()[0]
        self.assertEqual(stored, hashlib.sha256(token.encode("ascii")).hexdigest())
        self.assertNotEqual(stored, token)
        verified = self.store.verify_client_domain(
            "acct-a", request["id"], token, "synthetic-client-a", FakeResolver([f'"{token}"']))
        self.assertEqual(verified["state"], "active")
        self.assertEqual(self.store.list_for_account("acct-a")["rows"][0]["verification_method"], "dns_txt")
        with self.assertRaises(DomainOwnershipError) as replay:
            self.store.verify_client_domain(
                "acct-a", request["id"], token, "synthetic-client-a", FakeResolver([f'"{token}"']))
        self.assertEqual(replay.exception.code, "verification_not_pending")

    def test_invalid_dns_proof_is_bounded_and_never_activates_domain(self):
        request = self.store.request_client_verification(
            "acct-a", "proof.example.test", "synthetic-client-a")
        with self.assertRaises(DomainOwnershipError) as invalid:
            self.store.verify_client_domain(
                "acct-a", request["id"], request["token"], "synthetic-client-a", FakeResolver())
        self.assertEqual(invalid.exception.code, "verification_record_not_found")
        self.assertEqual(self.store.list_for_account("acct-a")["rows"][0]["state"],
                         "pending_verification")
        for _ in range(9):
            with self.assertRaises(DomainOwnershipError):
                self.store.verify_client_domain(
                    "acct-a", request["id"], request["token"], "synthetic-client-a", FakeResolver())
        self.assertEqual(self.store.list_for_account("acct-a")["rows"][0]["state"], "expired")

    def test_expiration_cross_account_access_and_transfer_are_explicit(self):
        pending = self.store.request_client_verification(
            "acct-a", "pending.example.test", "synthetic-client-a")
        with self.assertRaises(DomainOwnershipError) as crossed:
            self.store.verify_client_domain(
                "acct-b", pending["id"], pending["token"], "synthetic-client-b",
                FakeResolver([f'"{pending["token"]}"']))
        self.assertEqual(crossed.exception.code, "verification_not_pending")
        self.clock.value += timedelta(hours=25)
        with self.assertRaises(DomainOwnershipError) as expired:
            self.store.verify_client_domain(
                "acct-a", pending["id"], pending["token"], "synthetic-client-a",
                FakeResolver([f'"{pending["token"]}"']))
        self.assertEqual(expired.exception.code, "verification_expired")

        admin = self.associate("acct-a", "transfer.example.test")
        link = self.store.link_service_resource(
            domain_id=admin["id"], account_id="acct-a", actor_id="synthetic-superadmin",
            plugin_id="domain-watcher", service_id="svc-a", resource_id="res-a",
            resource_type="domain")
        with self.assertRaises(DomainOwnershipError):
            self.store.transfer_admin(admin["id"], "acct-a", "acct-b",
                "synthetic-superadmin", "wrong.example.test", "E2E transfer reason")
        self.store.transfer_admin(admin["id"], "acct-a", "acct-b",
            "synthetic-superadmin", "transfer.example.test", "E2E transfer reason")
        self.assertIsNone(self.store.get_for_account(admin["id"], "acct-a"))
        self.assertEqual(self.store.get_for_account(admin["id"], "acct-b")["account_id"], "acct-b")
        self.assertEqual(self.store.service_links(admin["id"], "acct-b"), ())
        self.assertEqual(link["resource_id"], "res-a")

    def test_link_rejects_unapproved_provider_and_unlink_keeps_ownership_record(self):
        domain = self.associate("acct-a", "linked.example.test")
        with self.assertRaises(DomainOwnershipError) as rejected:
            self.store.link_service_resource(
                domain_id=domain["id"], account_id="acct-a", actor_id="admin",
                plugin_id="unknown", service_id="svc", resource_id="res", resource_type="domain")
        self.assertEqual(rejected.exception.code, "domain_service_binding_invalid")
        self.store.unlink_admin(domain["id"], "acct-a", "admin",
                                "linked.example.test", "E2E unlink reason")
        self.assertEqual(self.store.list_for_account("acct-a")["total"], 0)
        with closing(sqlite3.connect(self.store.path)) as db:
            state = db.execute("SELECT state FROM core_domain_ownership WHERE id=?",
                               (domain["id"],)).fetchone()[0]
        self.assertEqual(state, "unlinked")

    def test_plugin_directory_is_bound_to_current_account_and_existing_service_link(self):
        associated = self.associate("acct-a", "linked-only.example.test")
        self.associate("acct-a", "not-linked.example.test")
        self.associate("acct-b", "other-account.example.test")
        self.store.link_service_resource(
            domain_id=associated["id"], account_id="acct-a", actor_id="admin",
            plugin_id="domain-watcher", service_id="dw-a", resource_id="resource-a",
            resource_type="domain")
        identity = type("Identity", (), {"subject_id": "client-a", "account_id": "acct-a",
            "role": "client", "authenticated": True})()
        context = ClientContext("acct-a", "acct-a")
        authorization = type("Authorization", (), {"authorize": lambda _self, _request:
            type("Decision", (), {"allowed": True})()})()
        directory = DomainOwnershipDirectory(
            self.store,
            identity=type("IdentityService", (), {"current_identity": lambda _self: identity})(),
            authorization=authorization,
            client_context=lambda: context,
            account_context_resolver=lambda account: context if account == "acct-a" else None,
            service_id_resolver=lambda account, key, plugin: "dw-a" if
                (account == "acct-a" and key == "domain-watcher.domains" and
                 plugin == "domain-watcher") else None,
            service_is_active=lambda account, service, plugin:
                account == "acct-a" and service == "dw-a" and plugin == "domain-watcher",
            plugin_is_active=lambda plugin: plugin == "domain-watcher")
        view = directory.for_plugin("domain-watcher")
        rows = view.list_domains(context=context)
        self.assertEqual([row["domain"] for row in rows], ["linked-only.example.test"])
        self.assertEqual(rows[0]["services"][0]["resource_id"], "resource-a")
        with self.assertRaises(DomainOwnershipError) as mismatch:
            view.list_domains(context=ClientContext("acct-b", "acct-b"))
        self.assertEqual(mismatch.exception.code, "account_context_invalid")

    def test_domainer_provider_read_revalidates_registry_link_and_account_scope(self):
        account = {"value": "acct-a"}
        identity = type("Identity", (), {"subject_id": "client-a", "account_id": "acct-a",
            "role": "client", "authenticated": True})()
        context = ClientContext("acct-a", "acct-a")
        class IdentityService:
            def current_identity(self):
                return identity
        class Provider:
            def list_domains(self, host_context, *, limit):
                self.context = host_context
                self.limit = limit
                return ({"id": "dom-a", "domain": "a.example.test", "state": "active",
                    "services": ({"plugin_id": "domain-watcher", "resource_type": "domain",
                                  "resource_id": "res-a"},)},)
        provider = Provider()
        checked = []
        directory = DomainOwnershipDirectory(self.store,
            identity=IdentityService(),
            authorization=type("Authorization", (), {"authorize": lambda *_args:
                type("Decision", (), {"allowed": True})()})(),
            client_context=lambda: context,
            account_context_resolver=lambda _account: context,
            service_id_resolver=lambda *_args: "service-a",
            service_is_active=lambda *_args: True,
            plugin_is_active=lambda _plugin: True,
            ownership_source_resolver=lambda _plugin: provider,
            resource_metadata_resolver=lambda **values: checked.append(values) or
                ({"fqdn": "a.example.test"} if values["account_id"] == account["value"]
                 and values["service_id"] == "service-a" and values["resource_id"] == "res-a"
                 else None))
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 WHERE singleton=1")
            db.commit()
        rows = directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual([row["domain"] for row in rows], ["a.example.test"])
        self.assertEqual(rows[0]["services"][0]["resource_id"], "res-a")
        self.assertEqual(checked, [{"account_id": "acct-a", "plugin_id": "domain-watcher",
            "service_id": "service-a", "resource_type": "domain", "resource_id": "res-a",
            "allowed_metadata_keys": ("fqdn",)}])
        self.assertEqual(provider.context.account_id, "acct-a")
        self.assertTrue(provider.context.authorization_checked)

        # A provider cannot make a B-owned resource visible under A's context.
        account["value"] = "acct-b"
        with self.assertRaises(DomainOwnershipError) as denied:
            directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual(denied.exception.code, "domain_ownership_provider_unavailable")

    def test_domainer_provider_rejects_duplicate_resource_links(self):
        identity = type("Identity", (), {"subject_id": "client-a", "account_id": "acct-a",
            "role": "client", "authenticated": True})()
        context = ClientContext("acct-a", "acct-a")
        class Provider:
            def list_domains(self, _context, *, limit):
                link = {"plugin_id": "domain-watcher", "resource_type": "domain",
                        "resource_id": "res-a"}
                return ({"id": "dom-a", "domain": "a.example.test",
                    "services": (link, dict(link))},)
        directory = DomainOwnershipDirectory(self.store,
            identity=type("IdentityService", (), {"current_identity": lambda _self: identity})(),
            authorization=type("Authorization", (), {"authorize": lambda *_args:
                type("Decision", (), {"allowed": True})()})(),
            client_context=lambda: context,
            account_context_resolver=lambda _account: context,
            service_id_resolver=lambda *_args: "service-a",
            service_is_active=lambda *_args: True,
            plugin_is_active=lambda _plugin: True,
            ownership_source_resolver=lambda _plugin: Provider(),
            resource_metadata_resolver=lambda **_values: {"fqdn": "a.example.test"})
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 WHERE singleton=1")
            db.commit()
        with self.assertRaises(DomainOwnershipError) as denied:
            directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual(denied.exception.code, "domain_ownership_provider_unavailable")

    def test_domainer_provider_rechecks_permission_and_service_after_callback(self):
        state = {"allowed": True, "active": True, "account": "acct-a",
                 "mutation": "account"}
        context = ClientContext("acct-a", "acct-a")
        class Provider:
            def list_domains(self, _context, *, limit):
                if state["mutation"] == "account":
                    state["account"] = "acct-b"
                else:
                    state["allowed"] = False
                    state["active"] = False
                return ({"id": "dom-a", "domain": "a.example.test",
                    "services": ({"plugin_id": "domain-watcher", "resource_type": "domain",
                                  "resource_id": "res-a"},)},)
        class IdentityService:
            def current_identity(self):
                return type("Identity", (), {"subject_id": "client-a",
                    "account_id": state["account"], "role": "client",
                    "authenticated": True})()
        class Authorization:
            def authorize(self, *_args):
                return type("Decision", (), {"allowed": state["allowed"]})()
        directory = DomainOwnershipDirectory(self.store,
            identity=IdentityService(),
            authorization=Authorization(), client_context=lambda: context,
            account_context_resolver=lambda _account: context,
            service_id_resolver=lambda *_args: "service-a",
            service_is_active=lambda *_args: state["active"],
            plugin_is_active=lambda _plugin: True,
            ownership_source_resolver=lambda _plugin: Provider(),
            resource_metadata_resolver=lambda **_values: {"fqdn": "a.example.test"})
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 WHERE singleton=1")
            db.commit()
        with self.assertRaises(DomainOwnershipError) as denied:
            directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual(denied.exception.code, "account_context_invalid")

        state.update(account="acct-a", mutation="revoke")
        with self.assertRaises(DomainOwnershipError) as denied:
            directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual(denied.exception.code, "permission_denied")

    def test_domainer_provider_uses_live_registry_metadata_for_account_and_revocation(self):
        service_map = {("acct-a", "service-a"): True, ("acct-b", "service-b"): True,
                       ("acct-a", "maily-service-a"): True}
        active = {"domain-watcher": True, "maily": True}
        registry = SQLiteResourceRegistry(Path(self.temp.name) / "resource-registry.sqlite3",
            service_is_active=lambda account, service, plugin:
                plugin in {"domain-watcher", "maily"}
                and service_map.get((account, service)) is True,
            services_for_account=lambda _account: (),
            core_servers_for_account=lambda _account: ())
        registry.initialize_schema()
        registry.synchronize_lifecycle(active)
        manifest = manifest_from_mapping({
            "name": "domain-watcher", "version": "0.2.9",
            "entrypoint": "domain_watcher.plugin:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
            "services": ["domain-watcher.domains"],
            "permissions": ["domain-watcher:manage"],
            "resource_registry": {"version": 1, "types": [
                {"id": "domain", "version": "1.0.0", "metadata": {"fqdn": "string"}}],
                "relations": []}})
        maily_manifest = manifest_from_mapping({
            "name": "maily", "version": "1.8.3",
            "entrypoint": "maily.plugin:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
            "services": ["maily.email"], "permissions": ["email:view"],
            "resource_registry": {"version": 1, "types": [
                {"id": "maily.domain", "version": "1.0.0", "metadata": {"domain": "string"}}],
                "relations": []}})
        current_account = {"value": "acct-a"}
        identity = Identity("client-a", "acct-a", "client")
        class RegistrationIdentity:
            def __init__(self, account):
                self.account = account
            def current_identity(self):
                return Identity("client-provider", self.account, "client")
        class IdentityService:
            def current_identity(self):
                return identity
        class Authorization:
            def authorize(self, _request):
                return AuthorizationDecision(True, "allowed")
        def registry_view(account):
            return registry.for_plugin("domain-watcher", manifest,
                readable_types=("domain",), identity=RegistrationIdentity(account),
                client_context=lambda: ClientContext(account, account),
                authorization=Authorization(), active_plugin=lambda plugin:
                    active.get(plugin) is True)
        resource_a = registry_view("acct-a").register(
            "acct-a", "service-a", "domain", "domain-a", {"fqdn": "a.example.test"})
        resource_b = registry_view("acct-b").register(
            "acct-b", "service-b", "domain", "domain-b", {"fqdn": "b.example.test"})
        maily_resource = registry.for_plugin("maily", maily_manifest,
            readable_types=("maily.domain",), identity=RegistrationIdentity("acct-a"),
            client_context=lambda: ClientContext("acct-a", "acct-a"),
            authorization=Authorization(), active_plugin=lambda plugin:
                active.get(plugin) is True).register(
                    "acct-a", "maily-service-a", "maily.domain", "mail-domain-a",
                    {"domain": "a.example.test"})
        class Provider:
            def __init__(self):
                self.resource_id = resource_a.id
            def list_domains(self, context, *, limit):
                return ({"id": "dom-a", "domain": "a.example.test", "state": "active",
                    "services": ({"plugin_id": "domain-watcher", "resource_type": "domain",
                                  "resource_id": self.resource_id},)},)
        provider = Provider()
        registry_identity = IdentityService()
        directory = DomainOwnershipDirectory(self.store,
            identity=registry_identity, authorization=Authorization(),
            client_context=lambda: ClientContext(current_account["value"], current_account["value"]),
            account_context_resolver=lambda account: ClientContext(account, account),
            service_id_resolver=lambda account, _key, _plugin:
                {"acct-a": "service-a", "acct-b": "service-b"}.get(account),
            service_is_active=lambda account, service, plugin:
                plugin == "domain-watcher" and service_map.get((account, service)) is True,
            plugin_is_active=lambda plugin: active.get(plugin) is True,
            ownership_source_resolver=lambda _plugin: provider,
            resource_metadata_resolver=lambda **values:
                registry.resolve_active_resource_metadata(**values,
                    active_plugin=lambda plugin: active.get(plugin) is True))
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 WHERE singleton=1")
            db.commit()
        self.assertEqual([row["domain"] for row in
            directory.for_plugin("domain-watcher").list_domains(context=ClientContext("acct-a", "acct-a"))],
            ["a.example.test"])

        # A provider cannot relabel a B-owned Resource Registry entry as A.
        provider.resource_id = resource_b.id
        with self.assertRaises(DomainOwnershipError) as denied:
            directory.for_plugin("domain-watcher").list_domains(context=ClientContext("acct-a", "acct-a"))
        self.assertEqual(denied.exception.code, "domain_ownership_provider_unavailable")

        provider.resource_id = resource_a.id
        service_map[("acct-a", "service-a")] = False
        with self.assertRaises(DomainOwnershipError) as revoked_service:
            directory.for_plugin("domain-watcher").list_domains(context=ClientContext("acct-a", "acct-a"))
        self.assertEqual(revoked_service.exception.code, "service_inactive")

        service_map[("acct-a", "service-a")] = True
        active["domain-watcher"] = False
        registry.synchronize_lifecycle(active)
        with self.assertRaises(DomainOwnershipError) as revoked_provider:
            directory.for_plugin("domain-watcher").list_domains(context=ClientContext("acct-a", "acct-a"))
        self.assertEqual(revoked_provider.exception.code, "plugin_unavailable")

        # Maily's declared service key and resource type are resolved separately;
        # the provider cannot reuse a Domain Watcher resource in its view.
        active["domain-watcher"] = True
        service_map[("acct-a", "service-a")] = True
        class MailyProvider:
            def __init__(self):
                self.resource_id = maily_resource.id
            def list_domains(self, _context, *, limit):
                return ({"id": "mail-dom-a", "domain": "a.example.test", "state": "active",
                    "services": ({"plugin_id": "maily", "resource_type": "maily.domain",
                                  "resource_id": self.resource_id},)},)
        maily_provider = MailyProvider()
        maily_directory = DomainOwnershipDirectory(self.store,
            identity=registry_identity, authorization=Authorization(),
            client_context=lambda: ClientContext("acct-a", "acct-a"),
            account_context_resolver=lambda account: ClientContext(account, account),
            service_id_resolver=lambda account, key, plugin:
                "maily-service-a" if account == "acct-a" and key == "maily.email"
                and plugin == "maily" else None,
            service_is_active=lambda account, service, plugin:
                plugin == "maily" and service_map.get((account, service)) is True,
            plugin_is_active=lambda plugin: active.get(plugin) is True,
            ownership_source_resolver=lambda _plugin: maily_provider,
            resource_metadata_resolver=lambda **values:
                registry.resolve_active_resource_metadata(**values,
                    active_plugin=lambda plugin: active.get(plugin) is True))
        self.assertEqual([row["domain"] for row in
            maily_directory.for_plugin("maily").list_domains(context=ClientContext("acct-a", "acct-a"))],
            ["a.example.test"])
        maily_provider.resource_id = resource_a.id
        with self.assertRaises(DomainOwnershipError) as wrong_type:
            maily_directory.for_plugin("maily").list_domains(context=ClientContext("acct-a", "acct-a"))
        self.assertEqual(wrong_type.exception.code, "domain_ownership_provider_unavailable")

    def test_audit_event_is_core_owned_account_scoped_and_sanitized(self):
        calls = []
        sink = type("Sink", (), {"emit_plugin_event": lambda _self, **fields:
                                  calls.append(fields)})()
        identity = type("Identity", (), {"subject_id": "synthetic-admin"})()
        emit_domain_core_audit(sink, identity, "domain.ownership_association_created",
            "created", account_id="acct-a", metadata={"count": 1, "domain": "not_logged.test"})
        fields = calls[0]
        self.assertEqual(fields["event"], "domain_ownership.association_created")
        self.assertEqual(fields["source_plugin"], None)
        self.assertEqual(fields["category"], "administration")
        self.assertEqual(fields["account_ref"], hashlib.sha256(b"acct-a").hexdigest()[:24])
        self.assertEqual(json.loads(fields["metadata_json"]).get("count"), 1)
        self.assertNotIn("not_logged.test", fields["metadata_json"])
        self.assertEqual(_category(fields["event"]), "administration")
        self.assertEqual(_event_source(fields["event"], ()), ("Core", "core"))


if __name__ == "__main__":
    unittest.main()
