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
from core.contracts import ClientContext
from core.audit_center import _category, _event_source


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

    def test_domain_directory_switches_to_host_provider_after_cutover(self):
        self.associate("acct-a", "provider-only.example.test")
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 "
                       "WHERE singleton=1")
            db.commit()
        observed = []
        class Provider:
            def list_domains(self, context, *, limit):
                observed.append((context, limit))
                return ({"id": "dom-provider-a", "domain": "provider-a.example.test",
                    "state": "active", "verification_method": "dns_txt", "verified_at": None,
                    "services": (
                        {"plugin_id": "domain-watcher", "resource_type": "domain",
                         "resource_id": "res-a"},
                        {"plugin_id": "maily", "resource_type": "maily.domain",
                         "resource_id": "res-mail-a"})},)
        context = ClientContext("acct-a", "acct-a")
        identity = type("Identity", (), {"subject_id": "client-a", "account_id": "acct-a",
            "role": "client", "authenticated": True})()
        authorization = type("Authorization", (), {"authorize": lambda _self, _request:
            type("Decision", (), {"allowed": True})()})()
        directory = DomainOwnershipDirectory(self.store,
            identity=type("IdentityService", (), {"current_identity": lambda _self: identity})(),
            authorization=authorization, client_context=lambda: context,
            account_context_resolver=lambda _account: context,
            service_id_resolver=lambda *_args: "service-a",
            service_is_active=lambda *_args: True,
            plugin_is_active=lambda _plugin: True,
            ownership_source_resolver=lambda _plugin: Provider())
        rows = directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual([row["domain"] for row in rows], ["provider-a.example.test"])
        self.assertEqual(rows[0]["services"], ({"plugin_id": "domain-watcher",
            "resource_type": "domain", "resource_id": "res-a"},))
        self.assertEqual(observed[0][0].account_id, "acct-a")
        self.assertTrue(observed[0][0].authorization_checked)

    def test_domain_directory_fails_closed_when_domainer_provider_is_unavailable(self):
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1 "
                       "WHERE singleton=1")
            db.commit()
        identity = type("Identity", (), {"subject_id": "client-a", "account_id": "acct-a",
            "role": "client", "authenticated": True})()
        context = ClientContext("acct-a", "acct-a")
        authorization = type("Authorization", (), {"authorize": lambda _self, _request:
            type("Decision", (), {"allowed": True})()})()
        directory = DomainOwnershipDirectory(self.store,
            identity=type("IdentityService", (), {"current_identity": lambda _self: identity})(),
            authorization=authorization, client_context=lambda: context,
            account_context_resolver=lambda _account: context,
            service_id_resolver=lambda *_args: "service-a",
            service_is_active=lambda *_args: True,
            plugin_is_active=lambda _plugin: True,
            ownership_source_resolver=lambda _plugin: None)
        with self.assertRaises(DomainOwnershipError) as unavailable:
            directory.for_plugin("domain-watcher").list_domains(context=context)
        self.assertEqual(unavailable.exception.code, "domain_ownership_provider_unavailable")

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
