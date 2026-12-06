import json
import sqlite3
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from maily import assistant_actions as actions


class SyntheticStorage:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE maily_domain_service_links(
                domain TEXT, account_id TEXT, service_id TEXT, resource_id TEXT,
                state TEXT, registry_state TEXT, created_at TEXT);
            CREATE TABLE maily_mailbox_service_links(
                domain TEXT, account_id TEXT, service_id TEXT, remote_id TEXT,
                address TEXT, resource_id TEXT, state TEXT, registry_state TEXT,
                created_at TEXT);
        """)
        self.db.executemany("INSERT INTO maily_domain_service_links VALUES(?,?,?,?,?,?,?)", [
            ("a.example.test", "account-a", "service-a", "domain-resource-a", "active", "active", "1"),
            ("b.example.test", "account-b", "service-b", "domain-resource-b", "active", "active", "1"),
        ])
        self.db.executemany("INSERT INTO maily_mailbox_service_links VALUES(?,?,?,?,?,?,?,?,?)", [
            ("a.example.test", "account-a", "service-a", "remote-a", "box@a.example.test",
             "mailbox-resource-a", "active", "active", "1"),
            ("b.example.test", "account-b", "service-b", "remote-b", "box@b.example.test",
             "mailbox-resource-b", "active", "active", "1"),
        ])

    @contextmanager
    def transaction(self):
        yield self.db


class SyntheticRegistry:
    def own_services(self, *, permission, context):
        if permission != "email:view":
            return []
        account = context.access_account_id
        return [{"id": "service-" + account[-1], "service_key": "maily.email"}]


class SyntheticCore:
    def __init__(self):
        self.plugin_storage = SyntheticStorage()
        self.resource_context = SyntheticRegistry()


class MailyAssistantReadTests(unittest.TestCase):
    def setUp(self):
        self.core = SyntheticCore()
        self.client_a = SimpleNamespace(access_account_id="account-a", owner_account_id="account-a")
        self.client_b = SimpleNamespace(access_account_id="account-b", owner_account_id="account-b")
        self.inventory = {
            "domains": [
                {"id": "domain-a", "name": "a.example.test", "enable": True},
                {"id": "domain-b", "name": "b.example.test", "enable": False},
            ],
            "accounts": [
                {"id": "remote-a", "name": "box@a.example.test", "domain": "a.example.test",
                 "quota": 1024, "usedQuota": 0, "suspension_state": "active"},
                {"id": "remote-b", "name": "box@b.example.test", "domain": "b.example.test",
                 "quota": 2048, "usedQuota": 128, "suspension_state": "suspended"},
            ],
        }
        self.patchers = [
            patch.object(actions, "core", self.core),
            patch("maily.handlers.email_manager.inventory", return_value=self.inventory),
            patch("maily.handlers.email_manager.adapter", return_value=object()),
        ]
        for item in self.patchers:
            item.start()
            self.addCleanup(item.stop)

    def test_domain_and_mailbox_lists_are_account_isolated(self):
        parameters = {"association_filter": "active"}
        domain_result = actions.list_domains(parameters=parameters, principal=None,
            client=self.client_a, resource_id=None, idempotency_key="synthetic-key-0001")
        mailbox_result = actions.list_mailboxes(parameters=parameters, principal=None,
            client=self.client_a, resource_id=None, idempotency_key="synthetic-key-0002")
        self.assertEqual(domain_result["domains"], [{
            "domain": "a.example.test", "state": "active", "mailbox_count": 1,
        }])
        self.assertEqual(mailbox_result["mailboxes"], [{
            "mailbox_ref": "mailbox-resource-a", "domain": "a.example.test",
            "state": "active", "used_bytes": 0, "quota_bytes": 1024,
        }])
        self.assertNotIn("box@a.example.test", repr(mailbox_result))

    def test_mailbox_list_manifest_matches_privacy_safe_handler_output(self):
        manifest_path = Path(__file__).parents[1] / "maily" / "plugin-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        declaration = next(item for item in manifest["assistant_actions"]
                           if item["id"] == "mailboxes.list")
        item_schema = declaration["result_schema"]["properties"]["mailboxes"][
            "items"]["properties"]
        self.assertEqual(set(item_schema), {
            "mailbox_ref", "domain", "state", "used_bytes", "quota_bytes"})
        self.assertIn("mailbox_ref", declaration["result_schema"]["properties"][
            "mailboxes"]["items"]["required"])
        self.assertNotIn("address", item_schema)

    def test_second_account_sees_only_its_own_synthetic_resources(self):
        result = actions.list_mailboxes(parameters={"association_filter": "active"},
            principal=None, client=self.client_b, resource_id=None,
            idempotency_key="synthetic-key-0003")
        self.assertEqual([row["mailbox_ref"] for row in result["mailboxes"]],
                         ["mailbox-resource-b"])
        self.assertNotIn("box@b.example.test", repr(result))

    def test_revocation_during_remote_read_fails_closed(self):
        def revoke_before_response(_provider):
            self.core.plugin_storage.db.execute(
                "UPDATE maily_mailbox_service_links SET state='revoked' "
                "WHERE account_id='account-a'")
            return self.inventory
        with patch("maily.handlers.email_manager.inventory", side_effect=revoke_before_response):
            with self.assertRaises(actions.AssistantActionRefused) as refused:
                actions.list_mailboxes(parameters={"association_filter": "active"},
                    principal=None, client=self.client_a, resource_id=None,
                    idempotency_key="synthetic-key-0006")
        self.assertEqual(refused.exception.reason_code, "email_service_unavailable")

    def test_domain_diagnostics_require_matching_owned_registry_reference(self):
        with patch("maily.handlers.email_manager.safe_dns_snapshot",
                   return_value=([{"type": "ZONE"}], "available")), \
             patch("maily.handlers.email_manager.safe_dkim_snapshot",
                   return_value=([], "available")), \
             patch("maily.handlers.email_manager.safe_dns_diagnostics",
                   return_value=([{"code": "record_missing"}], "available")):
            result = actions.read_domain_diagnostics(
                parameters={"expected_domain": "a.example.test"}, principal=None,
                client=self.client_a, resource_id="domain-resource-a",
                idempotency_key="synthetic-key-0004")
        self.assertEqual(result["dns_record_count"], 1)
        self.assertEqual(result["dkim_signature_count"], 0)
        self.assertEqual(result["diagnostic_codes"], ["record_missing"])
        with self.assertRaises(actions.AssistantActionRefused) as refused:
            actions.read_domain_diagnostics(
                parameters={"expected_domain": "b.example.test"}, principal=None,
                client=self.client_a, resource_id="domain-resource-b",
                idempotency_key="synthetic-key-0005")
        self.assertEqual(refused.exception.reason_code, "domain_not_associated")

    def test_manifest_actions_match_handlers_and_writes_are_explicit_candidates(self):
        manifest_path = Path(__file__).parents[1] / "maily" / "plugin-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        self.assertEqual({row["id"] for row in manifest["assistant_actions"]},
                         set(actions.handlers_for_services(object())))
        writes = {row["id"]: row for row in manifest["assistant_actions"]
                  if row["effect"] == "write"}
        self.assertEqual(set(writes), {
            "mailbox.quota", "mailbox.suspend", "mailbox.reactivate",
            "mailbox.alias.create", "mailbox.alias.delete", "mailbox.delete",
        })
        self.assertTrue(all(row["confirmation_required"] for row in writes.values()))
        self.assertEqual(writes["mailbox.delete"]["risk"], "critical")
        self.assertFalse(any(row["id"] in {
            "mailbox.create", "mailbox.password", "domain.create", "domain.delete"
        } for row in manifest["assistant_actions"]))
        for declaration in manifest["assistant_actions"]:
            self.assertEqual(declaration["service"], "maily.email")
            self.assertIn(declaration["scope"], {"account", "resource"})
            if declaration["effect"] == "read":
                self.assertEqual(declaration["capability"], "email:view")
                self.assertEqual(declaration["operation"], "read")
                self.assertFalse(declaration["confirmation_required"])
            else:
                self.assertEqual(declaration["capability"], "email:manage")
                self.assertEqual(declaration["scope"], "resource")
                self.assertEqual(declaration["resource_type"], "maily.mailbox")
                self.assertIn(declaration["operation"], {"create", "update", "delete"})
            if declaration["scope"] == "resource":
                self.assertIn(declaration["resource_type"], {"maily.domain", "maily.mailbox"})

    def test_candidate_write_refuses_without_broker_context(self):
        principal = SimpleNamespace(identity=SimpleNamespace(
            subject_id="synthetic-superadmin", role="superadmin", authenticated=True))
        with patch("maily.handlers.email_manager._write_adapter") as write_adapter:
            with self.assertRaises(actions.AssistantActionRefused) as refused:
                actions.mailbox_quota(parameters={
                    "expected_address": "box@example.test", "quota_bytes": 1024,
                }, principal=principal, client=self.client_a,
                   resource_id="mailbox-resource-a", idempotency_key="synthetic-key-0099")
        self.assertEqual(refused.exception.reason_code, "authorization_denied")
        write_adapter.assert_not_called()

    def test_candidate_write_parameters_are_limited_to_lab_alias_and_quota_range(self):
        with self.assertRaises(actions.AssistantActionRefused) as refused_alias:
            actions._validate_write_parameters("mailbox.alias.create", {
                "expected_address": "mailbox@customer.example",
                "alias": "alias@other.example",
            })
        self.assertEqual(refused_alias.exception.reason_code, "alias_invalid")
        with self.assertRaises(actions.AssistantActionRefused) as refused_quota:
            actions._validate_write_parameters("mailbox.quota", {
                "expected_address": "mailbox@customer.example",
                "quota_bytes": 10 * 1024**3 + 1,
            })
        self.assertEqual(refused_quota.exception.reason_code, "quota_invalid")
        self.assertEqual(actions._validate_write_parameters("mailbox.alias.create", {
            "expected_address": "mailbox@customer.example",
            "alias": "alias@customer.example",
        }), ("mailbox@customer.example", "alias@customer.example"))


if __name__ == "__main__":
    unittest.main()
