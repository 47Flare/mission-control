"""Fail-closed tests for the proposed Core-owned handler kwarg contract.

No test fabricates a successful host lease. Until the Core implementation is
available, this module verifies that absent, mismatched and revoked contexts
are rejected before any Stalwart adapter mutation.
"""
import json
from contextlib import contextmanager
from pathlib import Path
import re
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import g
from core.contracts import ClientContext
from core.plugin_registry import PluginRegistry, manifest_from_mapping
from core.plugins import PluginSource
from maily.assistant_actions import handlers_for_services
from maily.handlers import email_manager
from maily.services.core_write_authorization import (
    WriteAuthorizationDenied, host_action_context,
)
import test_core_external_oauth as core_oauth_fixtures
import test_maily_core_operations as maily_core_fixtures


class MailyActionContextCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = maily_core_fixtures.CoreWriteTests()
        self.fixture.setUp()
        self.__dict__.update({key: value for key, value in self.fixture.__dict__.items()
                              if not key.startswith("_")})

    def tearDown(self):
        self.fixture.tearDown()

    def test_absent_context_fails_closed_before_any_provider_write(self):
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(None, "mailbox.quota", "opaque-mailbox-ref",
                                ClientContext("account-lab", "account-lab", False))
        self.assertEqual(raised.exception.code, "assistant_action_context_unavailable")
        self.provider.set_quota.assert_not_called()
        self.provider.suspend_account.assert_not_called()
        self.provider.delete_account.assert_not_called()

    def test_mismatched_metadata_fails_before_revalidation(self):
        require_current = Mock()
        lease = SimpleNamespace(
            plugin_id="maily", action_id="maily.mailbox.quota",
            action_version="1.0.0", capability="email:manage",
            scope="resource", service_key="maily.email",
            resource_type="maily.mailbox", resource_id="mailbox-ref-a",
            resource_refs=(("maily.mailbox", "mailbox-ref-a"),),
            client=ClientContext("account-a", "account-a", False),
            require_current=require_current)
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(lease, "mailbox.quota", "mailbox-ref-b",
                                lease.client)
        self.assertEqual(raised.exception.code, "assistant_action_context_denied")
        require_current.assert_not_called()
        self.provider.set_quota.assert_not_called()

    def test_host_lease_revocation_is_fail_closed(self):
        require_current = Mock(side_effect=PermissionError("revoked"))
        client = ClientContext("account-a", "account-a", False)
        lease = SimpleNamespace(
            plugin_id="maily", action_id="maily.mailbox.quota",
            action_version="1.0.0", capability="email:manage",
            scope="resource", service_key="maily.email",
            resource_type="maily.mailbox", resource_id="mailbox-ref-a",
            resource_refs=(("maily.mailbox", "mailbox-ref-a"),),
            client=client, require_current=require_current)
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(lease, "mailbox.quota", "mailbox-ref-a", client)
        self.assertEqual(raised.exception.code, "assistant_action_context_denied")
        require_current.assert_called_once_with()
        self.provider.set_quota.assert_not_called()
        self.provider.suspend_account.assert_not_called()
        self.provider.delete_account.assert_not_called()

    def test_real_core_oauth_mcp_confirmation_calls_maily_with_live_context(self):
        """Exercise Core broker -> confirmation/CSRF -> Maily -> fake JMAP."""
        core_fixture = core_oauth_fixtures.CoreExternalOAuthTests(methodName="runTest")
        core_fixture.setUp()
        try:
            manager = core_fixture.app.extensions["47flare.plugin_manager"]
            raw_manifest = json.loads((Path(__file__).parents[1] / "maily" /
                                       "plugin-manifest.json").read_text(
                                           encoding="utf-8-sig"))
            manifest = manifest_from_mapping(raw_manifest)
            source = PluginSource(manifest, loader=object(),
                                  approved_assistant_actions=(
                                      "mailbox.quota", "mailboxes.list"))
            manager.sources = {"maily": source}
            manager.states = {"maily": "enabled"}
            manager.permissions = set(manifest.permissions)
            metadata = PluginRegistry([source]).describe("maily", state="enabled")

            maily = self.fixture
            maily.context = ClientContext("account-a", "account-a", False)
            maily.resources.service_id = "service-a"
            with maily.storage.transaction() as db:
                db.execute("UPDATE maily_domain_service_links SET account_id=?,service_id=?",
                           ("account-a", "service-a"))
                db.execute("UPDATE maily_mailbox_service_links SET account_id=?,service_id=?",
                           ("account-a", "service-a"))
            maily.services.account_context = lambda _account: maily.context
            core_fixture.store.has_permission = lambda subject, account, permission, _resource=None: (
                subject == "user-1" and account == "account-a"
                and permission in {"email:manage", "email:view"})
            core_fixture.store.resource_service_id_for_key = lambda account, key, plugin: (
                "service-a" if account == "account-a" and key == "maily.email"
                and plugin == "maily" else None)
            core_fixture.store.resource_service_is_active = lambda account, service, plugin: (
                account == "account-a" and service == "service-a" and plugin == "maily")

            class SyntheticRegistry:
                def for_plugin(_self, _plugin_id, _manifest, **_kwargs):
                    class View:
                        @staticmethod
                        def get(resource_id, *, permission, context=None):
                            if (resource_id == "mailbox-resource"
                                    and permission == "email:manage"
                                    and getattr(context, "access_account_id", None) == "account-a"):
                                return SimpleNamespace(id=resource_id, type="maily.mailbox",
                                                       revision=1)
                            return None

                        @staticmethod
                        def discover(resource_type, *, permission, context=None):
                            if (resource_type == "maily.mailbox"
                                    and permission in {"email:manage", "email:view"}
                                    and getattr(context, "access_account_id", None) == "account-a"):
                                return (SimpleNamespace(id="mailbox-resource",
                                    type="maily.mailbox", revision=1),)
                            return ()
                    return View()

            core_fixture.adapter.resource_registry = SyntheticRegistry()
            calls = []
            handler_errors = []
            read_results = []
            maily_handlers = handlers_for_services(maily.services)
            maily_handler = maily_handlers["mailbox.quota"]
            maily_read_handler = maily_handlers["mailboxes.list"]
            maily.provider.read_only_inventory.return_value["accounts"][0][
                "domain"] = "meireles.47flare.com"

            def invoke_maily(parameters, *, assistant_action_context, **kwargs):
                ctx = assistant_action_context
                self.assertTrue(ctx.require_current())
                self.assertEqual(ctx.plugin_id, "maily")
                self.assertEqual(ctx.action_id, "maily.mailbox.quota")
                self.assertEqual(ctx.service_key, "maily.email")
                self.assertIn(("maily.mailbox", "mailbox-resource"), ctx.resource_refs)
                calls.append(ctx)
                g.maily_services = maily.services
                try:
                    return maily_handler(parameters=parameters,
                        assistant_action_context=assistant_action_context, **kwargs)
                except Exception as exc:
                    handler_errors.append((type(exc).__name__, str(exc)))
                    raise

            def invoke_maily_read(**kwargs):
                g.maily_services = maily.services
                try:
                    result = maily_read_handler(**kwargs)
                    read_results.append(result)
                    return result
                except Exception as exc:
                    handler_errors.append((type(exc).__name__, str(exc)))
                    raise

            action_id = "maily.mailbox.quota"
            read_action_id = "maily.mailboxes.list"
            import maily.services.core_write_authorization as maily_write_auth
            context_checks = []
            real_host_action_context = maily_write_auth.host_action_context
            def observe_host_context(*args, **kwargs):
                try:
                    result = real_host_action_context(*args, **kwargs)
                    context_checks.append("allowed")
                    return result
                except Exception as exc:
                    context_checks.append((type(exc).__name__,
                                           getattr(exc, "code", str(exc))))
                    raise
            manager.assistant_action_handlers = {
                action_id: invoke_maily, read_action_id: invoke_maily_read}
            manager.assistant_actions = {"maily." + row["id"]: row
                                         for row in metadata["assistant_actions"]}
            core_fixture.adapter.configure_action_runtime(core_fixture.root, b"m" * 32)
            broker = core_fixture.adapter.action_runtime.broker
            auth_errors = []
            authorize = broker._authorize
            scope_errors = []
            handler_scope = broker.handler_context_scope
            def observe_authorization(*args, **kwargs):
                try:
                    return authorize(*args, **kwargs)
                except Exception as exc:
                    auth_errors.append((type(exc).__name__, str(exc)))
                    raise
            broker._authorize = observe_authorization
            @contextmanager
            def observe_handler_scope(*args):
                try:
                    with handler_scope(*args) as lease:
                        yield lease
                except Exception as exc:
                    scope_errors.append((type(exc).__name__, str(exc)))
                    raise
            broker.handler_context_scope = observe_handler_scope

            verifier = "z" * 48
            client_id, code = core_fixture._authorize(
                "http://127.0.0.1/callback", core_fixture._challenge(verifier),
                account_ids=["account-a"], scope="mcp:read mcp:write")
            tokens = core_fixture._token(client_id, code, verifier)
            headers = {"Authorization": "Bearer " + tokens["access_token"]}
            with patch.object(email_manager, "adapter", return_value=maily.provider):
                read = core_fixture.client.post(
                    "/oauth/mcp/v1/actions/" + read_action_id, headers=headers,
                    json={"parameters": {"association_filter": "active"},
                          "idempotency_key": "maily-context-read-0001"})
            self.assertEqual(read.status_code, 200,
                             (read.get_json(), handler_errors, auth_errors, scope_errors,
                              read_results))
            self.assertEqual(read.json["status"], "completed")
            self.assertEqual(len(read.json["result"]["mailboxes"]), 1)
            self.assertEqual(read.json["result"]["mailboxes"][0]["mailbox_ref"],
                             "mailbox-resource")
            self.assertNotIn("maily-test@meireles.47flare.com", repr(read.json))
            proposal = core_fixture.client.post(
                "/oauth/mcp/v1/actions/" + action_id, headers=headers,
                json={"resource_id": "mailbox-resource", "parameters": {
                    "expected_address": "maily-test@meireles.47flare.com",
                    "quota_bytes": 200}, "idempotency_key": "maily-context-write-0001"})
            self.assertEqual(proposal.status_code, 202, proposal.get_json())
            operation_id = proposal.json["operation_id"]
            page = core_fixture.client.get(
                "/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(page.status_code, 200)
            csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
            approved = core_fixture.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf})
            self.assertEqual(approved.status_code, 303)

            with patch.object(email_manager, "_write_adapter",
                              return_value=maily.provider), \
                 patch.object(maily_write_auth, "host_action_context",
                              side_effect=observe_host_context):
                completed = core_fixture.client.post(
                    "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                    json={"operation_id": operation_id})
            self.assertEqual(completed.status_code, 200,
                             (completed.get_json(), handler_errors,
                              maily.services.audit.record.call_args_list,
                              core_fixture.audit.events, auth_errors, scope_errors))
            self.assertEqual(completed.json["status"], "completed")
            self.assertEqual(completed.json["result"]["state"], "confirmed",
                             (completed.get_json(), context_checks,
                              maily.services.audit.record.call_args_list))
            self.assertEqual(len(calls), 1)
            self.assertEqual(handler_errors, [])
            self.assertEqual(auth_errors, [])
            self.assertEqual(scope_errors, [])
            maily.provider.set_quota.assert_called_once_with(
                "maily-test@meireles.47flare.com", "remote-box", 200)
            with maily.storage.transaction() as db:
                journal_state = db.execute(
                    "SELECT state FROM maily_remote_operations WHERE action='quota'"
                ).fetchone()[0]
            self.assertEqual(journal_state, "confirmed")
            audit_events = [call.args[1] for call in
                            maily.services.audit.record.call_args_list]
            self.assertIn("remote_email_quota", audit_events)
            with self.assertRaises(Exception):
                calls[0].require_current()
            self.assertNotIn("maily-test@meireles.47flare.com",
                             repr(core_fixture.audit.events))
            self.assertNotIn("maily-test@meireles.47flare.com",
                             repr(maily.services.audit.record.call_args_list))
        finally:
            core_fixture.tearDown()


if __name__ == "__main__":
    unittest.main()
