from __future__ import annotations

import time
import concurrent.futures
import threading
import unittest
from unittest.mock import patch

from core.assistant_action_runtime import AssistantActionRuntime
from core.assistant_actions import (AssistantActionError, AssistantActionBroker,
                                    ConfirmationTicket, parse_assistant_action)
from core.assistant_action_store import (ActionClaim, ActionOutcomeUncertain,
                                         ActionReceipt)
from core.contracts import AuthorizationDecision, ClientContext, Identity


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class Authorization:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def authorize(self, _request):
        return AuthorizationDecision(self.allowed)


class Confirmation:
    def issue(self, _binding, *, ttl_seconds, payload=None):
        return ConfirmationTicket(None, time.time() + ttl_seconds, "a" * 32)


def action(*, effect="read", confirmation=False):
    return parse_assistant_action({
        "id": "fixture.lookup", "name": {"pt": "Consultar", "en": "Lookup"},
        "description": {"pt": "Consulta fixture", "en": "Looks up fixture"},
        "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "minLength": 1, "maxLength": 80}},
            "required": ["query"], "additionalProperties": False},
        "capability": "fixture:view", "scope": "account", "resource_type": None,
        "risk": "low", "effect": effect, "confirmation_required": confirmation,
    }, plugin_id="fixture", plugin_permissions=("fixture:view",))


class AssistantActionRuntimeTests(unittest.TestCase):
    def make_broker(self, *, effect="read", confirmation=False, allowed=True):
        selected = action(effect=effect, confirmation=confirmation)
        audit = Audit()
        broker = AssistantActionBroker(
            actions={selected.id: selected},
            handlers={selected.id: lambda **_kwargs: {"matches": ["synthetic"]}},
            plugin_states={"fixture": "enabled"},
            identity=lambda: Identity("synthetic-actor", "synthetic-account", "client"),
            client_context=lambda: ClientContext("synthetic-account", "synthetic-account"),
            authorization=Authorization(allowed), audit=audit,
            confirmation_store=Confirmation() if confirmation else None,
            availability_check=lambda _action, _context: True,
            audit_reference=lambda value: "synthetic-ref-" + value,
        )
        return broker, audit

    def test_catalog_and_read_execution_use_normalized_correlated_results(self):
        broker, audit = self.make_broker()
        runtime = AssistantActionRuntime(broker)
        catalog = runtime.list_actions()
        result = runtime.call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00001",
        })
        self.assertEqual(catalog["status"], "ok")
        self.assertEqual([item["id"] for item in catalog["actions"]],
                         ["fixture.fixture.lookup"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"], {"matches": ["synthetic"]})
        self.assertRegex(catalog["correlation_id"], r"^[0-9a-f]{32}$")
        self.assertRegex(result["correlation_id"], r"^[0-9a-f]{32}$")
        execution = [fields for event, fields in audit.events
                     if event == "assistant_action_executed"]
        self.assertEqual(len(execution), 1)
        self.assertEqual(execution[0]["correlation_id"], result["correlation_id"])

    def test_write_action_returns_confirmation_operation_without_dispatch(self):
        broker, _audit = self.make_broker(effect="write", confirmation=True)
        called = []
        broker.handlers["fixture.fixture.lookup"] = lambda **kwargs: called.append(kwargs)
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00002",
        })
        self.assertEqual(result["status"], "awaiting_confirmation")
        self.assertEqual(result["operation_id"], "a" * 32)
        self.assertEqual(called, [])

    def test_completed_confirmation_replay_returns_receipt_without_new_ticket(self):
        broker, audit = self.make_broker(effect="write", confirmation=True)

        class CompletedReceiptStore:
            def receipt(self, _binding):
                return ActionReceipt("a" * 32, "completed", "d" * 64)

            def issue(self, *_args, **_kwargs):
                raise AssertionError("completed idempotency key must not issue a ticket")

        broker.confirmation_store = CompletedReceiptStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_replay_0001",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "d" * 64)
        self.assertEqual([event for event, _fields in audit.events],
                         ["assistant_action_catalog_discovered",
                          "assistant_action_replayed"])

    def test_completion_between_receipt_lookup_and_issue_is_still_idempotent(self):
        broker, audit = self.make_broker(effect="write", confirmation=True)
        calls = []
        broker.handlers["fixture.fixture.lookup"] = lambda **kwargs: calls.append(kwargs)

        class InterleavedCompletionStore:
            def receipt(self, _binding):
                # Another request completes after this miss and before issue().
                return None

            def issue(self, *_args, **_kwargs):
                return ConfirmationTicket(None, time.time(), "a" * 32,
                                          replayed=True, result_digest="e" * 64)

        broker.confirmation_store = InterleavedCompletionStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_interleaved_replay_01",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "e" * 64)
        self.assertEqual(calls, [])
        self.assertEqual([event for event, _fields in audit.events],
                         ["assistant_action_catalog_discovered",
                          "assistant_action_replayed"])

    def test_completed_nonconfirmation_retry_is_marked_replayed(self):
        broker, _audit = self.make_broker()

        class CompletedClaimStore:
            def claim(self, *_args, **_kwargs):
                return ActionClaim("b" * 32, replayed=True, state="completed",
                                   result_digest="c" * 64)

        broker.confirmation_store = CompletedClaimStore()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_nonconfirm_replay_1",
        })

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["replayed"])
        self.assertEqual(result["result_digest"], "c" * 64)

    def test_denial_unknown_tool_and_bad_request_are_sanitized(self):
        denied, _audit = self.make_broker(allowed=False)
        runtime = AssistantActionRuntime(denied)
        result = runtime.call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00003",
        })
        unknown = runtime.call_action("fixture.unlisted", {})
        invalid = runtime.call_action("fixture.fixture.lookup", {"unexpected": "value"})
        self.assertEqual(result["status"], "denied")
        self.assertEqual(result["reason_code"], "action_unavailable")
        self.assertEqual(unknown["reason_code"], "action_unavailable")
        self.assertEqual(invalid["reason_code"], "request_shape_invalid")
        self.assertNotIn("synthetic-account", repr(result | unknown | invalid))

    def test_write_only_value_is_absent_from_handler_errors_and_audit(self):
        broker, audit = self.make_broker()
        selected = broker.actions["fixture.fixture.lookup"]
        selected.parameters["properties"]["operator_note"] = {
            "type": "string", "minLength": 1, "maxLength": 80, "writeOnly": True}
        marker = "SYNTH_WRITEONLY_ERROR_4ad1"
        broker.handlers[selected.id] = lambda **_kwargs: (_ for _ in ()).throw(
            RuntimeError(marker))
        result = AssistantActionRuntime(broker).call_action(selected.id, {
            "parameters": {"query": "synthetic", "operator_note": marker},
            "idempotency_key": "runtime_writeonly_error_0001",
        })
        self.assertEqual(result["status"], "failed")
        self.assertNotIn(marker, repr(result))
        self.assertNotIn(marker, repr(audit.events))

    def test_model_cannot_select_or_override_account_context(self):
        broker, _audit = self.make_broker()
        result = AssistantActionRuntime(broker).call_action("fixture.fixture.lookup", {
            "parameters": {"query": "synthetic"},
            "idempotency_key": "runtime_request_key_00004",
            "target_account_id": "synthetic-account-b",
        })
        self.assertEqual(result["status"], "invalid_request")
        self.assertEqual(result["reason_code"], "request_shape_invalid")
        self.assertNotIn("synthetic-account-b", repr(result))

    def test_execution_lease_transition_is_audited_once_across_retries(self):
        broker, audit = self.make_broker()

        class StaleExecution:
            transitioned = True

            def claim(self, *_args, **_kwargs):
                changed = self.transitioned
                self.transitioned = False
                raise ActionOutcomeUncertain("uncertain", transitioned=changed)

        broker.confirmation_store = StaleExecution()
        for _ in range(2):
            with self.assertRaises(AssistantActionError):
                broker.invoke("fixture.fixture.lookup", {"query": "synthetic"},
                    idempotency_key="runtime_stale_lease_key_01")
        transitions = [event for event, _fields in audit.events
                       if event == "assistant_action_outcome_uncertain"]
        self.assertEqual(len(transitions), 1)

    def test_running_handler_renews_execution_lease(self):
        broker, _audit = self.make_broker()
        started, release, renewed = threading.Event(), threading.Event(), threading.Event()

        class LeasedStore:
            def claim(self, *_args, **_kwargs):
                return ActionClaim("a" * 32)

            def renew_execution_lease(self, operation_id):
                if operation_id == "a" * 32:
                    renewed.set()
                    return True
                return False

            def digest_result(self, _result):
                return "d" * 64

            def finish(self, *_args, **_kwargs):
                return None

        def handler(**_kwargs):
            started.set()
            if not release.wait(5):
                raise TimeoutError("test did not release action handler")
            return {"matches": ["synthetic"]}

        broker.confirmation_store = LeasedStore()
        broker.handlers["fixture.fixture.lookup"] = handler
        with patch("core.assistant_action_store.EXECUTION_LEASE_SECONDS", 3):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(broker.invoke, "fixture.fixture.lookup",
                    {"query": "synthetic"}, idempotency_key="runtime_lease_heartbeat_01")
                self.assertTrue(started.wait(1))
                self.assertTrue(renewed.wait(2))
                release.set()
                self.assertEqual(future.result(timeout=2), {"matches": ["synthetic"]})


if __name__ == "__main__":
    unittest.main()
