from types import SimpleNamespace
import unittest

from accounting_manager.plugin import AccountingManagerPlugin


class _ActionContext:
    def __init__(self, *, events, fail_at=None, action_version="1.0.0"):
        self.plugin_id = "accounting-manager"
        self.action_id = "accounting-manager.receivables.list"
        self.action_version = action_version
        self.service_key = "accounting-manager.platform-billing"
        self.capability = "accounting:read"
        self.client = SimpleNamespace(owner_account_id="acct-a",
            access_account_id="acct-a", delegated=False)
        self.resource_type = "financial-ledger"
        self.resource_id = "res_synthetic-ledger"
        self.events = events
        self.fail_at = fail_at
        self.calls = 0

    def require_current(self):
        self.calls += 1
        self.events.append("require_current")
        if self.calls == self.fail_at:
            raise PermissionError("synthetic revocation")


class _AccountingStore:
    def __init__(self, events, service_id):
        self.events = events
        self.service_id = service_id

    def ledger_binding(self, scope):
        self.events.append("ledger_binding")
        return {"state": "active", "resource_id": "res_synthetic-ledger",
                "service_key": "accounting-manager.platform-billing",
                "service_id": self.service_id}


class _AccountingDatabase:
    def __init__(self, events, service_id):
        self.events = events
        self.store = _AccountingStore(events, service_id)

    def list_parties(self, scope, *, kind):
        self.events.append("list_parties")
        return []

    def outstanding(self, scope, *, as_of):
        self.events.append("outstanding")
        return []


class _Resources:
    def __init__(self, events, service_id):
        self.events = events
        self.service_id = service_id

    def resolve_service_id(self, service_key, *, permission, context):
        self.events.append("resolve_service_id")
        if (service_key == "accounting-manager.platform-billing"
                and context.access_account_id == "acct-a"):
            return self.service_id
        return None

    def get(self, resource_id, *, permission, context):
        self.events.append("resource_get")
        if resource_id != "res_synthetic-ledger" or context.access_account_id != "acct-a":
            return None
        return SimpleNamespace(id=resource_id, account_id="acct-a",
            provider_id="accounting-manager", service_id=self.service_id,
            type="financial-ledger", status="active",
            metadata={"ledger_scope": "platform_customer"})


class AssistantActionContextContractTests(unittest.TestCase):
    def _plugin(self, events, service_id="svc-acct-a-platform-billing"):
        plugin = AccountingManagerPlugin()
        plugin._database = _AccountingDatabase(events, service_id)
        plugin._context = SimpleNamespace(services=SimpleNamespace(
            resources=_Resources(events, service_id),
            plugin_ports={"core.service_entitlements": SimpleNamespace(
                limits_for_service=lambda *args, **kwargs: {})},
            audit=SimpleNamespace(emit=lambda *args, **kwargs: events.append("audit"))))
        return plugin

    def test_handler_requires_call_scoped_context_and_revalidates_each_read(self):
        events = []
        context = _ActionContext(events=events)
        plugin = self._plugin(events)
        identity = SimpleNamespace(authenticated=True, role="client",
            account_id="acct-a", subject_id="synthetic-actor")
        result = plugin._assistant_list_receivables(parameters={"status": "all", "limit": 10},
            principal=SimpleNamespace(identity=identity, client=None),
            resource_id="res_synthetic-ledger", assistant_action_context=context)
        self.assertEqual(result["items"], [])
        for operation in ("resolve_service_id", "resource_get", "ledger_binding",
                          "list_parties", "outstanding"):
            index = events.index(operation)
            self.assertEqual(events[index - 1], "require_current")

    def test_revocation_before_second_read_stops_that_read(self):
        events = []
        context = _ActionContext(events=events, fail_at=5)
        plugin = self._plugin(events)
        identity = SimpleNamespace(authenticated=True, role="client",
            account_id="acct-a", subject_id="synthetic-actor")
        with self.assertRaisesRegex(PermissionError, "synthetic revocation"):
            plugin._assistant_list_receivables(parameters={"status": "all", "limit": 10},
                principal=SimpleNamespace(identity=identity, client=None),
                resource_id="res_synthetic-ledger", assistant_action_context=context)
        self.assertIn("resource_get", events)
        self.assertNotIn("ledger_binding", events)

    def test_wrong_version_and_missing_context_fail_closed(self):
        events = []
        context = _ActionContext(events=events, action_version="9.9.9")
        plugin = self._plugin(events)
        principal = SimpleNamespace(identity=SimpleNamespace(authenticated=True,
            role="client", account_id="acct-a", subject_id="synthetic-actor"), client=None)
        with self.assertRaises(PermissionError):
            plugin._assistant_list_receivables(parameters={"status": "all", "limit": 10},
                principal=principal, resource_id="res_synthetic-ledger",
                assistant_action_context=context)
        with self.assertRaises(PermissionError):
            plugin._assistant_list_receivables(parameters={"status": "all", "limit": 10},
                principal=principal, resource_id="res_synthetic-ledger")
        self.assertNotIn("list_parties", events)


if __name__ == "__main__":
    unittest.main()
