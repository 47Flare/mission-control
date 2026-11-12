import unittest

from core.app import _with_event_publisher_plugin_ports
from core.contracts import CORE_API_VERSION, CoreServices, PluginManifest
from core.plugin_registry import PluginManifestError, manifest_from_mapping
from core.plugins import PluginSource


class _Publisher:
    def __init__(self, allowed):
        self.allowed = allowed

    def publish(self, event_type, **kwargs):
        if event_type not in self.allowed:
            raise ValueError("event type not approved")
        return event_type, kwargs


class _Store:
    def __init__(self):
        self.calls = []

    def scoped_publisher(self, plugin_id, *, approved_event_types, account_id=None):
        self.calls.append((plugin_id, frozenset(approved_event_types), account_id))
        return _Publisher(frozenset(approved_event_types))


class CoreEventPublisherCompositionTests(unittest.TestCase):
    def setUp(self):
        self.manifest = PluginManifest(
            name="sample", version="1.0.0", entrypoint="sample:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            event_types=("sample.record.created", "sample.record.changed"))
        self.source = PluginSource(self.manifest, lambda: object(),
                                   port_keys=("sample-events",))
        self.services = CoreServices(identity=object(), authorization=object(), audit=object())
        self.store = _Store()

    def compose(self, **overrides):
        options = dict(
            services=self.services, sources=(self.source,), trusted_plugins={"sample"},
            event_store=self.store, bindings={"sample-events": "sample"},
            approved_event_types={"sample": {"sample.record.created"}})
        options.update(overrides)
        return _with_event_publisher_plugin_ports(**options)

    def test_default_composition_has_no_publisher_port(self):
        result = _with_event_publisher_plugin_ports(
            self.services, sources=(self.source,), trusted_plugins={"sample"},
            event_store=None, bindings=None, approved_event_types=None)
        self.assertEqual(dict(result.plugin_ports), {})
        self.assertEqual(self.store.calls, [])

    def test_trusted_host_approved_plugin_gets_only_scoped_publisher(self):
        result = self.compose()
        port = result.plugin_ports["sample-events"]
        self.assertEqual(self.store.calls,
                         [("sample", frozenset({"sample.record.created"}), None)])
        self.assertEqual(port.publish("sample.record.created", subject_ref="r1",
                                      idempotency_key="i1"),
                         ("sample.record.created", {
                             "subject_ref": "r1", "idempotency_key": "i1"}))
        with self.assertRaises(TypeError):
            result.plugin_ports["other"] = port
        with self.assertRaises(ValueError):
            port.publish("sample.record.changed", subject_ref="r2", idempotency_key="i2")

    def test_core_app_injects_publisher_before_plugin_registration(self):
        from core.app import create_core_app
        from core.csrf import SessionCSRF

        observed = {}

        class Probe:
            def register(self, context):
                observed["port"] = context.services.plugin_ports["sample-events"]

            def initialize(self, _context):
                pass

            def shutdown(self, _context):
                pass

        source = PluginSource(self.manifest, Probe, port_keys=("sample-events",))
        app = create_core_app(
            secret_key="synthetic-event-composition-session-key",
            services=self.services, sources=(source,), enabled_plugins={"sample"},
            trusted_plugins={"sample"}, csrf_protector=SessionCSRF(),
            event_publisher_store=self.store,
            event_publisher_bindings={"sample-events": "sample"},
            approved_plugin_event_types={"sample": {"sample.record.created"}})
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["sample"], "enabled")
        self.assertIsNotNone(observed["port"])

    def test_untrusted_plugin_cannot_receive_publisher(self):
        with self.assertRaisesRegex(ValueError, "trusted plugin"):
            self.compose(trusted_plugins=set())
        self.assertEqual(self.store.calls, [])

    def test_port_must_be_owned_by_exact_plugin(self):
        with self.assertRaisesRegex(ValueError, "owned by a trusted plugin"):
            self.compose(bindings={"other-events": "sample"})

    def test_host_allowlist_must_be_subset_of_declared_plugin_events(self):
        with self.assertRaisesRegex(ValueError, "declared and host-approved"):
            self.compose(approved_event_types={"sample": {"sample.admin.deleted"}})

    def test_allowlist_must_match_bound_plugin_set(self):
        with self.assertRaisesRegex(ValueError, "must match bound plugins"):
            self.compose(approved_event_types={"sample": {"sample.record.created"},
                                               "unused": {"unused.changed"}})

    def test_publisher_requires_all_composition_inputs(self):
        with self.assertRaisesRegex(ValueError, "requires store, bindings"):
            _with_event_publisher_plugin_ports(
                self.services, sources=(self.source,), trusted_plugins={"sample"},
                event_store=self.store, bindings=None, approved_event_types=None)

    def test_plugin_manifest_rejects_event_types_outside_its_namespace(self):
        base = {"name": "sample", "version": "1.0.0",
                "entrypoint": "sample:create_plugin", "event_types": ["other.changed"]}
        with self.assertRaises(PluginManifestError):
            manifest_from_mapping(base)


if __name__ == "__main__":
    unittest.main()
