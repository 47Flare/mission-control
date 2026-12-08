"""One host composition test for the exact plugin sources pinned in CI.

Accounting uses its exact pinned handlers; other plugins still use inert
probes until their adapters are qualified in this composition. Business
execution remains covered by the separate vertical suites.
"""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import unittest

from flask import Flask

from core.contracts import CoreServices
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginManager, PluginSource


_MANIFESTS = {
    "servers-manager": "servers_manager/manifest.json",
    "sql-manager": "flare_sql_manager/manifest.json",
    "domain-watcher": "domain_watcher/manifest.json",
    "ticker": "ticker_gateway/manifest.json",
    "maily": "maily/plugin-manifest.json",
    "ssl-manager": "plugins/ssl_manager/ssl_manager/manifest.json",
    "backuper": "plugins/backup_manager/manifest.json",
    "sftp-manager": "sftp_manager/manifest.json",
    "vhost-manager": "vhost_manager/manifest.json",
    "accounting-manager": "plugins/accounting_manager/manifest.json",
}
_EXPECTED_VERSIONS = {
    "servers-manager": "1.5.17",
    "sql-manager": "0.7.27",
    "domain-watcher": "0.2.8",
    "ticker": "1.4.9",
    "maily": "1.8.3",
    "ssl-manager": "0.1.0",
    "backup-manager": "1.4.0",
    "sftp-manager": "0.3.6",
    "vhost-manager": "0.1.0",
    "accounting-manager": "0.1.15",
}
_EXPECTED_ACTION_COUNT = 52


class _Identity:
    pass


class _Authorization:
    pass


class _Audit:
    def emit(self, *_args, **_kwargs):
        return None


class _ProbePlugin:
    def __init__(self, action_ids):
        self.action_ids = tuple(action_ids)

    def register(self, context):
        for action_id in self.action_ids:
            if not context.register_assistant_action(action_id, lambda **_kwargs: None):
                raise AssertionError("exact host approval was not registered")

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class CandidatePluginCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root_text = os.environ.get("MCP_CANDIDATE_ROOT")
        if not root_text:
            raise unittest.SkipTest("MCP_CANDIDATE_ROOT is not configured")
        root = Path(root_text).resolve(strict=True)
        sources = []
        cls.versions = {}
        cls.real_action_ids = set()
        declared = []
        for candidate, relative_manifest in _MANIFESTS.items():
            path = root / candidate / relative_manifest
            data = json.loads(path.read_text(encoding="utf-8"))
            manifest = manifest_from_mapping(data)
            if not manifest.assistant_actions:
                raise AssertionError(f"pinned manifest has no actions: {candidate}")
            action_ids = tuple(item["id"] for item in manifest.assistant_actions)
            if len(action_ids) != len(set(action_ids)):
                raise AssertionError(f"duplicate local action ID: {candidate}")
            declared.extend(f"{manifest.name}.{item}" for item in action_ids)
            if candidate == "accounting-manager":
                sys.path.insert(0, str(root / candidate / "plugins"))
                from accounting_manager.plugin import AccountingManagerPlugin
                source_manifest = manifest
                loader = AccountingManagerPlugin
                cls.real_action_ids.update(
                    f"{manifest.name}.{action_id}" for action_id in action_ids)
            else:
                probe_manifest = replace(
                    manifest, dependencies=(), navigation=(),
                    notification_events=(), periodic_tasks=(), integration_contract=False)
                source_manifest = probe_manifest
                loader = lambda ids=action_ids: _ProbePlugin(ids)
            sources.append(PluginSource(
                manifest=source_manifest,
                loader=loader,
                initialize_on_startup=False,
                approved_assistant_actions=action_ids,
            ))
            cls.versions[manifest.name] = manifest.version
        if len(declared) != len(set(declared)):
            collisions = sorted({item for item in declared if declared.count(item) > 1})
            raise AssertionError(f"fully-qualified Action ID collision: {collisions}")
        cls.sources = tuple(sources)
        cls.declared_action_ids = tuple(declared)
        if cls.versions != _EXPECTED_VERSIONS:
            raise AssertionError("pinned plugin version set does not match expected composition")
        if len(cls.declared_action_ids) != _EXPECTED_ACTION_COUNT:
            raise AssertionError("pinned action declaration count does not match expected composition")

    @staticmethod
    def _manager(sources):
        app = Flask("candidate-plugin-composition")
        services = CoreServices(
            identity=_Identity(), authorization=_Authorization(), audit=_Audit())
        manager = PluginManager(
            app, services, trusted_plugins=tuple(source.manifest.name for source in sources),
            csrf_protector=object())
        manager.discover(sources)
        return manager

    def test_all_pinned_candidates_compose_without_action_collisions(self):
        manager = self._manager(self.sources)
        enabled = tuple(source.manifest.name for source in self.sources)
        states = manager.activate(enabled)
        self.assertEqual(set(states.values()), {"enabled"})
        self.assertEqual(set(manager.assistant_actions), set(self.declared_action_ids))
        self.assertEqual(set(manager.assistant_action_handlers), set(self.declared_action_ids))
        self.assertEqual(len(manager.assistant_actions), _EXPECTED_ACTION_COUNT)
        self.assertEqual(len(manager.assistant_action_handlers), _EXPECTED_ACTION_COUNT)
        self.assertTrue(all(callable(handler)
                            for handler in manager.assistant_action_handlers.values()))
        real_handlers = {
            action_id for action_id in self.real_action_ids
            if getattr(manager.assistant_action_handlers[action_id], "__self__", None)
            is not None
        }
        self.assertEqual(real_handlers, self.real_action_ids)
        self.assertTrue(all(
            manager.assistant_action_handlers[action_id].__self__.__class__.__name__
            == "AccountingManagerPlugin" for action_id in self.real_action_ids))
        # Report real Accounting handlers separately from inert probes.
        print("composition_counts " + json.dumps({
            "plugins": len(enabled),
            "actions_declared": len(self.declared_action_ids),
            "actions_probe_handlers_registered": (
                len(manager.assistant_action_handlers) - len(self.real_action_ids)),
            "actions_probe_discoverable": len(manager.assistant_actions),
            "actions_effective_business_handlers": len(self.real_action_ids),
            "actions_executable_in_host": 0,
            "versions": self.versions,
        }, sort_keys=True))

    def test_each_plugin_can_be_disabled_without_hiding_others(self):
        for disabled in self.sources:
            with self.subTest(plugin=disabled.manifest.name):
                sources = self.sources
                manager = self._manager(sources)
                enabled = tuple(source.manifest.name for source in sources
                                if source.manifest.name != disabled.manifest.name)
                states = manager.activate(enabled)
                self.assertEqual(states[disabled.manifest.name], "disabled")
                self.assertFalse(any(
                    action_id.startswith(disabled.manifest.name + ".")
                    for action_id in manager.assistant_actions))
                self.assertGreater(len(manager.assistant_actions), 0)


if __name__ == "__main__":
    unittest.main()
