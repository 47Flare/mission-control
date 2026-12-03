from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock
try:
    import pwd
except ImportError:
    pwd = None

from core.standalone import (
    StandaloneConfigurationError, _load_plugin_catalog,
    _resource_authorization_policies_for_specs,
)
from core.assistant_action_policy_config import (
    EXPECTED_ACTIONS, POLICIES, PolicyConfigError, _read_config, apply_config,
    fcntl, host_config_owner_ids, prepare_candidate, rollback_config, sha256,
)


def plugin_entry(name: str) -> dict:
    return {
        "name": name,
        "distribution_name": f"47flare-{name}",
        "entry_point_name": name,
        "entry_point_value": f"{name.replace('-', '_')}:create_plugin",
        "module_name": name.replace("-", "_"),
        "manifest_path": f"{name.replace('-', '_')}/manifest.json",
        "port_keys": ["core.resource_authorization"],
        "initialize_on_startup": True,
        "resource_read_types": ["synthetic-resource"],
    }


class AssistantActionPolicyConfigTests(unittest.TestCase):
    def setUp(self):
        self.original = {
            "format": 1,
            "plugins": [plugin_entry(name) for name in (
                "servers-manager", "sql-manager", "domain-watcher", "unrelated-plugin")],
        }
        self.raw = (json.dumps(self.original, ensure_ascii=False, indent=2) + "\n").encode()

    def _portable_writer_patches(self):
        self._atomic_replace_calls = []
        self._private_file_owner_calls = []

        def write_new(path, data, *, uid, gid):
            self._private_file_owner_calls.append((uid, gid))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(0o600)

        def atomic_replace(path, data, mode, uid, gid):
            self._atomic_replace_calls.append((mode, uid, gid))
            temporary = path.with_name(path.name + ".test-tmp")
            temporary.write_bytes(data)
            temporary.chmod(mode)
            temporary.replace(path)

        def append_audit(path, record, *, uid, gid):
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("ab") as stream:
                stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
            path.chmod(0o600)

        def read_config(path, *, expected_owner_uid=None, expected_owner_gid=None):
            return path.read_bytes(), SimpleNamespace(
                st_uid=0 if expected_owner_uid is None else expected_owner_uid,
                st_gid=0 if expected_owner_gid is None else expected_owner_gid,
                                                      st_mode=0o100600)

        def ensure_directory(path):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)

        return (
            mock.patch("core.assistant_action_policy_config._existing_lock",
                       side_effect=lambda *args, **kwargs: contextlib.nullcontext()),
            mock.patch("core.assistant_action_policy_config._write_new_private_file",
                       side_effect=write_new),
            mock.patch("core.assistant_action_policy_config._atomic_replace",
                       side_effect=atomic_replace),
            mock.patch("core.assistant_action_policy_config._append_audit",
                       side_effect=append_audit),
            mock.patch("core.assistant_action_policy_config._read_config",
                       side_effect=read_config),
            mock.patch("core.assistant_action_policy_config._ensure_private_directory",
                       side_effect=ensure_directory),
            mock.patch("core.assistant_action_policy_config._fsync_directory"),
        )

    def test_prepares_only_the_four_exact_privileged_action_tuples(self):
        encoded, action_ids = prepare_candidate(self.raw)
        candidate = json.loads(encoded)
        self.assertEqual(set(action_ids), EXPECTED_ACTIONS)
        entries = {item["name"]: item for item in candidate["plugins"]}
        self.assertEqual(entries["unrelated-plugin"],
                         next(item for item in self.original["plugins"]
                              if item["name"] == "unrelated-plugin"))
        self.assertEqual(entries["unrelated-plugin"]["resource_read_types"],
                         ["synthetic-resource"])
        self.assertTrue(entries["servers-manager"]["assistant_action_catalog_enabled"])
        self.assertEqual(set(entries["servers-manager"]["assistant_action_approvals"]), {
            "servers-manager.hosting.associate_account",
            "servers-manager.site.associate_account",
        })
        self.assertNotIn("servers-manager.database.associate_account",
                         entries["servers-manager"]["assistant_action_approvals"])
        bindings = []
        for entry in entries.values():
            for resource_policy in entry.get("resource_authorization_policies", []):
                operation = resource_policy["operations"]["admin"]
                for action_id, binding in operation.get(
                        "assistant_action_target_bindings", {}).items():
                    bindings.append((action_id, binding, operation))
        self.assertEqual({action_id for action_id, _, _ in bindings}, EXPECTED_ACTIONS)
        for action_id, binding, operation in bindings:
            policy = next(item for item in POLICIES if item["action_id"] == action_id)
            self.assertEqual(binding["confirmation_class"], "privileged")
            self.assertEqual(binding["oauth_scope"], "mcp:admin")
            self.assertEqual(binding["relation_type"], policy["relation_type"])
            self.assertEqual(binding["target_resource_type"], policy["target_type"])
            self.assertEqual(binding["slots"], ["source", "destination"])
            self.assertEqual(operation["assistant_action_versions"][action_id], "1.0.0")
            self.assertEqual(operation["assistant_action_policy_revisions"][action_id],
                             policy["revision"])

    def test_host_config_owner_is_the_named_service_account(self):
        fake_pwd = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(
            pw_name=name, pw_uid=995, pw_gid=994))
        with mock.patch("core.assistant_action_policy_config.pwd", fake_pwd):
            self.assertEqual(host_config_owner_ids(), (995, 994))

        fake_pwd.getpwnam = lambda name: SimpleNamespace(
            pw_name="unexpected", pw_uid=995, pw_gid=994)
        with mock.patch("core.assistant_action_policy_config.pwd", fake_pwd):
            with self.assertRaisesRegex(PolicyConfigError, "plugins_config_owner_invalid"):
                host_config_owner_ids()

    def test_read_config_rejects_unexpected_owner_group_and_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "plugins.json"
            config.write_bytes(self.raw)

            for uid, gid, mode, expected_error in (
                (0, 994, 0o100600, "plugins_config_permissions_invalid"),
                (995, 0, 0o100600, "plugins_config_permissions_invalid"),
                (995, 994, 0o100640, "private_file_permissions_invalid"),
            ):
                info = SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)
                with mock.patch("core.assistant_action_policy_config.os.fstat",
                                return_value=info):
                    with self.assertRaisesRegex(PolicyConfigError, expected_error):
                        _read_config(config, expected_owner_uid=995,
                                     expected_owner_gid=994)

    def test_apply_preserves_designated_service_owner_group_and_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            with contextlib.ExitStack() as stack:
                for patcher in self._portable_writer_patches():
                    stack.enter_context(patcher)
                result = apply_config(
                    config, root / "backups", root / "audit.jsonl",
                    root / "deploy.lock", root / "operations.lock", sha256(self.raw),
                    expected_owner_uid=995, expected_owner_gid=994)
            self.assertEqual(result["status"], "applied")
            self.assertTrue(self._atomic_replace_calls)
            self.assertTrue(all(call == (0o600, 995, 994)
                                for call in self._atomic_replace_calls))
            self.assertTrue(self._private_file_owner_calls)
            self.assertTrue(all(owner == (995, 994)
                                for owner in self._private_file_owner_calls))

    @unittest.skipUnless(
        os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
        and pwd is not None, "requires root on POSIX to exercise distinct real owners")
    def test_apply_rollback_validates_root_backup_dir_and_service_owned_files(self):
        try:
            service = pwd.getpwnam("flarecore")
        except KeyError:
            self.skipTest("flarecore service account must exist on the Linux runner")
        self.assertEqual(host_config_owner_ids(), (service.pw_uid, service.pw_gid))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            os.chown(config, service.pw_uid, service.pw_gid)
            candidate, _ = prepare_candidate(self.raw)
            applied = apply_config(
                config, root / "backups", root / "audit.jsonl",
                root / "deploy.lock", root / "operations.lock", sha256(self.raw),
                expected_owner_uid=service.pw_uid,
                expected_owner_gid=service.pw_gid,
                expected_candidate_sha256=sha256(candidate), locks_held=True)
            backup_directory = root / "backups" / applied["backup_id"]
            self.assertEqual((backup_directory.stat().st_uid,
                              backup_directory.stat().st_gid), (0, 0))
            self.assertEqual((backup_directory / "plugins.json").stat().st_uid,
                             service.pw_uid)
            self.assertEqual((backup_directory / "plugins.json").stat().st_gid,
                             service.pw_gid)
            rolled_back = rollback_config(
                config, root / "backups", root / "audit.jsonl",
                root / "deploy.lock", root / "operations.lock", applied["backup_id"],
                applied["config_sha256"], applied["backup_sha256"],
                expected_owner_uid=service.pw_uid,
                expected_owner_gid=service.pw_gid,
                expected_backup_directory_uid=0,
                expected_backup_directory_gid=0, locks_held=True)
            self.assertEqual(rolled_back["status"], "rolled_back")
            self.assertEqual(config.read_bytes(), self.raw)

    def test_transform_is_idempotent_and_preserves_unrelated_plugin_config(self):
        first, _ = prepare_candidate(self.raw)
        second, _ = prepare_candidate(first)
        self.assertEqual(first, second)
        unrelated = next(item for item in json.loads(first)["plugins"]
                         if item["name"] == "unrelated-plugin")
        self.assertEqual(unrelated["resource_read_types"], ["synthetic-resource"])

    def test_rejects_unrelated_existing_action_approval(self):
        document = json.loads(self.raw)
        servers = next(item for item in document["plugins"]
                       if item["name"] == "servers-manager")
        servers["assistant_action_approvals"] = {"servers-manager.inventory.list": "1.0.0"}
        with self.assertRaisesRegex(PolicyConfigError, "unapproved_existing_action_present"):
            prepare_candidate(json.dumps(document).encode())

    def test_rejects_missing_plugins_and_conflicting_prior_tuple(self):
        missing = {"format": 1, "plugins": [plugin_entry("servers-manager")]}
        with self.assertRaisesRegex(PolicyConfigError, "approved_plugin_missing"):
            prepare_candidate(json.dumps(missing).encode())

        document = json.loads(self.raw)
        sql = next(item for item in document["plugins"] if item["name"] == "sql-manager")
        sql["assistant_action_approvals"] = {"sql-manager.database.associate": "2.0.0"}
        with self.assertRaisesRegex(PolicyConfigError, "assistant_action_approval_conflict"):
            prepare_candidate(json.dumps(document).encode())

    def test_rejects_widened_admin_permission_methods_or_extra_action_mapping(self):
        cases = (
            ("required_permissions", ["sql-manager:manage", "admin:all"]),
            ("methods", ["POST", "DELETE"]),
            ("gateway_methods", ["POST"]),
        )
        for field, value in cases:
            with self.subTest(field=field):
                document = json.loads(self.raw)
                sql = next(item for item in document["plugins"]
                           if item["name"] == "sql-manager")
                operation = {
                    "permission": "sql-manager:manage",
                    "required_permissions": ["sql-manager:manage"],
                    "methods": ["POST"], "max_ttl_seconds": 300,
                    "gateway_methods": [], "gateway_targets": [],
                }
                operation[field] = value
                sql["resource_authorization_policies"] = [{
                    "service_key": "sql-manager.sql", "resource_type": "database",
                    "operations": {"admin": operation},
                }]
                with self.assertRaisesRegex(PolicyConfigError,
                                            "admin_operation_conflict"):
                    prepare_candidate(json.dumps(document).encode())

        document = json.loads(self.raw)
        sql = next(item for item in document["plugins"] if item["name"] == "sql-manager")
        sql["resource_authorization_policies"] = [{
            "service_key": "sql-manager.sql", "resource_type": "database",
            "operations": {"admin": {
                "permission": "sql-manager:manage",
                "required_permissions": ["sql-manager:manage"], "methods": ["POST"],
                "assistant_action_versions": {
                    "sql-manager.database.associate": "1.0.0",
                    "sql-manager.database.delete": "1.0.0"},
            }},
        }]
        with self.assertRaisesRegex(PolicyConfigError,
                                    "assistant_target_policy_invalid"):
            prepare_candidate(json.dumps(document).encode())

    def test_rejects_malformed_catalog_and_duplicate_plugin_entries(self):
        with self.assertRaisesRegex(PolicyConfigError, "plugins_json_invalid"):
            prepare_candidate(b"not-json")
        with self.assertRaisesRegex(PolicyConfigError, "duplicate_json_key"):
            prepare_candidate(b'{"format":1,"format":1,"plugins":[]}')
        duplicate = {"format": 1, "plugins": [plugin_entry("sql-manager"),
                                                  plugin_entry("sql-manager")]}
        with self.assertRaisesRegex(PolicyConfigError, "duplicate_plugin_entry"):
            prepare_candidate(json.dumps(duplicate).encode())

    def test_candidate_config_loads_and_adds_only_sql_admin_extension(self):
        candidate, _ = prepare_candidate(self.raw)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plugins.json"
            path.write_bytes(candidate)
            path.chmod(0o600)
            specs = _load_plugin_catalog(Path(directory))
        policies = _resource_authorization_policies_for_specs(specs)
        sql = policies["sql-manager"]
        self.assertEqual(sql.service_key, "sql-manager.sql")
        self.assertEqual(sql.resource_type, "database")
        self.assertEqual(set(sql.operations), {"view", "manage", "delete", "sql-write", "admin"})
        self.assertEqual(sql.operations["manage"].permission, "sql-manager:manage")
        self.assertEqual(sql.operations["delete"].permission, "sql-manager:delete")
        self.assertEqual(sql.operations["sql-write"].permission, "sql-manager:sql-write")
        self.assertEqual(dict(sql.operations["admin"].assistant_action_versions), {
            "sql-manager.database.associate": "1.0.0"})
        self.assertEqual(set(policies), {"sql-manager", "servers-manager", "domain-watcher"})

    def test_sql_extension_rejects_changed_capability_or_relation(self):
        for field, value in (("relation_type", "sql-manager.database.other.v1"),
                             ("policy_revision", "sql-revision-other-v1")):
            with self.subTest(field=field):
                candidate, _ = prepare_candidate(self.raw)
                document = json.loads(candidate)
                sql = next(item for item in document["plugins"] if item["name"] == "sql-manager")
                operation = sql["resource_authorization_policies"][0]["operations"]["admin"]
                if field == "relation_type":
                    operation["assistant_action_target_bindings"][
                        "sql-manager.database.associate"][field] = value
                else:
                    operation["assistant_action_policy_revisions"][
                        "sql-manager.database.associate"] = value
                with tempfile.TemporaryDirectory() as directory:
                    config = Path(directory, "plugins.json")
                    config.write_text(json.dumps(document), encoding="utf-8")
                    config.chmod(0o600)
                    specs = _load_plugin_catalog(Path(directory))
                with self.assertRaisesRegex(
                        StandaloneConfigurationError, "conflicts with a Core policy"):
                    _resource_authorization_policies_for_specs(specs)

    @unittest.skipIf(fcntl is None, "host locking implementation is Linux-only")
    def test_apply_uses_hash_cas_verified_backup_audit_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock = root / "deploy.lock"
            operations_lock = root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            backups = root / "backups"
            audit = root / "private-logs" / "policy.jsonl"
            result = apply_config(config, backups, audit, deploy_lock, operations_lock,
                                  sha256(self.raw))
            self.assertEqual(result["status"], "applied")
            self.assertEqual(sha256(config.read_bytes()), result["config_sha256"])
            backup = next(backups.iterdir()) / "plugins.json"
            self.assertEqual(sha256(backup.read_bytes()), result["backup_sha256"])
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(audit.read_text(encoding="utf-8").splitlines()), 2)
            repeated = apply_config(config, backups, audit, deploy_lock, operations_lock,
                                    result["config_sha256"])
            self.assertEqual(repeated["status"], "already_applied")
            self.assertEqual(len(list(backups.iterdir())), 1)
            backup_name = next(backups.iterdir()).name
            rolled_back = rollback_config(
                config, backups, audit, deploy_lock, operations_lock, backup_name,
                result["config_sha256"], result["backup_sha256"])
            self.assertEqual(rolled_back["status"], "rolled_back")
            self.assertEqual(config.read_bytes(), self.raw)
            already_rolled_back = rollback_config(
                config, backups, audit, deploy_lock, operations_lock, backup_name,
                sha256(self.raw), result["backup_sha256"])
            self.assertEqual(already_rolled_back["status"], "already_rolled_back")

    @unittest.skipIf(fcntl is None, "host locking implementation is Linux-only")
    def test_apply_cas_or_audit_failure_never_leaves_unreviewed_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock = root / "deploy.lock"
            operations_lock = root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            backups = root / "backups"
            audit = root / "private-logs" / "policy.jsonl"
            with self.assertRaisesRegex(PolicyConfigError, "plugins_config_hash_changed"):
                apply_config(config, backups, audit, deploy_lock, operations_lock, "0" * 64)
            self.assertEqual(config.read_bytes(), self.raw)

            original_append = __import__(
                "core.assistant_action_policy_config", fromlist=["_append_audit"])._append_audit
            calls = 0

            def failing_second_audit(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("synthetic audit sink failure")
                return original_append(*args, **kwargs)

            with mock.patch("core.assistant_action_policy_config._append_audit",
                            side_effect=failing_second_audit):
                with self.assertRaisesRegex(PolicyConfigError, "configuration_apply_failed"):
                    apply_config(config, backups, audit, deploy_lock, operations_lock,
                                 sha256(self.raw))
            self.assertEqual(config.read_bytes(), self.raw)

    @unittest.skipIf(fcntl is None, "host locking implementation is Linux-only")
    def test_apply_manifest_failure_leaves_config_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock, operations_lock = root / "deploy.lock", root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            original_write = __import__(
                "core.assistant_action_policy_config", fromlist=["_write_new_private_file"]
            )._write_new_private_file

            def failing_manifest(path, data, **kwargs):
                if path.name == "manifest.json":
                    raise OSError("synthetic manifest failure")
                return original_write(path, data, **kwargs)

            with mock.patch("core.assistant_action_policy_config._write_new_private_file",
                            side_effect=failing_manifest):
                with self.assertRaisesRegex(OSError, "synthetic manifest failure"):
                    apply_config(config, root / "backups", root / "audit.jsonl",
                                 deploy_lock, operations_lock, sha256(self.raw))
            self.assertEqual(config.read_bytes(), self.raw)

    def test_apply_validates_candidate_hash_and_persists_exact_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock, operations_lock = root / "deploy.lock", root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            candidate, _ = prepare_candidate(self.raw)
            with contextlib.ExitStack() as stack:
                for patcher in self._portable_writer_patches():
                    stack.enter_context(patcher)
                with self.assertRaisesRegex(PolicyConfigError, "candidate_config_hash_changed"):
                    apply_config(config, root / "backups", root / "audit.jsonl",
                                 deploy_lock, operations_lock, sha256(self.raw),
                                 expected_candidate_sha256="0" * 64)
                self.assertEqual(config.read_bytes(), self.raw)
                result = apply_config(config, root / "backups", root / "audit.jsonl",
                                      deploy_lock, operations_lock, sha256(self.raw),
                                      expected_candidate_sha256=sha256(candidate))
            self.assertEqual(result["status"], "applied")
            self.assertEqual(result["config_sha256"], sha256(candidate))

    def test_config_writer_has_no_service_or_recomposition_callback(self):
        import inspect
        parameters = inspect.signature(apply_config).parameters
        self.assertNotIn("recompose", parameters)
        self.assertNotIn("before_apply", parameters)

    def test_apply_audit_failure_restores_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock, operations_lock = root / "deploy.lock", root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            with contextlib.ExitStack() as stack:
                for patcher in self._portable_writer_patches():
                    stack.enter_context(patcher)
                original_audit = __import__(
                    "core.assistant_action_policy_config", fromlist=["_append_audit"]
                )._append_audit

                def fail_applied_audit(path, record, *, uid, gid):
                    if record.get("outcome") == "applied":
                        raise OSError("synthetic audit failure")
                    return original_audit(path, record, uid=uid, gid=gid)

                stack.enter_context(mock.patch(
                    "core.assistant_action_policy_config._append_audit",
                    side_effect=fail_applied_audit))
                with self.assertRaisesRegex(PolicyConfigError, "configuration_apply_failed"):
                    apply_config(config, root / "backups", root / "audit.jsonl",
                                 deploy_lock, operations_lock, sha256(self.raw))
                self.assertEqual(config.read_bytes(), self.raw)

    def test_rollback_restores_only_verified_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "plugins.json"
            config.write_bytes(self.raw)
            config.chmod(0o600)
            deploy_lock, operations_lock = root / "deploy.lock", root / "operations.lock"
            for lock_path in (deploy_lock, operations_lock):
                lock_path.write_bytes(b" ")
                lock_path.chmod(0o600)
            backups, audit = root / "backups", root / "audit.jsonl"
            with contextlib.ExitStack() as stack:
                for patcher in self._portable_writer_patches():
                    stack.enter_context(patcher)
                applied = apply_config(config, backups, audit, deploy_lock, operations_lock,
                                       sha256(self.raw))
                backup_name = next(backups.iterdir()).name

                def portable_backup_manifest(backup_root, name, *, uid=None, gid=None,
                                             directory_uid=None, directory_gid=None):
                    directory = backup_root / name
                    manifest = json.loads((directory / "manifest.json").read_text())
                    return manifest, (directory / "plugins.json").read_bytes()

                with mock.patch(
                        "core.assistant_action_policy_config._backup_manifest",
                        side_effect=portable_backup_manifest):
                    result = rollback_config(
                        config, backups, audit, deploy_lock, operations_lock,
                        backup_name, applied["config_sha256"], applied["backup_sha256"])
                self.assertEqual(result["status"], "rolled_back")
                self.assertEqual(config.read_bytes(), self.raw)


if __name__ == "__main__":
    unittest.main()
