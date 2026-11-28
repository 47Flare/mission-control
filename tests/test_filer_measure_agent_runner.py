import json
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from deploy.filer_storage_agent import serve_measure_agent as runner


class FilerMeasureAgentRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.config = base / "etc"
        self.root = base / "synthetic"
        self.state = base / "state"
        self.real_private_regular = runner._private_regular
        self.real_private_directory = runner._private_directory
        for profile in runner.PROFILES:
            (self.config).mkdir(parents=True, exist_ok=True)
            (self.root / profile / "root").mkdir(parents=True)
            (self.state / profile).mkdir(parents=True)
        self.config.mkdir(exist_ok=True)
        (self.config / "a.hmac").write_bytes(b"k" * 32)
        (self.config / "a.crt").write_text("synthetic certificate")
        (self.config / "a-server.key").write_text("synthetic key")
        self.patches = [
            patch.object(runner, "CONFIG", self.config),
            patch.object(runner, "ROOT", self.root),
            patch.object(runner, "STATE", self.state),
            patch.object(runner, "_private_regular", return_value=None),
            patch.object(runner, "_private_directory", return_value=None),
            patch.object(runner.os, "geteuid", return_value=1000, create=True),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.value = {
            "format": 1,
            "hosting_id": "a" * 32,
            "bind_ip": runner.PRIVATE_IP,
            "port": runner.PROFILES["a"]["port"],
            "root": str(self.root / "a" / "root"),
            "state_dir": str(self.state / "a"),
            "key_file": str(self.config / "a.hmac"),
            "certificate": str(self.config / "a.crt"),
            "private_key": str(self.config / "a-server.key"),
        }
        (self.config / "a.json").write_text(json.dumps(self.value))

    def test_only_measurement_profile_paths_are_accepted(self):
        self.assertEqual(runner._load_profile("a")["hosting_id"], "a" * 32)
        self.value["root"] = str(Path(self.tmp.name) / "outside")
        (self.config / "a.json").write_text(json.dumps(self.value))
        with self.assertRaisesRegex(ValueError, "agent_configuration_invalid"):
            runner._load_profile("a")

    def test_non_integer_format_and_unknown_profile_fail_closed(self):
        self.value["format"] = True
        (self.config / "a.json").write_text(json.dumps(self.value))
        with self.assertRaisesRegex(ValueError, "agent_configuration_invalid"):
            runner._load_profile("a")
        with self.assertRaisesRegex(ValueError, "agent_profile_invalid"):
            runner._load_profile("other")

    def test_reader_rejects_everything_except_measure_at_root(self):
        class Engine:
            def measure_storage(self, actor, *, audit_context=None):
                return {"actor": actor, "audit_context": audit_context}

        reader = runner.MeasureOnlyReader(Engine())
        self.assertEqual(reader.execute("plugin:servers-manager", "measure", ""),
                         {"actor": "plugin:servers-manager", "audit_context": None})
        for operation, path, args in (("read", "file", {}), ("measure", "x", {}),
                                      ("measure", "", {"query": "x"})):
            with self.assertRaises(PermissionError):
                reader.execute("plugin:servers-manager", operation, path, **args)

    def test_root_tree_must_be_root_owned_group_read_only(self):
        path = self.root / "a" / "root"
        fake = SimpleNamespace(st_uid=0, st_gid=1000,
                               st_mode=stat.S_IFDIR | 0o550)
        with patch.object(runner, "_private_directory", self.real_private_directory), \
             patch.object(Path, "stat", return_value=fake), \
             patch.object(runner.os, "getegid", return_value=1000, create=True):
            runner._private_directory(path, owner=0, write_mask=0o222)
        fake = SimpleNamespace(st_uid=1, st_gid=1000,
                               st_mode=stat.S_IFDIR | 0o750)
        with patch.object(runner, "_private_directory", self.real_private_directory), \
             patch.object(Path, "stat", return_value=fake), \
             patch.object(runner.os, "getegid", return_value=1000, create=True):
            with self.assertRaisesRegex(ValueError, "agent_storage_permissions_invalid"):
                runner._private_directory(path, owner=0, write_mask=0o222)

    def test_secret_files_may_be_root_owned_and_read_only_for_profile_group(self):
        path = self.config / "a.hmac"
        fake = SimpleNamespace(st_uid=0, st_gid=1000,
                               st_mode=stat.S_IFREG | 0o440)
        with patch.object(runner, "_private_regular", self.real_private_regular), \
             patch.object(Path, "stat", return_value=fake), \
             patch.object(runner.os, "getegid", return_value=1000, create=True):
            runner._private_regular(path, mode_mask=0o077, owner=1000)
        fake = SimpleNamespace(st_uid=1, st_gid=1000,
                               st_mode=stat.S_IFREG | 0o460)
        with patch.object(runner, "_private_regular", self.real_private_regular), \
             patch.object(Path, "stat", return_value=fake), \
             patch.object(runner.os, "getegid", return_value=1000, create=True):
            with self.assertRaisesRegex(ValueError, "agent_configuration_permissions_invalid"):
                runner._private_regular(path, mode_mask=0o077, owner=1000)


if __name__ == "__main__":
    unittest.main()
