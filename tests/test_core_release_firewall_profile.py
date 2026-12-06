from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dev.core_release_promote as promoter


RULES = """table inet g63_core_standalone {
 chain lan_guard {
  iifname \"lo\" ip saddr 192.168.1.100 ip daddr 192.168.1.100 tcp dport 18771 counter packets 0 bytes 0 accept
  meta nfproto ipv6 tcp dport 22 counter packets 0 bytes 0 drop
  iifname \"eth1\" ip daddr 192.168.1.100 ip saddr 192.168.1.101 tcp dport 18770 counter packets 0 bytes 0 accept
  ip daddr 192.168.1.100 tcp dport 18770 counter packets 0 bytes 0 drop
  iifname \"eth1\" ip daddr 192.168.1.100 ip saddr 192.168.1.101 tcp dport 18771 counter packets 0 bytes 0 accept
  ip daddr 192.168.1.100 tcp dport 18771 counter packets 0 bytes 0 drop
  iifname \"eth1\" ip daddr 192.168.1.100 ip saddr 192.168.1.101 tcp dport 8766 counter packets 0 bytes 0 accept
  ip daddr 192.168.1.100 tcp dport 8766 counter packets 0 bytes 0 drop
 }
}
"""


@unittest.skipUnless(os.name == "posix" and hasattr(os, "chown"), "requires POSIX ownership semantics")
class FirewallProfileInstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base / "root"
        self.backups = self.root / "private-backups"
        self.staging = self.root / "private-staging"
        self.venv = self.root / "venv"
        for path in (self.root, self.backups, self.staging, self.venv):
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(0o700)
        self.stage = self.staging / promoter.FIREWALL_PROFILE_ID
        self.stage.mkdir(mode=0o700)
        self.files = {
            "g63-core-standalone-firewall.nft": b"candidate base rules\n",
            "g63-core-standalone-firewall-reapply.nft": b"delete table inet g63_core_standalone\ntable inet g63_core_standalone {}\n",
            "47flare-core-standalone-firewall-apply": b"#!/bin/sh\nexit 0\n",
            "47flare-core-standalone-firewall.service": b"[Service]\nExecReload=/usr/local/sbin/47flare-core-standalone-firewall-apply\n",
            "47flare-mission-control-mcp.service": b"[Service]\nTimeoutStartSec=90\n",
        }
        previously_installed = {
            "g63-core-standalone-firewall.nft",
            "47flare-core-standalone-firewall.service",
            "47flare-mission-control-mcp.service",
        }
        self.targets = {}
        target_dirs = {
            "g63-core-standalone-firewall.nft": self.root / "etc" / "47flare-core-standalone",
            "g63-core-standalone-firewall-reapply.nft": self.root / "etc" / "47flare-core-standalone",
            "47flare-core-standalone-firewall-apply": self.root / "usr" / "local" / "sbin",
            "47flare-core-standalone-firewall.service": self.root / "etc" / "systemd" / "system",
            "47flare-mission-control-mcp.service": self.root / "etc" / "systemd" / "system",
        }
        for name, body in self.files.items():
            target_dirs[name].mkdir(parents=True, exist_ok=True)
            target = target_dirs[name] / name
            if name in previously_installed:
                target.write_bytes(b"previous:" + body)
                target.chmod(0o755 if name.endswith("-apply") else 0o644)
            source = self.stage / name
            source.write_bytes(body)
            source.chmod(0o600)
            self.targets[name] = (target, hashlib.sha256(body).hexdigest(),
                                  0o755 if name.endswith("-apply") else 0o644)
        self.lock = base / "deploy.lock"
        self.lock.write_bytes(b"")
        self.patches = [
            patch.object(promoter, "ROOT", self.root),
            patch.object(promoter, "PRIVATE_BACKUPS", self.backups),
            patch.object(promoter, "STAGING", self.staging),
            patch.object(promoter, "VENV", self.venv),
            patch.object(promoter, "FIREWALL_STAGE", self.stage),
            patch.object(promoter, "FIREWALL_TARGETS", self.targets),
            patch.object(promoter, "DEPLOY_LOCK", self.lock),
            patch.object(promoter, "_file_lock", self.noop_lock),
            patch.object(promoter.os, "geteuid", return_value=0, create=True),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.run_calls = []

    @contextmanager
    def noop_lock(self, _path, *, create, blocking=False):
        self.assertFalse(create)
        yield

    def fake_run(self, *args):
        self.run_calls.append(args)
        if args[:2] == ("systemctl", "show"):
            return self.fake_systemd_property(args)
        if args[:2] == ("/usr/sbin/nft", "list"):
            return RULES
        return ""

    def fake_systemd_property(self, args):
        property_name = args[2]
        unit = args[-1]
        if property_name == "--property=MainPID":
            return "100" if unit == "47flare-core-standalone.service" else "200"
        if property_name == "--property=After":
            if unit == "47flare-core-standalone.service":
                return "nftables.service 47flare-core-standalone-firewall.service"
            return "network-online.target 47flare-core-standalone-firewall.service 47flare-core-standalone.service"
        if property_name == "--property=Requires":
            return ("47flare-core-standalone-firewall.service nftables.service"
                    if unit == "47flare-core-standalone.service"
                    else "47flare-core-standalone-firewall.service")
        if property_name in ("--property=BindsTo", "--property=PartOf"):
            return "47flare-core-standalone-firewall.service"
        if property_name == "--property=TimeoutStartUSec":
            return "1min 30s"
        if property_name == "--property=ExecStartPost":
            return "/opt/mcp/mission-control-mcp-healthcheck"
        if property_name == "--property=Before":
            return "47flare-core-standalone.service"
        if property_name == "--property=ExecReload":
            return "/usr/local/sbin/47flare-core-standalone-firewall-apply"
        if property_name == "--property=ExecStop":
            return ""
        raise AssertionError(property_name)

    def test_live_verifier_accepts_existing_temp_rule_before_ipv6_drop(self):
        with patch.object(promoter, "_run", side_effect=self.fake_run):
            promoter._verify_firewall_live_rules()

    def test_installs_exact_fixed_profile_without_restarting_core_or_mcp(self):
        with patch.object(promoter, "_run", side_effect=self.fake_run), patch.object(
                promoter, "_verify_mcp_local_health"):
            result = promoter.install_firewall_profile(promoter.FIREWALL_PROFILE_ID)
        self.assertEqual(result["status"], "firewall_profile_installed")
        self.assertEqual(result["files_verified"], 5)
        self.assertFalse(result["services_restarted"])
        for name, (target, expected, mode) in self.targets.items():
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), expected)
            self.assertEqual(target.stat().st_mode & 0o777, mode)
        backup = self.backups / result["backup_id"]
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup / "manifest.json").stat().st_mode & 0o777, 0o600)
        manifest = promoter.json.loads((backup / "manifest.json").read_text())
        self.assertEqual(manifest["format"], 2)
        self.assertFalse(manifest["files"]["g63-core-standalone-firewall-reapply.nft"]["exists"])
        self.assertFalse(manifest["files"]["47flare-core-standalone-firewall-apply"]["exists"])
        self.assertFalse(any("restart" in call for call in self.run_calls))
        self.assertEqual(sum(call[:2] == ("systemctl", "reload") for call in self.run_calls), 1)

    def test_reload_failure_restores_files_and_preserves_live_mcp_rule(self):
        def fail_first_reload(*args):
            self.run_calls.append(args)
            if args[:2] == ("systemctl", "reload"):
                raise promoter.DeployError("injected_reload_failure")
            if args[:2] == ("systemctl", "show"):
                return self.fake_systemd_property(args)
            if args[:2] == ("/usr/sbin/nft", "list"):
                return RULES
            return ""

        with patch.object(promoter, "_run", side_effect=fail_first_reload), patch.object(
                promoter, "_verify_mcp_local_health"):
            with self.assertRaisesRegex(promoter.DeployError, "firewall_profile_failed_recovered"):
                promoter.install_firewall_profile(promoter.FIREWALL_PROFILE_ID)
        for name, (target, _expected, _mode) in self.targets.items():
            if name in ("g63-core-standalone-firewall-reapply.nft", "47flare-core-standalone-firewall-apply"):
                self.assertFalse(target.exists())
            else:
                self.assertEqual(target.read_bytes(), b"previous:" + self.files[name])
        backups = list(self.backups.glob("mcp-firewall-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "manifest.json").is_file())
        self.assertFalse(any("restart" in call for call in self.run_calls))
        self.assertEqual(sum(call[:2] == ("systemctl", "reload") for call in self.run_calls), 1)

    def test_explicit_backup_restore_removes_files_that_were_absent_before_install(self):
        with patch.object(promoter, "_run", side_effect=self.fake_run), patch.object(
                promoter, "_verify_mcp_local_health"):
            result = promoter.install_firewall_profile(promoter.FIREWALL_PROFILE_ID)
        backup = self.backups / result["backup_id"]
        manifest = promoter.json.loads((backup / "manifest.json").read_text())
        promoter._restore_firewall_backup(backup, manifest)
        for name, (target, _expected, _mode) in self.targets.items():
            if name in ("g63-core-standalone-firewall-reapply.nft", "47flare-core-standalone-firewall-apply"):
                self.assertFalse(target.exists())
            else:
                self.assertEqual(target.read_bytes(), b"previous:" + self.files[name])

    def test_failed_recovery_is_explicit_and_preserves_backup(self):
        daemon_reloads = 0

        def fail_recovery(*args):
            nonlocal daemon_reloads
            self.run_calls.append(args)
            if args[:2] == ("systemctl", "reload"):
                raise promoter.DeployError("injected_reload_failure")
            if args[:2] == ("systemctl", "daemon-reload"):
                daemon_reloads += 1
                if daemon_reloads == 2:
                    raise promoter.DeployError("injected_recovery_failure")
            if args[:2] == ("systemctl", "show"):
                return self.fake_systemd_property(args)
            if args[:2] == ("/usr/sbin/nft", "list"):
                return RULES
            return ""

        with patch.object(promoter, "_run", side_effect=fail_recovery), patch.object(
                promoter, "_verify_mcp_local_health"):
            with self.assertRaisesRegex(promoter.DeployError, "recovery_required:"):
                promoter.install_firewall_profile(promoter.FIREWALL_PROFILE_ID)
        backups = list(self.backups.glob("mcp-firewall-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "manifest.json").is_file())

    def test_rejects_unapproved_profile_and_extra_staging_file(self):
        with self.assertRaisesRegex(promoter.DeployError, "firewall_profile_not_approved"):
            promoter.install_firewall_profile("arbitrary-profile")
        (self.stage / "unexpected").write_bytes(b"no")
        with patch.object(promoter, "_run", side_effect=self.fake_run):
            with self.assertRaisesRegex(promoter.DeployError, "firewall_profile_stage_inventory_mismatch"):
                promoter.install_firewall_profile(promoter.FIREWALL_PROFILE_ID)

    def test_stage_accepts_only_hash_pinned_names_and_bytes(self):
        name = next(iter(self.targets))
        body = self.files[name]
        fake_stdin = type("Input", (), {"buffer": io.BytesIO(body)})()
        with patch.object(promoter.sys, "stdin", fake_stdin):
            result = promoter.stage_firewall_file(name)
        self.assertEqual(result["status"], "firewall_file_staged")
        self.assertEqual(result["sha256"], hashlib.sha256(body).hexdigest())
        with self.assertRaisesRegex(promoter.DeployError, "firewall_profile_stage_name_invalid"):
            promoter.stage_firewall_file("../../arbitrary")


if __name__ == "__main__":
    unittest.main()
