import unittest
import base64
import hashlib
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from deploy.host_lifecycle import admin_cli


class BootstrapAdminCliTests(unittest.TestCase):
    def test_initial_bootstrap_invocation_accepts_only_ids_and_request_id(self):
        with patch.object(admin_cli, "run_bootstrap",
                          return_value="succeeded request=" + "d" * 32 + " backup=" + "d" * 32) as run, \
             patch.object(admin_cli, "_audit") as audit:
            result = admin_cli.main([
                "bootstrap", "host-bootstrap-v1-2026-12",
                "admin-approval-20261205", "d" * 32,
            ])
        self.assertEqual(result, 0)
        run.assert_called_once_with("host-bootstrap-v1-2026-12",
                                    "admin-approval-20261205", "d" * 32)
        self.assertEqual(audit.call_args_list, [
            unittest.mock.call("bootstrap", status="started",
                                request_id="d" * 32,
                                manifest_id="host-bootstrap-v1-2026-12"),
            unittest.mock.call("bootstrap", status="succeeded",
                                request_id="d" * 32,
                                manifest_id="host-bootstrap-v1-2026-12"),
        ])

    def test_bootstrap_invocation_rejects_path_or_command_fields(self):
        with self.assertRaises(SystemExit):
            admin_cli.main(["bootstrap", "host-bootstrap-v1-2026-12",
                            "admin-approval-20261205", "d" * 32,
                            "--path", "/tmp/untrusted"])


class BootstrapTrustProvisioningLinuxTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "requires Linux/POSIX root ownership checks")
    def test_trust_is_out_of_band_confirmed_separate_and_never_replaced(self):
        import grp
        with tempfile.TemporaryDirectory(dir="/root") as temp_root:
            base = Path(temp_root)
            for parent in (base / "etc", base / "var" / "lib",
                           base / "var" / "backups"):
                parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                os.chown(parent, 0, 0)
                os.chmod(parent, 0o755)
            etc = base / "etc" / "47flare"
            lifecycle = etc / "host-lifecycle"
            state = base / "var" / "lib" / "47flare-host-bootstrap"
            packages, approvals, backups = (state / "packages", state / "approvals",
                                             base / "var" / "backups" / "47flare-host-bootstrap")
            lock_parent = base / "run" / "lock"
            lock_parent.mkdir(parents=True)
            trust_path = lifecycle / "bootstrap-trust.json"
            audit_path = state / "admin-audit.jsonl"
            fixed_dirs = (
                (etc, 0o755, "root"), (lifecycle, 0o750, "flarecore"),
                (state, 0o700, "root"), (packages, 0o700, "root"),
                (approvals, 0o700, "root"), (backups, 0o700, "root"),
                (base / "var" / "lib" / "47flare-host-lifecycle", 0o700, "root"),
                (base / "var" / "lib" / "47flare-host-lifecycle" / "artifacts", 0o700, "root"),
                (base / "var" / "lib" / "47flare", 0o755, "root"),
                (base / "var" / "lib" / "47flare" / "host-lifecycle", 0o700, "root"),
                (base / "var" / "lib" / "47flare" / "host-lifecycle" / "artifacts", 0o700, "root"),
            )
            manifest_key = bytes(range(32))
            approval_key = bytes(range(32, 64))
            values = []
            for label, key_id, key in (("manifest", "manifest-1", manifest_key),
                                       ("approval", "approval-1", approval_key)):
                encoded = base64.urlsafe_b64encode(key).decode().rstrip("=")
                fingerprint = hashlib.sha256(key).hexdigest()
                values.extend((key_id, encoded, fingerprint))
            responses = iter(values)
            def prompt(_message):
                return next(responses)

            provision_lock = admin_cli._provision_global_lock
            lock_path = lock_parent / "47flare-plugin-deploy.lock"
            with patch.object(admin_cli, "_require_admin_tty"), \
                 patch.object(admin_cli, "_FIXED_DIRS", fixed_dirs), \
                 patch.object(admin_cli, "BOOTSTRAP_TRUST_PATH", str(trust_path)), \
                 patch.object(admin_cli, "_AUDIT_PATH", audit_path), \
                 patch.object(admin_cli, "_provision_global_lock",
                              side_effect=lambda: provision_lock(lock_path)):
                admin_cli.provision_trust(prompt=prompt)
                first = trust_path.read_bytes()
                with self.assertRaisesRegex(admin_cli.LifecycleError,
                                            "host_bootstrap_trust_already_provisioned"):
                    admin_cli.provision_trust(prompt=prompt)

            payload = __import__("json").loads(first)
            self.assertEqual(set(payload), {"manifest_keys", "approval_keys"})
            self.assertEqual(set(payload["manifest_keys"]), {"manifest-1"})
            self.assertEqual(set(payload["approval_keys"]), {"approval-1"})
            trust_stat = trust_path.stat(follow_symlinks=False)
            self.assertEqual((trust_stat.st_uid, trust_stat.st_gid,
                              trust_stat.st_mode & 0o777), (0, 0, 0o600))
            self.assertEqual(lifecycle.stat().st_gid, grp.getgrnam("flarecore").gr_gid)
            self.assertEqual(audit_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(audit_path.read_text().count('"status":"started"'), 1)


if __name__ == "__main__":
    unittest.main()
