from pathlib import Path
import ast
import subprocess
import tarfile
import tempfile
import unittest

from deploy.build_standalone_release import build_archive, repository_root


class StandaloneReleasePackagingTests(unittest.TestCase):
    def test_modular_core_has_no_direct_maily_imports(self):
        root = repository_root()
        for source in (root / "core").rglob("*.py"):
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported = [item.name for item in node.names]
                elif isinstance(node, ast.ImportFrom):
                    imported = [node.module or ""]
                else:
                    continue
                self.assertFalse(
                    any(name == "maily" or name.startswith("maily.") for name in imported),
                    f"Core module imports optional Maily package: {source}",
                )

    def test_bundle_excludes_legacy_maily_but_preserves_host_and_compatibility_facades(self):
        root = repository_root()
        commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
            stdout=subprocess.PIPE, text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory(dir=root) as temporary:
            archive = build_archive(commit, Path(temporary) / "core.tar", root=root)
            with tarfile.open(archive, "r:") as tar:
                names = set(tar.getnames())

        for package in ("maily", "ticker_gateway"):
            self.assertNotIn(f"app/{package}", names)
            self.assertFalse(any(name.startswith(f"app/{package}/") for name in names))
        for path in (
            "app/core/standalone.py",
            "app/email_manager.py",
            "app/settings.py",
            "app/mail_lab_engine.py",
            "app/stalwart_write.py",
            "app/auth.py",
            "app/legacy_dashboard_composition.py",
        ):
            self.assertIn(path, names)

    def test_archive_preserves_loader_and_omits_both_legacy_plugin_roots(self):
        root = repository_root()
        commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
            stdout=subprocess.PIPE, text=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory(dir=root) as temporary:
            archive = build_archive(commit, Path(temporary) / "core.tar", root=root)
            with tarfile.open(archive, "r:") as tar:
                files = {item.name for item in tar.getmembers() if item.isfile()}
        self.assertIn("app/core/plugin_distributions.py", files)
        self.assertNotIn("app/maily/__init__.py", files)
        self.assertNotIn("app/ticker_gateway/__init__.py", files)


if __name__ == "__main__":
    unittest.main()
