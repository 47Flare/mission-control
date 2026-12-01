import json
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

from dev.plugin_project import (
    resolve_project_dir, validate_git_project_tree, validate_project_wheel,
)


class PluginProjectTests(unittest.TestCase):
    def test_root_project_remains_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\nname="example-root"\nversion="1.2.3"\n', encoding="utf-8")
            self.assertEqual(root.resolve(), resolve_project_dir(root, "example-plugin", "."))

    def test_explicit_domain_watcher_subdirectory_is_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "domain_watcher"
            project.mkdir()
            (project / "pyproject.toml").write_text(
                '[project]\nname="47flare-domain-watcher"\nversion="0.2.7"\n', encoding="utf-8")
            self.assertEqual(project.resolve(), resolve_project_dir(root, "domain-watcher", "domain_watcher/"))

    def test_absolute_traversal_and_unapproved_paths_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for value in ("../outside", "domain_watcher/../outside", "C:/outside", "\\\\server\\share", "plugins/other"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    resolve_project_dir(root, "domain-watcher", value)

    def test_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            try:
                (root / "domain_watcher").symlink_to(Path(outside), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlink creation unavailable")
            with self.assertRaisesRegex(ValueError, "project_path_reparse_point"):
                resolve_project_dir(root, "domain-watcher", "domain_watcher")

    def test_git_archive_project_components_must_be_tree_entries(self):
        repo = Path(__file__).resolve().parents[1]
        import subprocess
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                                check=True, capture_output=True, text=True).stdout.strip()
        validate_git_project_tree(repo, commit, "domain_watcher")
        with self.assertRaises(ValueError):
            validate_git_project_tree(repo, commit, "domain_watcher/manifest.json")

    def test_git_archive_rejects_symlink_inside_project_tree(self):
        tree_output = b"120000 blob " + (b"a" * 40) + b"\tdomain_watcher/outside\0"
        def fake_run(args, **kwargs):
            if "cat-file" in args:
                return SimpleNamespace(returncode=0, stdout="tree", stderr="")
            if "ls-tree" in args:
                return SimpleNamespace(returncode=0, stdout=tree_output, stderr=b"")
            raise AssertionError("unexpected git invocation")
        with patch("dev.plugin_project.subprocess.run", side_effect=fake_run):
            with self.assertRaisesRegex(ValueError, "project_tree_link_unsupported"):
                validate_git_project_tree(Path("."), "a" * 40, "domain_watcher")

    def test_project_and_wheel_metadata_and_manifest_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "domain_watcher"
            project.mkdir()
            (project / "pyproject.toml").write_text(
                '[project]\nname="47flare-domain-watcher"\nversion="0.2.7"\n', encoding="utf-8")
            wheel = root / "candidate.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("pkg-0.2.7.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: 47flare-domain-watcher\nVersion: 0.2.7\n\n")
                archive.writestr("domain_watcher/manifest.json",
                    json.dumps({"name": "domain-watcher", "version": "0.2.7"}))
            validate_project_wheel(project, wheel, "domain-watcher", "0.2.7")
            with self.assertRaises(ValueError):
                validate_project_wheel(project, wheel, "domain-watcher", "0.2.8")


if __name__ == "__main__":
    unittest.main()
