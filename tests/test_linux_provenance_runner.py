from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest


MODULE = Path(__file__).parents[1] / "dev" / "run_linux_provenance.py"
SPEC = importlib.util.spec_from_file_location("linux_provenance_runner_test", MODULE)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class LinuxProvenanceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Runner Test"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.email", "runner@example.invalid"], cwd=self.repo, check=True)
        (self.repo / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")
        (self.repo / "source.py").write_text("VALUE = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "pyproject.toml", "source.py"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "test source"], cwd=self.repo, check=True)
        self.commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                     capture_output=True, text=True, check=True).stdout.strip()

    def test_verify_checkout_returns_exact_clean_commit(self):
        self.assertEqual(RUNNER.verify_checkout(self.repo, self.commit), self.commit)

    def test_verify_checkout_rejects_dirty_tree(self):
        (self.repo / "source.py").write_text("VALUE = 2\n", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "linux_provenance_checkout_not_self_contained"):
            RUNNER.verify_checkout(self.repo, self.commit)

    def test_verify_checkout_rejects_lfs_pointer(self):
        (self.repo / "source.py").write_text(
            "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 4\n",
            encoding="utf-8")
        subprocess.run(["git", "add", "source.py"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "pointer"], cwd=self.repo, check=True)
        pointer_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo,
                                        capture_output=True, text=True, check=True).stdout.strip()
        with self.assertRaisesRegex(SystemExit, "linux_provenance_lfs_pointer_rejected"):
            RUNNER.verify_checkout(self.repo, pointer_commit)


if __name__ == "__main__":
    unittest.main()
