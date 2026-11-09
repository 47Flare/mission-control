"""Separate subprocess proof for one synthetic offline plugin wheel.

This harness is intentionally outside `tests/test_*.py`: the consolidated
runner's audit hook blocks subprocesses. It creates a throwaway venv and uses
only a local synthetic wheel, empty synthetic Core lock, and empty approved
wheelhouse. It proves fixed no-index installation mechanics, not a production
release or dependency-complete application environment.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Import the stdlib-only Core modules without executing core/__init__.py, whose
# Flask application imports are not part of this isolated installer proof.
if "core" not in sys.modules:
    core_package = types.ModuleType("core")
    core_package.__path__ = [str(ROOT / "core")]
    sys.modules["core"] = core_package

from core.plugin_artifact_worker import OfflineEnvironmentInstaller  # noqa: E402
from tests.test_plugin_artifact_executor import approval, make_wheel  # noqa: E402


def main() -> int:
    if os.environ.get("FLAREBO_LAB") != "1":
        raise SystemExit("FLAREBO_LAB=1 is required")
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("host-owned Python 3.12 is required")
    temp_parent = ROOT / "devdata" / "g62-offline-proof"
    temp_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run-", dir=temp_parent) as temporary:
        root = Path(temporary)
        artifact_root = root / "approved"
        artifact_root.mkdir()
        wheel, digest = make_wheel(artifact_root, version="1.0.0", artifact_id="demo-a")
        registration = approval(wheel, digest, version="1.0.0", artifact_id="demo-a")
        state_root = root / "state"
        state_root.mkdir()
        staged_dir = state_root / "artifacts" / "demo" / "1.0.0-demo-a"
        staged_dir.mkdir(parents=True)
        staged_wheel = staged_dir / wheel.name
        shutil.copyfile(wheel, staged_wheel)
        lock = root / "requirements.lock"
        lock.write_text("# synthetic empty Core lock\n", encoding="utf-8")
        wheelhouse = root / "wheelhouse"
        wheelhouse.mkdir()
        wheelhouse_manifest = root / "wheelhouse-manifest.json"
        wheelhouse_manifest.write_text('{"files":{}}\n', encoding="utf-8")
        installer = OfflineEnvironmentInstaller(
            python_executable=sys.executable,
            state_root=state_root,
            requirements_file=lock,
            requirements_sha256=hashlib.sha256(lock.read_bytes()).hexdigest(),
            wheelhouse_root=wheelhouse,
            wheelhouse_manifest=wheelhouse_manifest,
            wheelhouse_manifest_sha256=hashlib.sha256(wheelhouse_manifest.read_bytes()).hexdigest(),
        )
        relative = installer.install(registration, staged_wheel, "offline-proof")
        slot = state_root.joinpath(*Path(relative).parts)
        if not installer.verify_slot(registration, slot):
            raise SystemExit("post-install verification failed")
        print(json.dumps({
            "result": "PASS",
            "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "wheel_sha256": digest,
            "offline": True,
            "plugin_code_imported": False,
            "slot_ready": (slot / "G62-READY.json").is_file(),
        }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
