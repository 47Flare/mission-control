"""Run the G62 install/update/rollback/remove journey in a disposable lab.

The script is deliberately separate from dev/test.ps1 because it launches a
worker and fresh Python interpreters. It only accepts a host-owned lab config,
uses synthetic HTTP identity and never contacts services.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.plugin_artifact_worker import open_executor_from_worker_config
from core.plugin_lifecycle import InstalledArtifact, SQLitePluginLifecycleStore


SECRET = "synthetic-g62-lifecycle-session-key-with-more-than-32-bytes"
PLUGIN_ID = "independent-demo"


class _Identity:
    def current_identity(self):
        return Identity("g62-lab-superadmin", "synthetic-account", "superadmin", True)


class _Authorization:
    def authorize(self, request):
        return AuthorizationDecision(
            request.identity.role == "superadmin"
            and request.permission == "admin:plugins"
        )


class _Audit:
    def emit(self, *_args, **_kwargs):
        return None


def _safe_environment(lab_root: Path, config_path: Path) -> dict[str, str]:
    env = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
        if key in os.environ
    }
    temp = lab_root / "tmp-compose"
    temp.mkdir(parents=True, exist_ok=True)
    env.update({
        "FLAREBO_LAB": "1",
        "FLAREBO_G62_WORKER_CONFIG": str(config_path),
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TEMP": str(temp),
        "TMP": str(temp),
        "TMPDIR": str(temp),
    })
    return env


def _run(argv: list[str], *, cwd: Path, env: dict[str, str]) -> str:
    result = subprocess.run(
        argv, cwd=cwd, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=900, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {argv!r}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def _installed_snapshot(executor):
    selection = executor.validated_selection(applied=True)
    return {
        plugin_id: InstalledArtifact(
            plugin_id=plugin_id,
            artifact_id=value["artifact_id"],
            version=value["version"],
            enabled=True,
        )
        for plugin_id, value in selection["plugins"].items()
    }


def _make_http_host(config, store, executor, registrations):
    state_root = Path(config["state_root"]).resolve(strict=True)
    services = CoreServices(
        identity=_Identity(), authorization=_Authorization(), audit=_Audit())
    app = create_core_app(
        secret_key=SECRET,
        services=services,
        host_config={
            "FLAREBO_LAB": "1",
            "FLAREBO_PLUGIN_LIFECYCLE_ROOT": str(state_root),
            "TESTING": True,
        },
        plugin_lifecycle_store=store,
        approved_plugin_artifacts=registrations,
        lifecycle_installed_provider=lambda: _installed_snapshot(executor),
    )
    return app.test_client()


def _queue(client, action: str, artifact_id: str | None, idempotency: str) -> dict:
    status = client.get("/dashboard/admin/plugin-lifecycle/status")
    if status.status_code != 200:
        raise RuntimeError(f"lifecycle status HTTP {status.status_code}")
    csrf = status.get_json()["csrf"]
    response = client.post(
        f"/dashboard/admin/plugin-lifecycle/plugins/{PLUGIN_ID}/operations",
        json={
            "action": action,
            "artifact_id": artifact_id,
            "expected_revision": status.get_json()["revision"],
            "idempotency_key": idempotency,
        },
        headers={"X-CSRF-Token": csrf},
    )
    if response.status_code != 202:
        raise RuntimeError(
            f"{action} request rejected: HTTP {response.status_code}: "
            f"{response.get_data(as_text=True)}"
        )
    payload = response.get_json()
    if payload.get("state") != "queued":
        raise RuntimeError(f"{action} request did not queue")
    return payload


def _compose(result: dict, config_path: Path, env: dict[str, str], root: Path,
             executor) -> dict:
    selection = executor.validated_selection()
    selected = selection["plugins"].get(PLUGIN_ID)
    if result["selected_artifact_id"] is None:
        python = Path(sys.executable)
        args = [str(python), "-I", str(ROOT / "dev/g62_lifecycle_composer_probe.py"),
                "--absent"]
    else:
        if selected is None or selected["artifact_id"] != result["selected_artifact_id"]:
            raise RuntimeError("promoted selection does not match worker result")
        # Lab root is explicit in the config; do not derive it from user input.
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        slot = Path(cfg["state_root"]).resolve(strict=True).joinpath(
            *Path(selected["relative_slot"]).parts)
        python = slot / "Scripts" / "python.exe"
        args = [str(python), "-I", str(ROOT / "dev/g62_lifecycle_composer_probe.py"),
                "--artifact-id", result["selected_artifact_id"]]
    output = _run(args, cwd=ROOT, env=env)
    try:
        proof = json.loads(output.splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"composition probe returned invalid JSON: {output}") from exc
    if proof.get("core_health") != 200:
        raise RuntimeError("fresh composition did not keep Core healthy")
    if result["selected_artifact_id"] is None:
        if proof.get("route_status") != 404 or proof.get("plugin_version") is not None:
            raise RuntimeError("remove composition still exposes plugin route")
    elif (proof.get("route_status") != 200
          or proof.get("plugin_version") is None
          or proof.get("artifact_id") != result["selected_artifact_id"]):
        raise RuntimeError("fresh composition did not expose the selected version")
    confirmed = executor.confirm_composition(
        result["operation_id"],
        applied_artifact_id=result["selected_artifact_id"],
        expected_operation_revision=result["operation_revision"],
        expected_selection_sha256=result["selection_sha256"],
    )
    if confirmed.get("state") != "succeeded":
        raise RuntimeError("host did not confirm the new composition")
    return {"composition": proof, "confirmation": confirmed}


def _step(client, action, artifact_id, key, config_path, env, root, executor):
    queued = _queue(client, action, artifact_id, key)
    stdout = _run(
        [sys.executable, "-m", "core.plugin_artifact_worker"],
        cwd=ROOT,
        env=env,
    )
    result = json.loads(stdout.splitlines()[-1])
    if result.get("state") != "composing":
        raise RuntimeError(f"worker did not reach composition: {result}")
    if result.get("operation_id") != queued.get("operation_id"):
        raise RuntimeError("worker processed a different queued operation")
    try:
        proof = _compose(result, config_path, env, root, executor)
    except Exception:
        executor.fail_composition(
            result["operation_id"],
            expected_operation_revision=result["operation_revision"],
            expected_selection_sha256=result["selection_sha256"],
        )
        raise
    operation = executor.operation_store.get(result["operation_id"])
    return {
        "action": action,
        "artifact_id": artifact_id,
        "operation_id": result["operation_id"],
        "state": operation.state,
        "composition": proof,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    if os.environ.get("FLAREBO_LAB") != "1":
        raise SystemExit("G62 journey requires explicit FLAREBO_LAB=1")
    config_path = Path(args.config)
    if not config_path.is_absolute() or config_path.is_symlink():
        raise SystemExit("configuration must be a non-symlink absolute host path")
    config_path = config_path.resolve(strict=True)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    root = Path(config["lab_root"]).resolve(strict=True)
    if not config_path.is_relative_to(root):
        raise SystemExit("configuration must be inside the disposable lab root")
    state_root = Path(config["state_root"]).resolve(strict=True)
    journal_path = Path(config["journal_path"]).resolve(strict=False)
    if journal_path != state_root / "operations.sqlite":
        raise SystemExit("unexpected lifecycle journal path")
    store = SQLitePluginLifecycleStore(journal_path)
    store.initialize_schema()
    os.environ["FLAREBO_G62_WORKER_CONFIG"] = str(config_path)
    os.environ["PIP_NO_INDEX"] = "1"
    os.environ["PIP_CONFIG_FILE"] = os.devnull
    env = _safe_environment(root, config_path)
    executor = open_executor_from_worker_config(config_path)
    registrations = tuple(row.approved for row in executor.catalog.values())
    client = _make_http_host(config, store, executor, registrations)
    run_id = secrets.token_hex(4)
    steps = [
        _step(client, "install", "independent-demo-1.0.0-a4f136",
              f"g62-{run_id}-install-v1", config_path, env, root, executor),
        _step(client, "update", "independent-demo-1.1.0-b0037b",
              f"g62-{run_id}-update-v2", config_path, env, root, executor),
        _step(client, "rollback", "independent-demo-1.0.0-a4f136",
              f"g62-{run_id}-rollback-v1", config_path, env, root, executor),
        _step(client, "remove", None, f"g62-{run_id}-remove-v1",
              config_path, env, root, executor),
    ]
    applied = executor.validated_selection(applied=True)
    status = client.get("/dashboard/admin/plugin-lifecycle/status")
    if status.status_code != 200 or applied["plugins"] or status.get_json()["installed"]:
        raise RuntimeError("final Core/composition state is not cleanly removed")
    print(json.dumps({
        "lab_root": str(root),
        "python": sys.version.split()[0],
        "steps": steps,
        "final_core_health": client.get("/core/health").status_code,
        "final_applied_plugins": sorted(applied["plugins"]),
        "retained_version_slots": sorted(
            entry.name for entry in (state_root / "venv-slots" / PLUGIN_ID).iterdir()
            if entry.is_dir() and not entry.name.startswith(".")
        ),
        "removal_semantics": "logical removal from selection; approved wheels and venv slots retained",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
