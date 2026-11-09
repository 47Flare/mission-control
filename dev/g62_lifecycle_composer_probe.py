"""Compose one host-approved lifecycle slot in a fresh synthetic process.

This probe is invoked by the local G62 journey only after the isolated worker
has verified and installed the approved wheel. It binds a new Flask app through
the normal Core loader; it never accepts a filesystem path from a request.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.plugin_sources import PluginDistributionSpec, core_plugin_sources


class _SyntheticHost:
    def current_identity(self):
        return Identity("g62-synthetic-subject", "g62-synthetic-account", "client", True)

    def authorize(self, request):
        return AuthorizationDecision(
            bool(request.identity and request.identity.subject_id == "g62-synthetic-subject"))

    def emit(self, *_args, **_kwargs):
        return None


def _approved_artifacts(config_path):
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if config.get("schema") != 1 or not isinstance(config.get("approved_artifacts"), list):
        raise ValueError("host lifecycle catalogue is invalid")
    result = {}
    for row in config["approved_artifacts"]:
        artifact = row.get("approved") if isinstance(row, dict) else None
        if not isinstance(artifact, dict) or not isinstance(artifact.get("artifact_id"), str):
            raise ValueError("host lifecycle approval is invalid")
        if artifact["artifact_id"] in result:
            raise ValueError("host lifecycle approval is ambiguous")
        result[artifact["artifact_id"]] = artifact
    return result


def _block_network(event, _args):
    if event.startswith("socket.") and event != "socket.__new__":
        raise OSError("network is disabled in the G62 composition probe")


def main() -> int:
    if os.environ.get("FLAREBO_LAB") != "1":
        raise SystemExit("G62 composition probe requires FLAREBO_LAB=1")
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--artifact-id")
    group.add_argument("--absent", action="store_true")
    args = parser.parse_args()
    artifacts = _approved_artifacts(os.environ["FLAREBO_G62_WORKER_CONFIG"])
    artifact = None if args.absent else artifacts.get(args.artifact_id)
    if not args.absent and artifact is None:
        raise SystemExit("requested artifact is not in the host catalogue")

    sources = ()
    enabled = ()
    trusted = ()
    plugin_id = None
    expected_version = None
    if artifact is not None:
        plugin_id = artifact["plugin_id"]
        expected_version = artifact["version"]
        spec = PluginDistributionSpec(
            name=plugin_id,
            distribution_name=artifact["distribution_name"],
            entry_point_name=artifact["entry_point_name"],
            entry_point_value=artifact["entry_point"],
            module_name=artifact["module_name"],
            manifest_path=artifact["manifest_path"],
        )
        sources = core_plugin_sources(additional_plugin_specs=(spec,))
        enabled = {plugin_id}
        trusted = {plugin_id}

    host = _SyntheticHost()
    services = CoreServices(identity=host, authorization=host, audit=host)
    sys.addaudithook(_block_network)
    app = create_core_app(
        secret_key="synthetic-g62-composer-key-with-at-least-32-bytes",
        services=services,
        sources=sources,
        enabled_plugins=enabled,
        trusted_plugins=trusted,
        host_config={"FLAREBO_LAB": "1", "TESTING": True},
    )
    client = app.test_client()
    health = client.get("/core/health")
    if health.status_code != 200 or health.get_json() != {"status": "ok"}:
        raise SystemExit("Core health check failed")
    result = {
        "core_health": health.status_code,
        "artifact_id": None if artifact is None else artifact["artifact_id"],
        "plugin_id": plugin_id,
        "plugin_version": None,
        "route_status": None,
        "csrf_missing_status": None,
        "csrf_valid_status": None,
    }
    if artifact is None:
        route = client.get("/independent-demo")
        if route.status_code != 404 or "flare_independent_plugin" in sys.modules:
            raise SystemExit("removed plugin remains importable or routed")
        result["route_status"] = route.status_code
    else:
        manager = app.extensions["47flare.plugin_manager"]
        if manager.states.get(plugin_id) != "enabled":
            raise SystemExit("approved plugin did not activate in the fresh composition")
        route = client.get("/independent-demo")
        body = route.get_json(silent=True)
        if (route.status_code != 200 or not isinstance(body, dict)
                or body.get("plugin") != plugin_id
                or body.get("version") != expected_version):
            raise SystemExit("approved plugin HTTP route/version check failed")
        result["route_status"] = route.status_code
        result["plugin_version"] = body["version"]
        token = "synthetic-g62-composition-csrf-token-0123456789"
        with client.session_transaction() as current_session:
            current_session["_core_csrf_token"] = token
        denied = client.post("/independent-demo/action")
        allowed = client.post(
            "/independent-demo/action", headers={"X-CSRF-Token": token})
        if denied.status_code != 400 or allowed.status_code != 200:
            raise SystemExit("plugin CSRF proof failed")
        result["csrf_missing_status"] = denied.status_code
        result["csrf_valid_status"] = allowed.status_code
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
