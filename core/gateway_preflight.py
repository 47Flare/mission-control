"""Read-only preflight for the exact host-owned Gateway policy candidate.

Run this with the standalone Core interpreter before switching a release. It
resolves the approved distributions from the installed host catalog, validates
the candidate configuration through the same loader used at Core startup, and
checks desired/applied plugin state without changing either store.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import stat
import tempfile
import zipfile


def _secure_read(path: Path) -> bytes:
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("preflight_file_invalid")
    if os.name != "nt":
        meta = path.stat()
        if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) & 0o077:
            raise ValueError("preflight_file_permissions_invalid")
    return path.read_bytes()


def _wheel_details(wheel_path: Path | None, distribution_name: str, manifest_version: str):
    if wheel_path is None:
        return None
    raw = _secure_read(wheel_path)
    digest = hashlib.sha256(raw).hexdigest()
    distribution = importlib.metadata.distribution(distribution_name)
    if distribution.version != manifest_version:
        raise ValueError("preflight_wheel_distribution_version_mismatch")
    with zipfile.ZipFile(wheel_path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("preflight_wheel_duplicate_paths")
        members = {}
        for name in names:
            if name.endswith("/"):
                continue
            member_path = PurePosixPath(name)
            if (member_path.is_absolute() or ".." in member_path.parts
                    or "\\" in name or ":" in name):
                raise ValueError("preflight_wheel_path_invalid")
            members[name] = archive.read(name)
    for name, expected in members.items():
        if name.endswith("/RECORD"):
            continue
        installed = Path(distribution.locate_file(name))
        if not installed.is_file() or installed.read_bytes() != expected:
            raise ValueError("preflight_wheel_installed_content_mismatch")
    return digest


def run_preflight(*, instance_root: Path, candidate_config: Path,
                  candidate_catalog: Path | None = None,
                  wheel_path: Path | None = None) -> dict:
    """Validate the candidate config bytes against resolved host sources/state."""
    from types import SimpleNamespace

    from .application_gateway import load_standalone_gateway_host
    from .plugin_sources import core_plugin_sources
    from .plugin_state import SQLitePluginStateStore
    from .resource_authorization import standalone_sql_manager_authorization_policy
    from .standalone import _INSTANCE_CONFIG, _load_plugin_catalog, _absolute_instance_root
    from .contracts import CORE_API_VERSION

    root = _absolute_instance_root(instance_root)
    config_bytes = _secure_read(candidate_config)
    config_digest = hashlib.sha256(config_bytes).hexdigest()
    catalog_path = candidate_catalog or (root / "plugins.json")
    catalog_bytes = _secure_read(catalog_path)
    catalog_digest = hashlib.sha256(catalog_bytes).hexdigest()
    with tempfile.TemporaryDirectory(prefix="atlas-gateway-catalog-preflight-") as temp:
        catalog_root = Path(temp)
        catalog_file = catalog_root / "plugins.json"
        catalog_file.write_bytes(catalog_bytes)
        if os.name != "nt":
            os.chmod(catalog_file, 0o600)
        specs = _load_plugin_catalog(catalog_root)
    sources = core_plugin_sources(additional_plugin_specs=specs)
    source_map = {source.manifest.name: source for source in sources}
    if len(source_map) != len(sources):
        raise ValueError("preflight_duplicate_plugin_source")

    # Reuse the actual startup loader and its strict config/policy validation.
    with tempfile.TemporaryDirectory(prefix="atlas-gateway-preflight-") as temp:
        temp_root = Path(temp)
        (temp_root / "application-gateway.json").write_bytes(config_bytes)
        if os.name != "nt":
            os.chmod(temp_root / "application-gateway.json", 0o600)
        host = load_standalone_gateway_host(
            instance_root=temp_root, administration=object(), auth_store=object(),
            plugin_manager=SimpleNamespace(sources=source_map, states={}),
            resource_registry=object(), broker_lease_revoker=lambda *_: True,
            admin_resource_authorization=SimpleNamespace(
                validate_gateway_policy=(
                    standalone_sql_manager_authorization_policy()
                    .validate_gateway_policy),
                revalidate_gateway=lambda **_kwargs: False,
                revoke_binding=lambda *_args: 0))

    state_store = SQLitePluginStateStore(root / _INSTANCE_CONFIG["plugin_state_database"])
    targets = []
    composition_ids = set()
    wheel_digest = None
    for policy in host.policies.values():
        source = source_map.get(policy.plugin_id)
        if source is None:
            raise ValueError("preflight_plugin_not_in_approved_catalog")
        desired = state_store.get(policy.plugin_id)
        applied = state_store.applied(policy.plugin_id)
        if not desired.enabled or not applied or not applied["enabled"]:
            raise ValueError("preflight_plugin_not_selected_and_applied")
        composition_ids.add(applied["composition_id"])
        version = source.manifest.version
        core_version = tuple(int(part) for part in CORE_API_VERSION.split("."))
        if (tuple(int(part) for part in source.manifest.api_min.split(".")) > core_version
                or tuple(int(part) for part in source.manifest.api_max.split(".")) < core_version):
            raise ValueError("preflight_core_api_incompatible")
        spec = next((item for item in specs if item.name == policy.plugin_id), None)
        if wheel_path is not None and spec is not None and wheel_digest is None:
            wheel_digest = _wheel_details(wheel_path, spec.distribution_name, version)
        targets.append({
            "target_id": policy.target_id,
            "plugin_id": policy.plugin_id,
            "plugin_version": version,
            "core_api_min": source.manifest.api_min,
            "core_api_max": source.manifest.api_max,
            "service_key": policy.service_key,
            "permission": policy.permission,
            "resource_type": policy.resource_type,
            "admin_operation": policy.admin_operation,
            "methods": list(policy.methods),
            "required_permissions": list(policy.required_permissions),
            "desired_active": desired.enabled,
            "applied_active": applied["enabled"],
            "composition_id": applied["composition_id"],
        })
    if len(composition_ids) > 1:
        raise ValueError("preflight_composition_divergent")
    return {
        "status": "pass",
        "gateway_config_sha256": config_digest,
        "plugin_catalog_sha256": catalog_digest,
        "wheel_sha256": wheel_digest,
        "core_api_version": CORE_API_VERSION,
        "targets": targets,
    }


def _safe_failure_code(exc: Exception) -> str:
    chain = []
    current = exc
    while current is not None and current not in chain:
        chain.append(current)
        current = current.__cause__ or current.__context__
    for item in reversed(chain):
        message = str(item).splitlines()[0] if str(item) else ""
        if re.fullmatch(r"[a-z][a-z0-9_]{0,119}", message):
            return message
    return "preflight_unexpected_failure"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.gateway_preflight")
    parser.add_argument("--instance-root", required=True, type=Path)
    parser.add_argument("--gateway-config", required=True, type=Path,
                        help="the exact private candidate file that will be installed")
    parser.add_argument("--plugin-catalog", type=Path,
                        help="the exact candidate plugins.json; defaults to the active host catalog")
    parser.add_argument("--wheel", type=Path,
                        help="candidate wheel; if supplied, every wheel file is compared to the resolved installation")
    args = parser.parse_args(argv)
    try:
        result = run_preflight(instance_root=args.instance_root,
                               candidate_config=args.gateway_config,
                               candidate_catalog=args.plugin_catalog,
                               wheel_path=args.wheel)
    except Exception as exc:
        # Safe diagnostic codes only. Do not echo paths, config values or secrets.
        print(json.dumps({"status": "fail", "reason": _safe_failure_code(exc)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
