"""Fixed Linux process composition for the separate Host Lifecycle plane.

This module intentionally accepts only a mode selector. All endpoints, paths,
peer identities and release pins are read from root-owned host configuration.
It exposes no general command, path, URL, or adapter selection interface.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

from .service import Ed25519LeaseVerifier, FlockDeploymentLock, LifecycleError, SQLiteOperationLedger
from .transport import (
    AuditOutboxDispatcher, CoreAuditOutboxClient, CoreLeaseRevalidationClient,
    DevOpsGatewayHostLifecycleBroker, HostLifecycleMcpClient,
    create_devops_gateway_app, create_devops_gateway_mtls_server,
    create_host_lifecycle_app, create_host_lifecycle_mtls_server,
)

_CONFIG_ROOT = Path("/etc/47flare/host-lifecycle")
_GATEWAY_CONFIG = _CONFIG_ROOT / "gateway.json"
_HOST_CONFIG = _CONFIG_ROOT / "host.json"
_LEASE_KEYS = _CONFIG_ROOT / "lease-keys.json"
_LEDGER = Path("/var/lib/47flare-host-lifecycle/operations.sqlite3")
_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")


def _read_private_json(path: Path, fields: set[str]) -> dict:
    if not path.is_absolute() or path.is_symlink():
        raise LifecycleError("host_runtime_config_invalid")
    try:
        info = path.stat(follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in {0o600, 0o640} or info.st_size > 32 * 1024):
            raise LifecycleError("host_runtime_config_permissions_invalid")
        raw = path.read_bytes()
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs)
    except LifecycleError:
        raise
    except Exception:
        raise LifecycleError("host_runtime_config_invalid") from None
    if not isinstance(value, dict) or set(value) != fields:
        raise LifecycleError("host_runtime_config_invalid")
    if stat.S_IMODE(info.st_mode) == 0o640:
        import grp
        if info.st_gid != grp.getgrnam("flarecore").gr_gid:
            raise LifecycleError("host_runtime_config_permissions_invalid")
    elif info.st_gid != 0:
        raise LifecycleError("host_runtime_config_permissions_invalid")
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _trusted_file(value: object, *, private: bool) -> str:
    if not isinstance(value, str):
        raise LifecycleError("host_runtime_config_invalid")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink():
        raise LifecycleError("host_runtime_config_path_invalid")
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        raise LifecycleError("host_runtime_config_path_invalid") from None
    expected_modes = {0o600, 0o640} if private else {0o644}
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in expected_modes):
        raise LifecycleError("host_runtime_config_path_permissions_invalid")
    if stat.S_IMODE(info.st_mode) == 0o640:
        import grp
        if info.st_gid != grp.getgrnam("flarecore").gr_gid:
            raise LifecycleError("host_runtime_config_path_permissions_invalid")
    elif info.st_gid != 0:
        raise LifecycleError("host_runtime_config_path_permissions_invalid")
    return str(path)


def _peer_fingerprints(value: object) -> tuple[str, ...]:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not _SHA.fullmatch(item) for item in value)
            or len(set(value)) != len(value)):
        raise LifecycleError("host_runtime_peer_config_invalid")
    return tuple(value)


def _lease_verifier() -> Ed25519LeaseVerifier:
    value = _read_private_json(_LEASE_KEYS, {"format", "keys"})
    if value["format"] != 1 or not isinstance(value["keys"], dict) or not value["keys"]:
        raise LifecycleError("host_runtime_lease_keys_invalid")
    keys = {}
    for key_id, encoded in value["keys"].items():
        if (not isinstance(key_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", key_id)
                or not isinstance(encoded, str)):
            raise LifecycleError("host_runtime_lease_keys_invalid")
        try:
            raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
        except Exception:
            raise LifecycleError("host_runtime_lease_keys_invalid") from None
        if (len(raw) != 32 or base64.urlsafe_b64encode(raw).decode().rstrip("=") != encoded):
            raise LifecycleError("host_runtime_lease_keys_invalid")
        keys[key_id] = raw
    return Ed25519LeaseVerifier(keys)


def compose_gateway():
    fields = {"format", "gateway_id", "core_peer_id", "host_id", "bind", "port",
              "certificate", "private_key", "client_ca", "core_fingerprints",
              "core_control_endpoint", "core_control_ca", "core_control_certificate",
              "core_control_private_key", "host_endpoint", "host_ca", "host_certificate",
              "host_private_key"}
    config = _read_private_json(_GATEWAY_CONFIG, fields)
    gateway_id, core_peer, host_id = (config[k] for k in ("gateway_id", "core_peer_id", "host_id"))
    if (config["format"] != 1 or any(not isinstance(value, str) or not _ID.fullmatch(value)
                                     for value in (gateway_id, core_peer, host_id))
            or not isinstance(config["bind"], str) or type(config["port"]) is not int):
        raise LifecycleError("gateway_runtime_config_invalid")
    gateway_cert = _trusted_file(config["certificate"], private=False)
    gateway_key = _trusted_file(config["private_key"], private=True)
    client_ca = _trusted_file(config["client_ca"], private=False)
    core_revalidator = CoreLeaseRevalidationClient(
        endpoint=config["core_control_endpoint"],
        ca_file=_trusted_file(config["core_control_ca"], private=False),
        certificate=_trusted_file(config["core_control_certificate"], private=False),
        private_key=_trusted_file(config["core_control_private_key"], private=True))
    host_client = HostLifecycleMcpClient(
        endpoint=config["host_endpoint"], ca_file=_trusted_file(config["host_ca"], private=False),
        certificate=_trusted_file(config["host_certificate"], private=False),
        private_key=_trusted_file(config["host_private_key"], private=True))
    broker = DevOpsGatewayHostLifecycleBroker(
        gateway_id=gateway_id, lease_verifier=_lease_verifier(),
        authorization_revalidator=core_revalidator, host_clients={host_id: host_client},
        core_peer_id=core_peer)
    app = create_devops_gateway_app(
        broker, core_certificate_fingerprints=_peer_fingerprints(config["core_fingerprints"]))
    return create_devops_gateway_mtls_server(
        app, host=config["bind"], port=config["port"], certificate=gateway_cert,
        private_key=gateway_key, client_ca=client_ca)


def compose_host():
    fields = {"format", "host_id", "gateway_id", "bind", "port", "certificate", "private_key",
              "client_ca", "gateway_fingerprints", "core_control_endpoint", "core_control_ca",
              "core_control_certificate", "core_control_private_key"}
    config = _read_private_json(_HOST_CONFIG, fields)
    host_id, gateway_id = config["host_id"], config["gateway_id"]
    if (config["format"] != 1 or any(not isinstance(value, str) or not _ID.fullmatch(value)
                                     for value in (host_id, gateway_id))
            or not isinstance(config["bind"], str) or type(config["port"]) is not int):
        raise LifecycleError("host_runtime_config_invalid")
    runtime_path = Path("/usr/local/sbin/47flare-mcp-host-runtime.py")
    if runtime_path.is_symlink() or not runtime_path.is_file():
        raise LifecycleError("mcp_runtime_helper_unavailable")
    info = runtime_path.stat(follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise LifecycleError("mcp_runtime_helper_permissions_invalid")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_approved_mcp_host_runtime", runtime_path)
    if spec is None or spec.loader is None:
        raise LifecycleError("mcp_runtime_helper_unavailable")
    runtime = __import__("importlib").util.module_from_spec(spec)
    spec.loader.exec_module(runtime)
    from .mcp_adapter import create_mcp_030_host_lifecycle_service
    revalidator = CoreLeaseRevalidationClient(
        endpoint=config["core_control_endpoint"],
        ca_file=_trusted_file(config["core_control_ca"], private=False),
        certificate=_trusted_file(config["core_control_certificate"], private=False),
        private_key=_trusted_file(config["core_control_private_key"], private=True))
    ledger = SQLiteOperationLedger(_LEDGER, require_root_owner=True)
    lock = FlockDeploymentLock()
    service = create_mcp_030_host_lifecycle_service(
        runtime=runtime, host_id=host_id, gateway_id=gateway_id,
        lease_verifier=_lease_verifier(), ledger=ledger, deployment_lock=lock,
        authorization_revalidator=revalidator)
    audit = AuditOutboxDispatcher(
        ledger, CoreAuditOutboxClient(endpoint=config["core_control_endpoint"],
            ca_file=_trusted_file(config["core_control_ca"], private=False),
            certificate=_trusted_file(config["core_control_certificate"], private=False),
            private_key=_trusted_file(config["core_control_private_key"], private=True)))
    app = create_host_lifecycle_app(
        service, peer_certificate_gateway_ids={fingerprint: gateway_id for fingerprint in
            _peer_fingerprints(config["gateway_fingerprints"])}, audit_dispatcher=audit)
    return create_host_lifecycle_mtls_server(
        app, host=config["bind"], port=config["port"],
        certificate=_trusted_file(config["certificate"], private=False),
        private_key=_trusted_file(config["private_key"], private=True),
        client_ca=_trusted_file(config["client_ca"], private=False),
        client_certificate_fingerprints=_peer_fingerprints(config["gateway_fingerprints"]))


def flush_outbox_once() -> int:
    if os.name != "posix" or os.geteuid() != 0:
        raise LifecycleError("host_runtime_root_required")
    config = _read_private_json(_HOST_CONFIG, {"format", "host_id", "gateway_id", "bind", "port",
        "certificate", "private_key", "client_ca", "gateway_fingerprints", "core_control_endpoint",
        "core_control_ca", "core_control_certificate", "core_control_private_key"})
    if config["format"] != 1:
        raise LifecycleError("host_runtime_config_invalid")
    ledger = SQLiteOperationLedger(_LEDGER, require_root_owner=True)
    sender = CoreAuditOutboxClient(endpoint=config["core_control_endpoint"],
        ca_file=_trusted_file(config["core_control_ca"], private=False),
        certificate=_trusted_file(config["core_control_certificate"], private=False),
        private_key=_trusted_file(config["core_control_private_key"], private=True))
    return AuditOutboxDispatcher(ledger, sender).flush()


def serve(mode: str) -> int:
    if os.name != "posix":
        raise LifecycleError("host_runtime_platform_unsupported")
    if mode == "host" and os.geteuid() != 0:
        raise LifecycleError("host_runtime_root_required")
    if mode == "gateway" and os.geteuid() == 0:
        raise LifecycleError("gateway_runtime_must_be_unprivileged")
    if mode == "gateway":
        server = compose_gateway()
    elif mode == "host":
        server = compose_host()
    else:
        raise LifecycleError("host_runtime_mode_invalid")
    server.serve_forever()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="47flare-host-lifecycle-runtime")
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("serve")
    run.add_argument("mode", choices=("gateway", "host"))
    sub.add_parser("flush-audit-once")
    args = parser.parse_args(argv)
    try:
        if args.action == "serve":
            return serve(args.mode)
        count = flush_outbox_once()
        print(f"HOST_LIFECYCLE_AUDIT_DELIVERED count={count}")
        return 0
    except LifecycleError as exc:
        print("HOST_LIFECYCLE_START_FAILED reason=" + exc.code, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
