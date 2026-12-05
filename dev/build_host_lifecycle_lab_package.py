#!/usr/bin/env python3
"""Build the fixed, signed disposable-lab bootstrap package.

This utility is for the isolated Linux validation only. It accepts one input:
the already approved MCP 0.3.0 bundle, and rejects it unless its SHA matches the
host-owned release constant. All generated identities and private keys are
synthetic, single-lab material. No key is a DEV or production credential.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
os.sys.path.insert(0, str(ROOT))

from deploy.host_lifecycle.bootstrap_contract import (  # noqa: E402
    BOOTSTRAP_TARGETS, GLOBAL_LOCK_TMPFILES_LINE, BootstrapManifest,
)
from deploy.host_lifecycle.mcp_adapter import (  # noqa: E402
    MCP_030_BUNDLE_SHA256, MCP_030_RELEASE, MCP_M2_PREDECESSOR,
    MCP_M2_WHEEL_SHA256,
)

MANIFEST_ID = "host-bootstrap-v1-2026-12"
APPROVAL_ID = "lab-approval-20261205"
GATEWAY_ID = "devops-gateway-lab"
HOST_ID = "lab-host"
COMPONENT_ID = "mission-control-mcp"
LAB_EDGE_CERT = "lab-edge.pem"
LAB_EDGE_KEY = "lab-edge.key"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _raw_private(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw, serialization.NoEncryption())


def _pem_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _certificate(ca_key, ca_cert, name: str, *, dns_names=(), ip_names=()):
    key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    sans = [x509.DNSName(item) for item in dns_names]
    import ipaddress
    sans.extend(x509.IPAddress(ipaddress.ip_address(item)) for item in ip_names)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, algorithm=None))
    return cert, key


def _core_operation(action: str, release_id: str, artifact_sha256: str) -> dict:
    return {
        "host_id": HOST_ID, "component_id": COMPONENT_ID, "action": action,
        "release_id": release_id, "artifact_sha256": artifact_sha256,
        "permission": "admin:host-lifecycle:" + action, "policy_revision": 1,
    }


def _lab_core_operations() -> list[dict]:
    """Authorize only the tested M3 lifecycle and its verified M2 rollback."""
    zero_sha = "0" * 64
    return [
        _core_operation("install", MCP_030_RELEASE, MCP_030_BUNDLE_SHA256),
        _core_operation("verify", MCP_030_RELEASE, MCP_030_BUNDLE_SHA256),
        _core_operation("rollback", MCP_M2_PREDECESSOR, MCP_M2_WHEEL_SHA256),
        _core_operation("verify", MCP_M2_PREDECESSOR, MCP_M2_WHEEL_SHA256),
        _core_operation("rollback", "mcp-empty", zero_sha),
        _core_operation("verify", "mcp-empty", zero_sha),
        _core_operation("recover", MCP_030_RELEASE, MCP_030_BUNDLE_SHA256),
    ]


def _lab_mcp_service_environment(secret: str) -> bytes:
    """Keep the package's MCP listener on loopback in the isolated CT."""
    return ("MCP_PUBLIC_URL=https://mc.47flare.com\n"
            "MCP_CORE_URL=https://core.47flare.com\n"
            "MCP_OAUTH_ISSUER=https://mc.47flare.com\n"
            f"MCP_INTROSPECTION_SECRET={secret}\n"
            "MCP_BIND_HOST=127.0.0.1\nMCP_BIND_PORT=18771\n").encode("ascii")


def build_lab_package(bundle_path: Path, output: Path) -> dict:
    # Bind the signed bootstrap manifest to the exact source snapshot. The
    # package builder is run only after the release commit is clean/published.
    try:
        source_commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
            stderr=subprocess.DEVNULL).strip()
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT,
            text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.SubprocessError):
        raise ValueError("lab_source_revision_unavailable") from None
    if not re.fullmatch(r"[0-9a-f]{40,64}", source_commit) or dirty:
        raise ValueError("lab_source_must_be_clean_committed_snapshot")
    bundle_path = bundle_path.resolve(strict=True)
    if not bundle_path.is_file() or hashlib.sha256(bundle_path.read_bytes()).hexdigest() != MCP_030_BUNDLE_SHA256:
        raise ValueError("approved_mcp_bundle_hash_mismatch")
    if output.exists() and any(output.iterdir()):
        raise ValueError("output_must_be_empty")
    request_id = secrets.token_hex(16)
    output.mkdir(parents=True, exist_ok=True)
    package = output / "package" / MANIFEST_ID
    signers = output / "private-signers"
    edge = output / "lab-edge"
    package.mkdir(parents=True)
    signers.mkdir(mode=0o700)
    edge.mkdir(mode=0o700)

    ca_key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                             "47Flare disposable Host Lifecycle lab CA")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, algorithm=None))
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    core_cert, core_key = _certificate(ca_key, ca_cert, "lab-core",
                                       dns_names=("localhost",), ip_names=("127.0.0.1",))
    gateway_cert, gateway_key = _certificate(ca_key, ca_cert, GATEWAY_ID,
        dns_names=("localhost",), ip_names=("127.0.0.1",))
    host_cert, host_key = _certificate(ca_key, ca_cert, HOST_ID,
        dns_names=("localhost",), ip_names=("127.0.0.1",))
    edge_cert, edge_key = _certificate(ca_key, ca_cert, "lab-public-core-origin",
        dns_names=("mc.47flare.com", "core.47flare.com"), ip_names=("127.0.0.1",))

    def cert_pem(value):
        return value.public_bytes(serialization.Encoding.PEM)

    def fp(value):
        return value.fingerprint(hashes.SHA256()).hex()

    lease_key = Ed25519PrivateKey.generate()
    lease_public = lease_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    gateway_fp, host_fp, core_fp = map(fp, (gateway_cert, host_cert, core_cert))
    secret = secrets.token_urlsafe(48)
    operations = _lab_core_operations()
    core_doc = {
        "format": 1, "gateway_id": GATEWAY_ID, "key_id": "lab-core-lease-1",
        "signing_key_file": "/etc/47flare/host-lifecycle/core-lease.key",
        "gateway_endpoint": "https://127.0.0.1:18773",
        "gateway_ca_file": "/etc/47flare/host-lifecycle/ca.pem",
        "gateway_client_certificate": "/etc/47flare/host-lifecycle/core-gateway.pem",
        "gateway_client_private_key": "/etc/47flare/host-lifecycle/core-gateway.key",
        "control_bind": "127.0.0.1", "control_port": 18772,
        "control_server_certificate": "/etc/47flare/host-lifecycle/core-control.pem",
        "control_server_private_key": "/etc/47flare/host-lifecycle/core-control.key",
        "control_client_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "control_peers": [
            {"peer_type": "gateway", "peer_id": GATEWAY_ID,
             "certificate_sha256": gateway_fp},
            {"peer_type": "host", "peer_id": HOST_ID,
             "certificate_sha256": host_fp},
        ],
        "operations": operations,
    }
    gateway_doc = {
        "format": 1, "gateway_id": GATEWAY_ID, "core_peer_id": "core-service",
        "host_id": HOST_ID, "bind": "127.0.0.1", "port": 18773,
        "certificate": "/etc/47flare/host-lifecycle/gateway.pem",
        "private_key": "/etc/47flare/host-lifecycle/gateway.key",
        "client_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "core_fingerprints": [core_fp],
        "core_control_endpoint": "https://127.0.0.1:18772",
        "core_control_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "core_control_certificate": "/etc/47flare/host-lifecycle/gateway-core.pem",
        "core_control_private_key": "/etc/47flare/host-lifecycle/gateway-core.key",
        "host_endpoint": "https://127.0.0.1:18774",
        "host_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "host_certificate": "/etc/47flare/host-lifecycle/gateway.pem",
        "host_private_key": "/etc/47flare/host-lifecycle/gateway.key",
    }
    host_doc = {
        "format": 1, "host_id": HOST_ID, "gateway_id": GATEWAY_ID,
        "bind": "127.0.0.1", "port": 18774,
        "certificate": "/etc/47flare/host-lifecycle/host.pem",
        "private_key": "/etc/47flare/host-lifecycle/host.key",
        "client_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "gateway_fingerprints": [gateway_fp],
        "core_control_endpoint": "https://127.0.0.1:18772",
        "core_control_ca": "/etc/47flare/host-lifecycle/ca.pem",
        "core_control_certificate": "/etc/47flare/host-lifecycle/host-core.pem",
        "core_control_private_key": "/etc/47flare/host-lifecycle/host-core.key",
    }
    core_env = ("CORE_EXTERNAL_OAUTH_ISSUER=https://mc.47flare.com\n"
        "CORE_MCP_RESOURCE_URI=https://mc.47flare.com/mcp\n"
        f"CORE_MCP_INTROSPECTION_SECRET={secret}\n").encode("ascii")
    mcp_env = _lab_mcp_service_environment(secret)

    def json_bytes(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")

    payloads = {
        "lifecycle_agent": (b"#!/usr/bin/python3\nimport sys\n"
            b"sys.path.insert(0, '/opt/47flare-core-standalone/current/app')\n"
            b"from deploy.host_lifecycle.admin_cli import main\nraise SystemExit(main())\n"),
        "runtime_launcher": (b"#!/usr/bin/python3\nimport sys\n"
            b"sys.path.insert(0, '/opt/47flare-core-standalone/current/app')\n"
            b"from deploy.host_lifecycle.runtime import main\nraise SystemExit(main())\n"),
        "mcp_runtime_helper": (ROOT / "deploy/mcp/host_runtime.py").read_bytes(),
        "gateway_public_keys": json_bytes({"format": 1,
            "keys": {"lab-core-lease-1": _b64(lease_public)}}),
        "gateway_config": json_bytes(gateway_doc),
        "host_config": json_bytes(host_doc),
        "core_config": json_bytes(core_doc),
        "transport_ca": ca_pem,
        "core_lease_signing_key": _raw_private(lease_key),
        "core_gateway_certificate": cert_pem(core_cert),
        "core_gateway_private_key": _pem_private(core_key),
        "core_control_certificate": cert_pem(core_cert),
        "core_control_private_key": _pem_private(core_key),
        "gateway_certificate": cert_pem(gateway_cert),
        "gateway_private_key": _pem_private(gateway_key),
        "gateway_core_certificate": cert_pem(gateway_cert),
        "gateway_core_private_key": _pem_private(gateway_key),
        "host_certificate": cert_pem(host_cert),
        "host_private_key": _pem_private(host_key),
        "host_core_certificate": cert_pem(host_cert),
        "host_core_private_key": _pem_private(host_key),
        "mcp_bundle": bundle_path.read_bytes(),
        "systemd_unit": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle.service").read_bytes(),
        "gateway_systemd_unit": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle-gateway.service").read_bytes(),
        "core_control_systemd_unit": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle-core-control.service").read_bytes(),
        "audit_retry_systemd_unit": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle-audit-retry.service").read_bytes(),
        "audit_retry_timer": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle-audit-retry.timer").read_bytes(),
        "systemd_target": (ROOT / "deploy/host_lifecycle/systemd/47flare-host-lifecycle.target").read_bytes(),
        "global_deployment_lock_tmpfiles": GLOBAL_LOCK_TMPFILES_LINE,
        "core_mcp_env": core_env,
        "mcp_service_env": mcp_env,
        "core_mcp_dropin": b"[Service]\nEnvironmentFile=/opt/47flare-core-standalone/instance/mcp-core-oauth.env\n",
    }
    if set(payloads) != set(BOOTSTRAP_TARGETS):
        raise ValueError("lab_package_target_inventory_mismatch")

    target_hashes = {key: hashlib.sha256(value).hexdigest() for key, value in payloads.items()}
    predecessors = {key: () for key in BOOTSTRAP_TARGETS}
    manifest_key = Ed25519PrivateKey.generate()
    approval_key = Ed25519PrivateKey.generate()
    manifest_key_id, approval_key_id = "lab-manifest-v1", "lab-approval-v1"
    unsigned = BootstrapManifest(MANIFEST_ID, source_commit, target_hashes, predecessors,
                                 manifest_key_id, b"")
    manifest_signature = manifest_key.sign(unsigned.signed_bytes())
    signed_manifest = BootstrapManifest(MANIFEST_ID, source_commit, target_hashes,
        predecessors, manifest_key_id, manifest_signature)
    manifest_doc = {
        "manifest_id": signed_manifest.manifest_id,
        "source_commit": signed_manifest.source_commit,
        "target_sha256": dict(signed_manifest.target_sha256),
        "predecessor_sha256": {key: list(value) for key, value in signed_manifest.predecessor_sha256.items()},
        "signing_key_id": manifest_key_id,
        "signature": _b64(manifest_signature),
    }
    (package / "manifest.json").write_bytes(json_bytes(manifest_doc))
    for target_id, data in payloads.items():
        (package / (target_id + ".bin")).write_bytes(data)

    now = int(datetime.now(timezone.utc).timestamp())
    approval_body = {
        "schema": 1, "approval_id": APPROVAL_ID,
        "approval_key_id": approval_key_id,
        "manifest_id": MANIFEST_ID, "source_commit": signed_manifest.source_commit,
        "request_id": request_id, "target_sha256": target_hashes,
        "issued_at": now, "expires_at": now + 600, "nonce": secrets.token_hex(16),
    }
    from deploy.host_lifecycle.bootstrap_contract import FileBootstrapApprovalVerifier
    approval_signature = approval_key.sign(FileBootstrapApprovalVerifier.DOMAIN + json_bytes(approval_body))
    approval_doc = dict(approval_body, signature=_b64(approval_signature))
    (output / "approval.json").write_bytes(json_bytes(approval_doc))
    (output / "trust-public.json").write_bytes(json_bytes({
        "manifest_key_id": manifest_key_id,
        "manifest_public_b64url": _b64(manifest_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        "manifest_fingerprint": hashlib.sha256(manifest_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest(),
        "approval_key_id": approval_key_id,
        "approval_public_b64url": _b64(approval_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        "approval_fingerprint": hashlib.sha256(approval_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest(),
    }))
    for name, key in (("manifest", manifest_key), ("approval", approval_key)):
        (signers / (name + ".key")).write_bytes(_raw_private(key))
    (edge / LAB_EDGE_CERT).write_bytes(cert_pem(edge_cert))
    (edge / LAB_EDGE_KEY).write_bytes(_pem_private(edge_key))
    return {"manifest_id": MANIFEST_ID, "approval_id": APPROVAL_ID,
            "request_id": request_id, "bundle_sha256": MCP_030_BUNDLE_SHA256,
            "target_count": len(payloads), "target_hashes": target_hashes,
            "manifest_key_id": manifest_key_id, "approval_key_id": approval_key_id}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = build_lab_package(args.bundle, args.output)
    except Exception as exc:
        print("LAB_BOOTSTRAP_PACKAGE_FAILED reason=" + type(exc).__name__)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
