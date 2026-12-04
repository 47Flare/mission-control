#!/usr/bin/env python3
"""Assemble and reproducibly verify the locked MCP 0.3.0 offline bundle."""
from __future__ import annotations

import argparse
import email
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import zipfile


LINE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+) --hash=sha256:([0-9a-f]{64})$")
MCP_NAME = "47flare-mission-control-mcp"
LOCK_SHA256 = "db464efb6613f6bdf2c2760f0c9ab0bdc8ff3b4e1af9e73a34dcccdb927ef011"
SOURCE_COMMIT = "07b618f7906622cc89cd8e084188eaa9c4c5c649"
SOURCE_BRANCH = "feature/patricia-linux-artifact-lock"


def fail(code: str) -> "NoReturn":
    raise SystemExit("mcp_actions_bundle_" + code)


def normalize_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_lock(data: bytes, expected_count: int = 30) -> list[tuple[str, str, str, str]]:
    try:
        lines = data.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError:
        fail("lock_encoding_invalid")
    packages: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in lines:
        if not line or line.startswith("#"):
            continue
        match = LINE.fullmatch(line)
        if not match:
            fail("lock_line_invalid")
        name, version, digest = match.groups()
        key = (normalize_name(name), version)
        if key in seen:
            fail("lock_duplicate")
        seen.add(key)
        packages.append((name, version, digest, line))
    if len(packages) != expected_count:
        fail("lock_count_mismatch")
    if sum(normalize_name(pkg[0]) == MCP_NAME for pkg in packages) != 1:
        fail("mcp_lock_entry_invalid")
    return packages


def wheel_identity(path: Path) -> tuple[str, str]:
    if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
        fail("wheel_invalid")
    try:
        with zipfile.ZipFile(path) as archive:
            candidates = [p for p in archive.namelist() if p.endswith(".dist-info/METADATA")]
            if len(candidates) != 1:
                fail("wheel_metadata_invalid")
            metadata = email.message_from_bytes(archive.read(candidates[0]))
            name, version = metadata.get("Name"), metadata.get("Version")
            if not name or not version:
                fail("wheel_metadata_invalid")
            return normalize_name(name), version
    except (OSError, zipfile.BadZipFile):
        fail("wheel_unreadable")


def copy_mcp_wheel(source: Path, destination: Path, packages: list[tuple[str, str, str, str]]) -> Path:
    entry = next((p for p in packages if normalize_name(p[0]) == MCP_NAME), None)
    if entry is None:
        fail("mcp_lock_entry_missing")
    name, version, expected_hash, _ = entry
    if sha256_file(source) != expected_hash:
        fail("mcp_wheel_hash_mismatch")
    if wheel_identity(source) != (MCP_NAME, version):
        fail("mcp_wheel_identity_mismatch")
    filename = f"47flare_mission_control_mcp-{version}-py3-none-any.whl"
    target = destination / filename
    shutil.copyfile(source, target)
    if sha256_file(target) != expected_hash:
        fail("mcp_wheel_copy_mismatch")
    return target


def verify_wheelhouse(directory: Path, packages: list[tuple[str, str, str, str]]) -> None:
    expected = {(normalize_name(name), version): digest for name, version, digest, _ in packages}
    actual: dict[tuple[str, str], str] = {}
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
            fail("wheelhouse_member_invalid")
        identity = wheel_identity(path)
        digest = sha256_file(path)
        if identity not in expected or expected[identity] != digest or identity in actual:
            fail("wheelhouse_package_mismatch")
        actual[identity] = digest
    if actual != expected:
        fail("wheelhouse_incomplete")


def build_twice(builder_checkout: Path, wheelhouse: Path, lockfile: Path,
                output_dir: Path, release: str, commit: str, branch: str,
                python: str) -> tuple[Path, Path, dict]:
    builder = builder_checkout / "deploy" / "mcp" / "build_bundle.py"
    if not builder.is_file() or not lockfile.is_file():
        fail("builder_or_lock_missing")
    output_dir.mkdir(parents=True, exist_ok=True)
    bundles = [output_dir / "mcp-actions-a.tar.gz", output_dir / "mcp-actions-b.tar.gz"]
    manifests = []
    for output in bundles:
        try:
            subprocess.run([
                python, str(builder), "--wheelhouse", str(wheelhouse),
                "--output", str(output), "--release", release,
                "--commit", commit, "--branch", branch, "--lockfile", str(lockfile),
            ], check=True, cwd=builder_checkout, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
        except subprocess.CalledProcessError:
            fail("bundle_builder_failed")
        manifest_path = output.with_suffix(output.suffix + ".manifest.json")
        try:
            with tarfile.open(output, "r:gz") as archive:
                members = [member for member in archive.getmembers() if member.name == "manifest.json"]
                if len(members) != 1 or not members[0].isfile():
                    fail("bundle_manifest_invalid")
                stream = archive.extractfile(members[0])
                if stream is None:
                    fail("bundle_manifest_invalid")
                manifest = json.loads(stream.read().decode("utf-8", "strict"))
        except (OSError, tarfile.TarError, UnicodeDecodeError, json.JSONDecodeError):
            fail("bundle_manifest_invalid")
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        manifests.append(manifest)
    if sha256_file(bundles[0]) != sha256_file(bundles[1]) or manifests[0] != manifests[1]:
        fail("bundle_not_reproducible")
    if manifests[0].get("source_commit") != commit or manifests[0].get("release") != release:
        fail("bundle_manifest_mismatch")
    return bundles[0], bundles[0].with_suffix(bundles[0].suffix + ".manifest.json"), manifests[0]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lockfile", required=True, type=Path)
    parser.add_argument("--mcp-wheel", required=True, type=Path)
    parser.add_argument("--wheelhouse", required=True, type=Path)
    parser.add_argument("--builder-checkout", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--python", required=True)
    parser.add_argument("--release", default="mcp-07b618f")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--branch", default="feature/patricia-linux-artifact-lock")
    args = parser.parse_args()
    expected_lock = (args.builder_checkout / "deploy" / "mcp" /
                     "requirements-linux-cp311-actions.lock").resolve()
    if args.lockfile.resolve() != expected_lock:
        fail("lock_source_mismatch")
    if sha256_file(args.lockfile) != LOCK_SHA256:
        fail("lock_hash_mismatch")
    if args.commit != SOURCE_COMMIT or args.branch != SOURCE_BRANCH:
        fail("source_pin_mismatch")
    packages = parse_lock(args.lockfile.read_bytes())
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if args.wheelhouse.exists():
        if any(args.wheelhouse.iterdir()):
            fail("wheelhouse_not_empty")
    else:
        args.wheelhouse.mkdir(parents=True)
    mcp = copy_mcp_wheel(args.mcp_wheel, args.wheelhouse, packages)
    without_mcp = [p[3] for p in packages if normalize_name(p[0]) != MCP_NAME]
    temporary_lock = args.output_dir / "requirements-without-mcp.lock"
    temporary_lock.write_text("\n".join(without_mcp) + "\n", encoding="utf-8")
    try:
        subprocess.run([
            args.python, "-m", "pip", "download", "--disable-pip-version-check",
            "--require-hashes", "--only-binary=:all:", "--no-deps",
            "--dest", str(args.wheelhouse), "-r", str(temporary_lock),
        ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except subprocess.CalledProcessError:
        fail("locked_download_failed")
    finally:
        temporary_lock.unlink(missing_ok=True)
    verify_wheelhouse(args.wheelhouse, packages)
    bundle, manifest_path, manifest = build_twice(
        args.builder_checkout, args.wheelhouse, args.lockfile, args.output_dir,
        args.release, args.commit, args.branch, args.python)
    provenance = {
        "format": 1,
        "source_commit": args.commit,
        "release": args.release,
        "lock_sha256": sha256_file(args.lockfile),
        "wheel_count": len(packages),
        "bundle_sha256": sha256_file(bundle),
        "manifest_sha256": sha256_file(manifest_path),
        "mcp_wheel_sha256": sha256_file(mcp),
        "bundle_reproducible": True,
        "artifact_attestation": False,
        "manifest_files": manifest["files"],
    }
    (args.output_dir / "provenance-bundle.json").write_text(
        json.dumps(provenance, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    print("MCP_ACTIONS_BUNDLE_VERIFIED wheel_count=30 reproducible=true bundle_sha256=" + provenance["bundle_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
