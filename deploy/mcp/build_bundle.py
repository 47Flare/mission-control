#!/usr/bin/env python3
"""Build a deterministic, hash-locked CPython 3.11 Linux MCP bundle."""
from __future__ import annotations

import argparse
import email
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "deploy/mcp/requirements-linux-cp311.lock"
SERVICE = ROOT / "deploy/mcp/47flare-mission-control-mcp.service"
SAFE_RELEASE = re.compile(r"mcp-[0-9a-f]{7,40}\Z")
SAFE_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
REQ_LINE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+) --hash=sha256:([0-9a-f]{64})$")
PINNED_INSTALLER_NAME = "pip"
PINNED_INSTALLER_VERSION = "25.3"
PINNED_INSTALLER_SHA256 = "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd"


class BundleError(ValueError):
    pass


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _lock_bytes(lock_file: Path | None) -> bytes:
    candidate = LOCK if lock_file is None else lock_file
    try:
        candidate = candidate if candidate.is_absolute() else ROOT / candidate
        candidate = Path(os.path.abspath(candidate))
        base = Path(os.path.abspath(ROOT / "deploy/mcp"))
        relative = candidate.relative_to(base)
    except (OSError, ValueError):
        raise BundleError("lockfile_path_invalid") from None
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise BundleError("lockfile_symlink_invalid")
    if not current.is_file():
        raise BundleError("lockfile_invalid")
    if not re.fullmatch(r"requirements-linux-cp311(?:-[a-z0-9-]+)?\.lock", current.name):
        raise BundleError("lockfile_name_invalid")
    return current.read_bytes()


def _installer_files(wheelhouse: Path | None, lock_file: Path | None) -> dict[str, bytes]:
    """Return the optional, separately locked install-tool wheel files."""
    if wheelhouse is None and lock_file is None:
        return {}
    if wheelhouse is None or lock_file is None:
        raise BundleError("installer_wheelhouse_and_lock_required")
    if wheelhouse.is_symlink() or not wheelhouse.is_dir():
        raise BundleError("installer_wheelhouse_invalid")
    lock_data = _lock_bytes(lock_file)
    requirements = []
    for line in lock_data.decode("utf-8", "strict").splitlines():
        if not line or line.startswith("#"):
            continue
        match = REQ_LINE.fullmatch(line)
        if not match:
            raise BundleError("installer_lock_line_invalid")
        name, version, expected_digest = match.groups()
        requirements.append((re.sub(r"[-_.]+", "-", name).lower(), version, expected_digest))
    if requirements != [(PINNED_INSTALLER_NAME, PINNED_INSTALLER_VERSION,
                         PINNED_INSTALLER_SHA256)]:
        raise BundleError("installer_lock_pin_mismatch")
    wheel_files = list(wheelhouse.iterdir())
    if len(wheel_files) != 1:
        raise BundleError("installer_wheel_count_mismatch")
    wheel = wheel_files[0]
    if (wheel.is_symlink() or not wheel.is_file()
            or wheel.name != "pip-25.3-py3-none-any.whl"):
        raise BundleError("installer_wheel_invalid")
    data = wheel.read_bytes()
    if digest(data) != PINNED_INSTALLER_SHA256:
        raise BundleError("installer_wheel_hash_mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
            if len(names) != len(set(names)) or len(metadata) != 1:
                raise BundleError("installer_wheel_metadata_invalid")
            parsed = email.message_from_bytes(archive.read(metadata[0]))
            if (re.sub(r"[-_.]+", "-", parsed.get("Name", "")).lower(),
                    parsed.get("Version")) != (PINNED_INSTALLER_NAME, PINNED_INSTALLER_VERSION):
                raise BundleError("installer_wheel_identity_mismatch")
    except (OSError, zipfile.BadZipFile):
        raise BundleError("installer_wheel_invalid") from None
    return {
        "installer-requirements.lock": lock_data,
        "installer-wheelhouse/" + wheel.name: data,
    }


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True).stdout.strip()


def build(wheel_dir: Path, output: Path, release: str,
          source_commit: str, source_branch: str,
          lock_file: Path | None = None,
          installer_wheel_dir: Path | None = None,
          installer_lock_file: Path | None = None) -> dict:
    if not SAFE_RELEASE.fullmatch(release) or not SAFE_COMMIT.fullmatch(source_commit):
        raise BundleError("release_or_commit_invalid")
    if _git("rev-parse", "HEAD") != source_commit or _git("branch", "--show-current") != source_branch:
        raise BundleError("source_checkout_mismatch")
    if _git("status", "--porcelain"):
        raise BundleError("source_worktree_dirty")
    if not wheel_dir.is_dir() or wheel_dir.is_symlink():
        raise BundleError("wheelhouse_invalid")
    expected = {}
    lock_data = _lock_bytes(lock_file)
    for line in lock_data.decode("utf-8", "strict").splitlines():
        if not line or line.startswith("#"):
            continue
        match = REQ_LINE.fullmatch(line)
        if not match:
            raise BundleError("lockfile_line_invalid")
        name, version, sha = match.groups()
        key = (re.sub(r"[-_.]+", "-", name).lower(), version)
        if key in expected:
            raise BundleError("lockfile_duplicate_requirement")
        expected[key] = sha
    files = {
        "requirements.lock": lock_data,
        "47flare-mission-control-mcp.service": SERVICE.read_bytes(),
    }
    files.update(_installer_files(installer_wheel_dir, installer_lock_file))
    found = {}
    for wheel in sorted(wheel_dir.iterdir(), key=lambda item: item.name):
        if wheel.is_symlink() or not wheel.is_file() or wheel.suffix != ".whl":
            raise BundleError("wheelhouse_member_invalid")
        data = wheel.read_bytes()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            metadata_paths = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
            if len(metadata_paths) != 1:
                raise BundleError("wheel_metadata_invalid")
            metadata = email.message_from_bytes(archive.read(metadata_paths[0]))
        package_name = metadata.get("Name")
        package_version = metadata.get("Version")
        if not package_name or not package_version:
            raise BundleError("wheel_metadata_invalid")
        key = (re.sub(r"[-_.]+", "-", package_name).lower(), package_version)
        if key not in expected or expected[key] != digest(data) or key in found:
            raise BundleError("wheel_hash_or_lock_mismatch")
        found[key] = wheel.name
        files["wheelhouse/" + wheel.name] = data
    if set(found) != set(expected):
        raise BundleError("wheelhouse_does_not_match_lock")
    manifest = {
        "format": 1,
        "source_branch": source_branch,
        "source_commit": source_commit,
        "release": release,
        "python": "3.11",
        "platform": "linux-x86_64-glibc-2.36",
        "files": {name: digest(data) for name, data in sorted(files.items())},
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, data in [("manifest.json", manifest_bytes), *sorted(files.items())]:
                    path = PurePosixPath(name)
                    if path.is_absolute() or ".." in path.parts or "\\" in name:
                        raise BundleError("bundle_path_invalid")
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = 0o600 if name == "manifest.json" else 0o644
                    info.mtime = 0
                    archive.addfile(info, io.BytesIO(data))
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheelhouse", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--branch", required=True)
    parser.add_argument("--lockfile", type=Path, default=LOCK,
                        help="lock hash path under deploy/mcp (default: read-only M2 lock)")
    parser.add_argument("--installer-wheelhouse", type=Path,
                        help="optional directory with only the pinned pip installer wheel")
    parser.add_argument("--installer-lockfile", type=Path,
                        help="optional separate lock for the pip installer tool")
    args = parser.parse_args()
    try:
        manifest = build(args.wheelhouse, args.output, args.release,
                         args.commit, args.branch, args.lockfile,
                         args.installer_wheelhouse, args.installer_lockfile)
    except (BundleError, OSError, subprocess.SubprocessError, zipfile.BadZipFile):
        print("MCP_BUNDLE_BUILD_FAILED")
        return 1
    print("MCP_BUNDLE_BUILT release=" + manifest["release"]
          + " source_commit=" + manifest["source_commit"]
          + " files=" + str(len(manifest["files"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
