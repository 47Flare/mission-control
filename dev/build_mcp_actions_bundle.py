#!/usr/bin/env python3
"""Assemble and reproducibly verify the locked MCP 0.3.0 offline bundle."""
from __future__ import annotations

import argparse
import configparser
import email
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile


LINE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+) --hash=sha256:([0-9a-f]{64})$")
MCP_NAME = "47flare-mission-control-mcp"
LOCK_SHA256 = "db464efb6613f6bdf2c2760f0c9ab0bdc8ff3b4e1af9e73a34dcccdb927ef011"
INSTALLER_LOCK_SHA256 = "2b475318648d74eb0006e6630f4de170e23b91b29dabe691c9019012339b5a9c"
INSTALLER_SHA256 = "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd"
INSTALLER_NAME = "pip"
INSTALLER_VERSION = "25.3"
SOURCE_COMMIT = "f7a1c379c924e046742b0286a3a5c979fdd80095"
SOURCE_BRANCH = "feature/patricia-mcp-installer-tool-wheel-01"
CONSOLE_SCRIPT_SHEBANG = b"#!${VENV}/bin/python\n"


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


def parse_lock(data: bytes, expected_count: int = 30,
               *, require_mcp: bool = True) -> list[tuple[str, str, str, str]]:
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
    if require_mcp and sum(normalize_name(pkg[0]) == MCP_NAME for pkg in packages) != 1:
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


def copy_installer_wheel(source: Path, destination: Path,
                         package: tuple[str, str, str, str]) -> Path:
    name, version, expected_hash, _line = package
    if (normalize_name(name), version, expected_hash) != (
            INSTALLER_NAME, INSTALLER_VERSION, INSTALLER_SHA256):
        fail("installer_lock_pin_mismatch")
    if sha256_file(source) != expected_hash:
        fail("installer_wheel_hash_mismatch")
    if wheel_identity(source) != (INSTALLER_NAME, INSTALLER_VERSION):
        fail("installer_wheel_identity_mismatch")
    target = destination / source.name
    shutil.copyfile(source, target)
    if sha256_file(target) != expected_hash:
        fail("installer_wheel_copy_mismatch")
    return target


def verify_installer_wheelhouse(directory: Path,
                                package: tuple[str, str, str, str]) -> Path:
    entries = list(directory.iterdir())
    if len(entries) != 1:
        fail("installer_wheel_count_mismatch")
    wheel = entries[0]
    if (wheel.is_symlink() or not wheel.is_file() or wheel.suffix != ".whl"
            or wheel_identity(wheel) != (INSTALLER_NAME, INSTALLER_VERSION)
            or sha256_file(wheel) != package[2]):
        fail("installer_wheelhouse_mismatch")
    return wheel


def console_script_entry_points(wheelhouse: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        wheels = sorted(wheelhouse.iterdir(), key=lambda path: path.name)
    except OSError:
        fail("console_script_wheelhouse_unreadable")
    for wheel in wheels:
        if wheel.is_symlink() or not wheel.is_file() or wheel.suffix != ".whl":
            fail("console_script_wheel_invalid")
        try:
            with zipfile.ZipFile(wheel) as archive:
                names = archive.namelist()
                if len(names) != len(set(names)):
                    fail("console_script_wheel_duplicate_members")
                paths = [name for name in names if name.endswith(".dist-info/entry_points.txt")]
                if len(paths) > 1:
                    fail("console_script_entry_points_invalid")
                if not paths:
                    continue
                config = configparser.ConfigParser(interpolation=None)
                config.optionxform = str
                config.read_string(archive.read(paths[0]).decode("utf-8", "strict"))
        except (OSError, zipfile.BadZipFile, UnicodeDecodeError, configparser.Error):
            fail("console_script_entry_points_invalid")
        if not config.has_section("console_scripts"):
            continue
        for script, entry_point in config.items("console_scripts"):
            if (not re.fullmatch(r"[A-Za-z0-9_.+-]+", script)
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_.]*(?:\s*\[[A-Za-z0-9_,. -]+\])?", entry_point.strip())
                    or script in result):
                fail("console_script_entry_points_invalid")
            result[script] = entry_point.strip()
    return dict(sorted(result.items()))


def normalized_console_script_pin(script_path: Path, venv_python: Path,
                                  entry_point: str) -> dict[str, str]:
    if script_path.is_symlink() or not script_path.is_file() or not os.access(script_path, os.X_OK):
        fail("console_script_file_invalid")
    try:
        data = script_path.read_bytes()
    except OSError:
        fail("console_script_file_unreadable")
    shebang = b"#!" + os.fsencode(str(venv_python)) + b"\n"
    if not data.startswith(shebang) or len(data) > 1024 * 1024:
        fail("console_script_shebang_invalid")
    normalized = CONSOLE_SCRIPT_SHEBANG + data[len(shebang):]
    return {
        "entry_point": entry_point,
        "normalized_sha256": hashlib.sha256(normalized).hexdigest(),
    }


def _remove_installer_from_test_venv(venv: Path) -> None:
    site = venv / "lib/python3.11/site-packages"
    for pattern in ("pip", "pip-*.dist-info", "setuptools", "setuptools-*.dist-info",
                    "wheel", "wheel-*.dist-info", "_distutils_hack", "distutils-precedence.pth"):
        for item in site.glob(pattern):
            if item.is_symlink():
                fail("console_script_installer_symlink")
            if item.is_dir():
                shutil.rmtree(item)
            elif item.is_file():
                item.unlink()
    for name in ("pip", "pip3", "pip3.11", "easy_install", "easy_install-3.11"):
        item = venv / "bin" / name
        if item.is_symlink() or (item.exists() and not item.is_file()):
            fail("console_script_installer_path_invalid")
        item.unlink(missing_ok=True)
    if any(path.name.lower().endswith((".pth", ".egg-link")) for path in site.iterdir()):
        fail("console_script_import_hook_present")


def verify_installer_version(venv_python: Path, venv: Path) -> None:
    try:
        result = subprocess.run([str(venv_python), "-m", "pip", "--version"],
                                check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        fail("console_script_installer_unavailable")
    match = re.fullmatch(r"pip 25\.3 from (.+) \(python 3\.11\)\s*", result.stdout or "")
    expected = venv / "lib/python3.11/site-packages/pip"
    if not match or Path(match.group(1)).resolve(strict=False) != expected.resolve(strict=False):
        fail("console_script_installer_version_mismatch")


def expected_venv_bin_entries(console_scripts: set[str]) -> set[str]:
    # CPython 3.11's ensurepip layout includes the PowerShell activation script
    # even on Linux; keep the inventory exact while allowing standard venv files.
    return set(console_scripts) | {
        "activate", "activate.csh", "activate.fish", "Activate.ps1",
        "python", "python3", "python3.11",
    }


def build_console_script_pins(python: str, wheelhouse: Path, runtime_lock: Path,
                              installer_wheelhouse: Path, installer_lock: Path) -> dict[str, dict[str, str]]:
    """Install the exact locked wheels with pip 25.3 and pin generated wrappers."""
    expected = console_script_entry_points(wheelhouse)
    with tempfile.TemporaryDirectory(prefix="mcp-console-script-provenance-") as temp:
        venv = Path(temp) / "venv"
        try:
            subprocess.run([python, "-m", "venv", str(venv)], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except (OSError, subprocess.CalledProcessError):
            fail("console_script_venv_create_failed")
        venv_python = venv / "bin" / "python"
        if not venv_python.is_file():
            fail("console_script_venv_python_missing")
        env = os.environ.copy()
        env.update({"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INDEX": "1",
                    "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})
        commands = [
            [str(venv_python), "-m", "pip", "install", "--no-index", "--find-links",
             str(installer_wheelhouse), "--no-deps", "--require-hashes", "--no-compile",
             "-r", str(installer_lock)],
            [str(venv_python), "-m", "pip", "install", "--no-index", "--find-links",
             str(wheelhouse), "--require-hashes", "--no-compile", "-r", str(runtime_lock)],
            [str(venv_python), "-m", "pip", "check"],
        ]
        for index, command in enumerate(commands):
            try:
                subprocess.run(command, check=True, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
            except (OSError, subprocess.CalledProcessError):
                fail("console_script_runtime_install_failed")
            if index < 2:
                verify_installer_version(venv_python, venv)
        _remove_installer_from_test_venv(venv)
        bin_dir = venv / "bin"
        allowed = expected_venv_bin_entries(set(expected))
        try:
            actual = {path.name for path in bin_dir.iterdir()}
        except OSError:
            fail("console_script_bin_unreadable")
        if actual != allowed:
            safe_name = lambda value: re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}", value) is not None
            extras = sorted(name for name in actual - allowed if safe_name(name))[:16]
            missing = sorted(name for name in allowed - actual if safe_name(name))[:16]
            fail("console_script_bin_inventory_mismatch"
                 + " extra_count=" + str(len(actual - allowed))
                 + " missing_count=" + str(len(allowed - actual))
                 + " extra_names=" + ",".join(extras)
                 + " missing_names=" + ",".join(missing))
        return {
            script: normalized_console_script_pin(bin_dir / script, venv_python, entry)
            for script, entry in expected.items()
        }


def build_twice(builder_checkout: Path, wheelhouse: Path, lockfile: Path,
                output_dir: Path, release: str, commit: str, branch: str,
                python: str, installer_wheelhouse: Path | None = None,
                installer_lockfile: Path | None = None) -> tuple[Path, Path, dict]:
    builder = builder_checkout / "deploy" / "mcp" / "build_bundle.py"
    if not builder.is_file() or not lockfile.is_file():
        fail("builder_or_lock_missing")
    if (installer_wheelhouse is None) != (installer_lockfile is None):
        fail("installer_arguments_incomplete")
    output_dir.mkdir(parents=True, exist_ok=True)
    bundles = [output_dir / "mcp-actions-a.tar.gz", output_dir / "mcp-actions-b.tar.gz"]
    manifests = []
    for output in bundles:
        try:
            command = [
                python, str(builder), "--wheelhouse", str(wheelhouse),
                "--output", str(output), "--release", release,
                "--commit", commit, "--branch", branch, "--lockfile", str(lockfile),
            ]
            if installer_wheelhouse is not None and installer_lockfile is not None:
                command.extend([
                    "--installer-wheelhouse", str(installer_wheelhouse),
                    "--installer-lockfile", str(installer_lockfile),
                ])
            subprocess.run(command, check=True, cwd=builder_checkout, stdout=subprocess.PIPE,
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
    parser.add_argument("--branch", default="feature/patricia-mcp-installer-tool-wheel-01")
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
    installer_lock = (args.builder_checkout / "deploy" / "mcp" /
                      "requirements-linux-cp311-installer.lock").resolve()
    if sha256_file(installer_lock) != INSTALLER_LOCK_SHA256:
        fail("installer_lock_hash_mismatch")
    installer_packages = parse_lock(installer_lock.read_bytes(), expected_count=1,
                                     require_mcp=False)
    installer_entry = installer_packages[0]
    if (normalize_name(installer_entry[0]), installer_entry[1], installer_entry[2]) != (
            INSTALLER_NAME, INSTALLER_VERSION, INSTALLER_SHA256):
        fail("installer_lock_pin_mismatch")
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
    installer_wheelhouse = args.output_dir / "installer-wheelhouse"
    if installer_wheelhouse.exists() or installer_wheelhouse.is_symlink():
        if (installer_wheelhouse.is_symlink() or not installer_wheelhouse.is_dir()
                or any(installer_wheelhouse.iterdir())):
            fail("installer_wheelhouse_not_empty")
    else:
        installer_wheelhouse.mkdir(parents=True)
    temporary_installer_lock = args.output_dir / "installer-only.lock"
    temporary_installer_lock.write_text(installer_entry[3] + "\n", encoding="utf-8")
    try:
        subprocess.run([
            args.python, "-m", "pip", "download", "--disable-pip-version-check",
            "--require-hashes", "--only-binary=:all:", "--no-deps",
            "--dest", str(installer_wheelhouse), "-r", str(temporary_installer_lock),
        ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except subprocess.CalledProcessError:
        fail("installer_locked_download_failed")
    finally:
        temporary_installer_lock.unlink(missing_ok=True)
    installer_wheel = verify_installer_wheelhouse(installer_wheelhouse, installer_entry)
    console_scripts_a = build_console_script_pins(
        args.python, args.wheelhouse, args.lockfile, installer_wheelhouse, installer_lock)
    console_scripts_b = build_console_script_pins(
        args.python, args.wheelhouse, args.lockfile, installer_wheelhouse, installer_lock)
    if console_scripts_a != console_scripts_b:
        fail("console_script_outputs_not_reproducible")
    bundle, manifest_path, manifest = build_twice(
        args.builder_checkout, args.wheelhouse, args.lockfile, args.output_dir,
        args.release, args.commit, args.branch, args.python,
        installer_wheelhouse, installer_lock)
    provenance = {
        "format": 1,
        "source_commit": args.commit,
        "release": args.release,
        "lock_sha256": sha256_file(args.lockfile),
        "wheel_count": len(packages),
        "bundle_sha256": sha256_file(bundle),
        "manifest_sha256": sha256_file(manifest_path),
        "mcp_wheel_sha256": sha256_file(mcp),
        "installer_lock_sha256": sha256_file(installer_lock),
        "installer_wheel_sha256": sha256_file(installer_wheel),
        "installer_only": True,
        "installer_version": INSTALLER_VERSION,
        "console_scripts": console_scripts_a,
        "console_script_shebang_normalization": CONSOLE_SCRIPT_SHEBANG.decode("ascii").rstrip("\n"),
        "console_script_outputs_reproducible": True,
        "bundle_reproducible": True,
        "artifact_attestation": False,
        "manifest_files": manifest["files"],
    }
    (args.output_dir / "provenance-bundle.json").write_text(
        json.dumps(provenance, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    print("MCP_ACTIONS_BUNDLE_VERIFIED wheel_count=30 installer_tools=1 console_scripts="
          + str(len(console_scripts_a)) + " reproducible=true bundle_sha256="
          + provenance["bundle_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
