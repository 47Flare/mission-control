#!/usr/bin/env python3
"""Build and install only the exact wheel targets pinned in the manifest."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib
import zipfile

from importlib import metadata
from packaging.requirements import Requirement


def fail(code: str) -> None:
    raise SystemExit(code)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def wheel_payload_manifest(path: Path) -> dict[str, str]:
    """Fingerprint wheel members excluding RECORD and ZIP container metadata."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                fail("linux_provenance_wheel_duplicate_members")
            record_names = [name for name in names if name.endswith(".dist-info/RECORD")]
            if len(record_names) != 1:
                fail("linux_provenance_wheel_record_invalid")
            rows = {name: hashlib.sha256(archive.read(name)).hexdigest()
                    for name in names if name != record_names[0] and not name.endswith("/")}
    except (OSError, zipfile.BadZipFile, RuntimeError):
        fail("linux_provenance_wheel_unreadable")
    return dict(sorted(rows.items()))


def wheel_payload_sha256(path: Path) -> str:
    rows = wheel_payload_manifest(path)
    return hashlib.sha256(json.dumps(sorted(rows.items()), separators=(",", ":"), ensure_ascii=True)
                          .encode("ascii")).hexdigest()


def wheel_metadata_diagnostic(path: Path) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(path) as archive:
            names = [name for name in archive.namelist()
                     if name.endswith(".dist-info/METADATA")]
            if len(names) != 1:
                fail("linux_provenance_wheel_metadata_invalid")
            data = archive.read(names[0])
    except (OSError, zipfile.BadZipFile, RuntimeError):
        fail("linux_provenance_wheel_unreadable")
    normalized = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest(), hashlib.sha256(normalized).hexdigest()


def run(argv: list[str], *, cwd: Path, output: Path | None = None) -> None:
    try:
        subprocess.run(argv, cwd=cwd, check=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, timeout=600,
                       env=os.environ.copy())
    except (OSError, subprocess.SubprocessError):
        fail("linux_provenance_subprocess_failed")


def verify_checkout(source: Path, expected_commit: str) -> str:
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source,
                                capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=source,
                               capture_output=True, text=True, check=True).stdout
        indexed = subprocess.run(["git", "ls-files", "--stage"], cwd=source,
                                 capture_output=True, text=True, check=True).stdout
        tracked = subprocess.run(["git", "ls-files", "-z"], cwd=source,
                                 capture_output=True, check=True).stdout.split(b"\0")
    except (OSError, subprocess.SubprocessError):
        fail("linux_provenance_checkout_integrity_unavailable")
    if commit != expected_commit or dirty or any(
            line.startswith("160000 ") for line in indexed.splitlines()):
        fail("linux_provenance_checkout_not_self_contained")
    for raw_path in tracked:
        if not raw_path:
            continue
        try:
            path = source / os.fsdecode(raw_path)
            info = path.lstat()
            if not path.resolve(strict=True).is_relative_to(source):
                fail("linux_provenance_checkout_path_invalid")
            if not path.is_symlink() and info.st_size <= 1024 * 1024:
                with path.open("rb") as stream:
                    header = stream.read(128)
                if header.startswith(b"version https://git-lfs.github.com/spec/v1"):
                    fail("linux_provenance_lfs_pointer_rejected")
        except OSError:
            fail("linux_provenance_checkout_path_invalid")
    return commit


def verify_build_environment(project: Path, locked_tools: dict[str, str],
                             installed_tools: dict[str, str] | None = None) -> None:
    try:
        build_system = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))[
            "build-system"]
        requirements = [Requirement(value) for value in build_system["requires"]]
    except (OSError, UnicodeError, KeyError, TypeError, tomllib.TOMLDecodeError, ValueError):
        fail("linux_provenance_build_system_invalid")
    versions = installed_tools or {}
    if installed_tools is None:
        try:
            versions = {name: metadata.version(name) for name in locked_tools}
        except metadata.PackageNotFoundError:
            fail("linux_provenance_build_tool_missing")
    if any(versions.get(name) != version for name, version in locked_tools.items()):
        fail("linux_provenance_build_tool_version_mismatch")
    for requirement in requirements:
        name = requirement.name.lower().replace("_", "-")
        locked = locked_tools.get(name)
        if locked is None or (requirement.specifier and locked not in requirement.specifier):
            fail("linux_provenance_build_requirement_unpinned")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--targets-root", required=True, type=Path)
    parser.add_argument("--verifier", required=True, type=Path)
    parser.add_argument("--build-python", required=True)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--output-json", type=Path)
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("linux_provenance_manifest_invalid")
    if manifest.get("format") != 1 or len(manifest.get("targets", [])) != 4:
        fail("linux_provenance_manifest_invalid")
    locked_tools = manifest.get("build_tool_versions")
    if locked_tools != {"pip": "25.3", "setuptools": "84.2.1", "wheel": "0.48.0"}:
        fail("linux_provenance_build_tool_lock_invalid")
    args.output_root.mkdir(mode=0o700, parents=True, exist_ok=False)
    results = []
    for target in manifest["targets"]:
        name = target["name"]
        source = (args.targets_root / name).resolve(strict=True)
        if not source.is_relative_to(args.targets_root.resolve(strict=True)):
            fail("linux_provenance_target_path_invalid")
        commit = verify_checkout(source, target["source_commit"])
        project = (source / target["project_dir"]).resolve(strict=True)
        if not project.is_relative_to(source) or not (project / "pyproject.toml").is_file():
            fail("linux_provenance_project_path_invalid")
        verify_build_environment(project, locked_tools)
        build_dirs = [args.output_root / f"wheelhouse-{name}-a",
                      args.output_root / f"wheelhouse-{name}-b"]
        builds = []
        for wheelhouse in build_dirs:
            wheelhouse.mkdir(mode=0o700)
            run([args.build_python, "-m", "pip", "wheel", "--disable-pip-version-check",
                 "--no-build-isolation", "--no-deps", "--wheel-dir", str(wheelhouse),
                 str(project)], cwd=source)
            built = list(wheelhouse.glob("*.whl"))
            if len(built) != 1:
                fail("linux_provenance_wheel_count_mismatch:" + name)
            builds.append(built[0])
        actual_wheel_sha = sha256(builds[0])
        repeat_wheel_sha = sha256(builds[1])
        if actual_wheel_sha != repeat_wheel_sha:
            fail("linux_provenance_wheel_not_reproducible:" + name
                 + ":first=" + actual_wheel_sha + ":second=" + repeat_wheel_sha)
        if actual_wheel_sha != target["wheel_sha256"]:
            actual_payload_sha = wheel_payload_sha256(builds[0])
            expected_payload_sha = target.get("payload_sha256", "")
            payload_status = "match" if actual_payload_sha == expected_payload_sha else "mismatch"
            actual_members = wheel_payload_manifest(builds[0])
            expected_members = target.get("payload_members", {})
            differing_members = sorted(
                name + ":" + str(actual_members.get(name, "missing"))
                for name in set(actual_members) | set(expected_members)
                if actual_members.get(name) != expected_members.get(name))
            metadata_raw_sha, metadata_normalized_sha = wheel_metadata_diagnostic(builds[0])
            expected_metadata_normalized_sha = target.get("metadata_normalized_sha256", "")
            metadata_normalization = (
                "match" if metadata_normalized_sha == expected_metadata_normalized_sha
                else "mismatch")
            fail("linux_provenance_wheel_sha256_mismatch:" + name
                 + ":actual=" + actual_wheel_sha
                 + ":expected=" + target["wheel_sha256"]
                 + ":payload=" + payload_status
                 + ":payload_sha256=" + actual_payload_sha
                 + ":differing_members=" + ",".join(differing_members[:16])
                 + ":metadata_raw_sha256=" + metadata_raw_sha
                 + ":metadata_normalized=" + metadata_normalization)
        install_root = args.output_root / f"venv-{name}"
        command = [sys.executable, str(args.verifier), "--wheel", str(builds[0]),
                   "--expected-wheel-sha256", target["wheel_sha256"],
                   "--distribution", target["distribution"], "--version", target["version"],
                   "--install-root", str(install_root)]
        for script in target["console_scripts"]:
            command.extend(["--console-script", script])
        try:
            checked = subprocess.run(command, cwd=source, check=True, capture_output=True,
                                     text=True, timeout=600)
            result = json.loads(checked.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            fail("linux_provenance_install_verification_failed")
        if (result.get("wheel_sha256") != target["wheel_sha256"]
                or result.get("payload_sha256") != target.get("payload_sha256")
                or result.get("distribution") != target["distribution"]
                or result.get("version") != target["version"]
                or result.get("generated_console_scripts_verified") != target["console_scripts"]):
            fail("linux_provenance_result_mismatch")
        results.append({"name": name, "source_commit": commit,
                        "repeat_build_match": True, **result})
    core_test = (args.targets_root / "core-policy-test").resolve(strict=True)
    core_commit = manifest.get("core_policy_test_commit")
    core_commit = verify_checkout(core_test, core_commit)
    report = {"status": "linux_artifact_targets_verified",
              "targets": results, "core_policy_test_commit": core_commit}
    encoded = json.dumps(report, sort_keys=True) + "\n"
    if args.output_json:
        args.output_json.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        args.output_json.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
