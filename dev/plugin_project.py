"""Resolve the build directory for an approved plugin project.

The deploy helper accepts a project directory, never a build command. Nested
projects are an explicit host-maintained allowlist so the caller cannot select
arbitrary source trees from a repository.
"""
from __future__ import annotations

import argparse
import email.parser
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
import json
import tomllib
import zipfile


APPROVED_SUBDIRECTORIES = {"domain-watcher": "domain_watcher"}


def _normalized_relative_path(raw: str) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError("project_path_invalid")
    value = raw.replace("\\", "/")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise ValueError("project_path_absolute")
    if value.endswith("/"):
        value = value[:-1]
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        if value == ".":
            return "."
        raise ValueError("project_path_traversal")
    if any(not re.fullmatch(r"[A-Za-z0-9._-]+", part) for part in parts):
        raise ValueError("project_path_invalid")
    return "/".join(parts)


def resolve_project_dir(checkout: Path, plugin_id: str, project_path: str = ".") -> Path:
    """Return a contained, existing build directory from an authorized checkout."""
    if not isinstance(plugin_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", plugin_id):
        raise ValueError("plugin_id_invalid")
    relative = _normalized_relative_path(project_path)
    if relative != "." and APPROVED_SUBDIRECTORIES.get(plugin_id) != relative:
        raise ValueError("project_path_not_approved")

    root = checkout.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("checkout_invalid")
    candidate = root if relative == "." else root.joinpath(*PurePosixPath(relative).parts)
    # Check every component before resolving: junctions and symlinks are not
    # allowed even when they happen to point back inside the checkout.
    current = root
    for part in (() if relative == "." else PurePosixPath(relative).parts):
        current = current / part
        try:
            attributes = getattr(current.lstat(), "st_file_attributes", 0)
        except FileNotFoundError:
            attributes = 0
        if current.is_symlink() or attributes & 0x400:
            raise ValueError("project_path_reparse_point")
    resolved = candidate.resolve(strict=True)
    try:
        if os.path.commonpath((str(root), str(resolved))) != str(root):
            raise ValueError("project_path_escape")
    except ValueError:
        raise ValueError("project_path_escape") from None
    if not resolved.is_dir() or not (resolved / "pyproject.toml").is_file():
        raise ValueError("project_pyproject_missing")
    return resolved


def validate_git_project_tree(repository: Path, commit: str, project_path: str) -> None:
    """Reject non-tree components and symlinks in the selected build tree."""
    relative = _normalized_relative_path(project_path)
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source_commit_invalid")
    if relative != ".":
        prefix = []
        for part in PurePosixPath(relative).parts:
            prefix.append(part)
            spec = commit + ":" + "/".join(prefix)
            result = subprocess.run(["git", "-C", str(repository), "cat-file", "-t", spec],
                                    check=False, capture_output=True, text=True)
            if result.returncode or result.stdout.strip() != "tree":
                raise ValueError("project_path_not_git_directory")
        pathspec = relative + "/"
    else:
        pathspec = "."
    result = subprocess.run(["git", "-C", str(repository), "ls-tree", "-rz", "--full-tree",
                             commit, "--", pathspec], check=False, capture_output=True)
    if result.returncode:
        raise ValueError("project_tree_unavailable")
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        header, _path = entry.split(b"\t", 1)
        mode, kind, _object = header.split(b" ", 2)
        if mode == b"120000" or kind == b"commit":
            # The build helper intentionally refuses symlinks and submodules:
            # they can make a project consume files outside the verified tree.
            raise ValueError("project_tree_link_unsupported")


def validate_wheel_identity(wheel: Path, plugin_id: str, expected_version: str) -> None:
    """Check build metadata and the technical plugin manifest without importing code."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", plugin_id or ""):
        raise ValueError("plugin_id_invalid")
    if not re.fullmatch(r"\d+\.\d+\.\d+", expected_version or ""):
        raise ValueError("plugin_version_invalid")
    with zipfile.ZipFile(wheel) as archive:
        metadata_names = [name for name in archive.namelist()
                          if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise ValueError("wheel_metadata_invalid")
        metadata = email.parser.Parser().parsestr(archive.read(metadata_names[0]).decode("utf-8"))
        if metadata.get("Version") != expected_version:
            raise ValueError("wheel_version_mismatch")
        manifests = []
        for name in archive.namelist():
            if name.endswith("/manifest.json") or name == "manifest.json":
                try:
                    value = json.loads(archive.read(name).decode("utf-8"))
                except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(value, dict) and value.get("name") == plugin_id:
                    manifests.append(value)
        if plugin_id in APPROVED_SUBDIRECTORIES and (
                len(manifests) != 1 or manifests[0].get("version") != expected_version):
            raise ValueError("wheel_plugin_manifest_mismatch")


def project_metadata(project: Path) -> tuple[str, str]:
    try:
        value = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
        name, version = value["project"]["name"], value["project"]["version"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        raise ValueError("project_metadata_invalid") from None
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
        raise ValueError("project_metadata_invalid")
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("project_metadata_invalid")
    return name, version


def validate_project_wheel(project: Path, wheel: Path, plugin_id: str,
                           expected_version: str) -> None:
    project_name, project_version = project_metadata(project)
    if project_version != expected_version:
        raise ValueError("project_version_mismatch")
    with zipfile.ZipFile(wheel) as archive:
        metadata_names = [name for name in archive.namelist()
                          if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise ValueError("wheel_metadata_invalid")
        metadata = email.parser.Parser().parsestr(archive.read(metadata_names[0]).decode("utf-8"))
        normalize = lambda value: re.sub(r"[-_.]+", "-", value).lower()
        if (normalize(metadata.get("Name", "")) != normalize(project_name)
                or metadata.get("Version") != project_version):
            raise ValueError("wheel_project_metadata_mismatch")
    validate_wheel_identity(wheel, plugin_id, expected_version)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", required=True, type=Path)
    parser.add_argument("--plugin", required=True)
    parser.add_argument("--project-path", default=".")
    parser.add_argument("--commit")
    parser.add_argument("--wheel", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--metadata", action="store_true")
    args = parser.parse_args(argv)
    try:
        resolved = resolve_project_dir(args.checkout, args.plugin, args.project_path)
        if args.commit:
            validate_git_project_tree(args.checkout, args.commit, args.project_path)
        if args.wheel:
            validate_project_wheel(resolved, args.wheel, args.plugin, args.version or "")
        if args.metadata:
            project_metadata(resolved)
    except (OSError, ValueError):
        print("PROJECT_PATH_REJECTED")
        return 2
    print(str(resolved))
    return 0


if __name__ == "__main__":
    sys.exit(main())
