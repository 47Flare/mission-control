"""Fail-closed resolution of Core plugin entry points to Python distributions.

Local RECORD hashes detect accidental/tampered file mismatches after install;
they do not authenticate who built or published the wheel.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import sys
import sysconfig
from dataclasses import dataclass
from importlib.metadata import Distribution, EntryPoint, distributions
from pathlib import Path
from pathlib import PurePosixPath


ENTRY_POINT_GROUP = "47flare.core.plugins"


class PluginDistributionError(RuntimeError):
    """A plugin package cannot be tied unambiguously to its distribution."""


def canonicalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class PluginDistribution:
    distribution: Distribution
    entry_point: EntryPoint
    package_root: Path
    module_file: Path
    manifest_file: Path


def read_verified_manifest(verified: PluginDistribution) -> dict:
    try:
        data = json.loads(verified.manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PluginDistributionError("installed plugin manifest is missing or invalid") from exc
    if not isinstance(data, dict):
        raise PluginDistributionError("installed plugin manifest must be an object")
    if data.get("version") != verified.distribution.version:
        raise PluginDistributionError("manifest version does not match distribution metadata")
    if data.get("entrypoint") != verified.entry_point.value:
        raise PluginDistributionError("manifest entry point does not match distribution metadata")
    return data


def _distribution_matches(name: str, installed=None) -> list[Distribution]:
    wanted = canonicalize_name(name)
    candidates = distributions() if installed is None else installed
    return [item for item in candidates
            if canonicalize_name(item.metadata.get("Name", "")) == wanted]


def _recorded_file(dist: Distribution, relative_path: str, *, require_hash=False) -> Path:
    relative = PurePosixPath(relative_path)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise PluginDistributionError("distribution file record contains an unsafe path")
    files = dist.files
    if files is None:
        raise PluginDistributionError("distribution has no installed file record")
    matches = [item for item in files if item.as_posix() == relative_path]
    if len(matches) != 1:
        raise PluginDistributionError(f"distribution file record is missing or ambiguous: {relative_path}")
    record = matches[0]
    path = Path(dist.locate_file(record)).resolve()
    if not path.is_file():
        raise PluginDistributionError(f"installed package file is missing: {relative_path}")
    if require_hash and record.hash is None:
        raise PluginDistributionError(f"installed file has no RECORD hash: {relative_path}")
    if record.hash is not None:
        digest_name = record.hash.mode
        if digest_name not in hashlib.algorithms_available:
            raise PluginDistributionError(f"unsupported RECORD hash for {relative_path}")
        actual = base64.urlsafe_b64encode(
            hashlib.new(digest_name, path.read_bytes()).digest()
        ).rstrip(b"=").decode("ascii")
        if actual != record.hash.value:
            raise PluginDistributionError(f"installed file hash mismatch: {relative_path}")
    return path


def _module_file(dist: Distribution, module_name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*", module_name):
        raise PluginDistributionError("invalid trusted module path")
    base = module_name.replace(".", "/")
    files = dist.files
    if files is None:
        raise PluginDistributionError("distribution has no installed file record")
    known = {item.as_posix() for item in files}
    candidates = [base + ".py", base + "/__init__.py"]
    matches = [candidate for candidate in candidates if candidate in known]
    if len(matches) != 1:
        raise PluginDistributionError("entry point module is missing or ambiguous in distribution files")
    return _recorded_file(dist, matches[0], require_hash=True)


def _check_no_shadowing(top_level: str, expected_package_root: Path) -> None:
    """Reject another importable top-level package on any sys.path entry."""
    found: set[Path] = set()
    for raw_entry in sys.path:
        entry = Path(raw_entry or os.getcwd())
        try:
            entry = entry.resolve()
        except OSError:
            continue
        spec = importlib.machinery.PathFinder.find_spec(top_level, [str(entry)])
        if spec is None:
            continue
        locations = spec.submodule_search_locations
        if locations:
            found.update(Path(location).resolve() for location in locations)
        elif spec.origin:
            found.add(Path(spec.origin).resolve().parent)
    if found != {expected_package_root.resolve()}:
        raise PluginDistributionError("plugin package is shadowed, duplicated, or outside its distribution")
    loaded = sys.modules.get(top_level)
    spec = getattr(loaded, "__spec__", None) if loaded is not None else importlib.util.find_spec(top_level)
    if spec is None:
        raise PluginDistributionError("plugin package cannot be resolved by the active interpreter")
    locations = getattr(spec, "submodule_search_locations", None)
    resolved_locations = ({Path(location).resolve() for location in locations}
                          if locations is not None else
                          ({Path(spec.origin).resolve().parent} if spec.origin else set()))
    if resolved_locations != {expected_package_root.resolve()}:
        raise PluginDistributionError("active import machinery resolves the plugin outside its distribution")


def resolve_installed_plugin(*, distribution_name: str, entry_point_name: str,
                             entry_point_value: str, module_name: str,
                             manifest_path: str,
                             allowed_roots=None) -> PluginDistribution:
    """Resolve a single installed distribution and verify its packaging evidence."""
    installed_distributions = tuple(distributions())
    matches = _distribution_matches(distribution_name, installed_distributions)
    if len(matches) != 1:
        if not matches:
            raise PluginDistributionError(f"plugin distribution is missing: {distribution_name}")
        raise PluginDistributionError(f"plugin distribution is duplicated: {distribution_name}")
    dist = matches[0]
    if canonicalize_name(dist.metadata.get("Name", "")) != canonicalize_name(distribution_name):
        raise PluginDistributionError("distribution metadata name mismatch")
    files = dist.files or ()
    for metadata_name in ("METADATA", "entry_points.txt"):
        metadata_records = [item for item in files
                           if item.as_posix().endswith(".dist-info/" + metadata_name)]
        if len(metadata_records) != 1:
            raise PluginDistributionError(f"distribution metadata record is missing or ambiguous: {metadata_name}")
        _recorded_file(dist, metadata_records[0].as_posix(), require_hash=True)

    # The contract allows exactly one Core entry point in a plugin
    # distribution. Validate the whole candidate group so a valid allowlisted
    # entry cannot conceal an additional, unreviewed factory in the same
    # distribution. Other distributions may have their own distinct entry
    # points; only a claim for this plugin ID is an ambiguity.
    candidate_entries = [item for item in dist.entry_points
                         if item.group == ENTRY_POINT_GROUP]
    if len(candidate_entries) != 1:
        raise PluginDistributionError(
            "distribution must declare exactly one Core plugin entry point"
        )
    entry_point = candidate_entries[0]
    if entry_point.name != entry_point_name:
        raise PluginDistributionError(
            "distribution declares an unexpected Core plugin entry point"
        )
    if entry_point.value != entry_point_value:
        raise PluginDistributionError("plugin entry point does not match the Core allowlist")
    if entry_point.dist is None or canonicalize_name(
            entry_point.dist.metadata.get("Name", "")) != canonicalize_name(distribution_name):
        raise PluginDistributionError("entry point is not owned by the selected distribution")

    competing_entries = []
    for installed_dist in installed_distributions:
        for candidate in installed_dist.entry_points:
            if candidate.group == ENTRY_POINT_GROUP and candidate.name == entry_point_name:
                owner_name = installed_dist.metadata.get("Name", "")
                competing_entries.append((canonicalize_name(owner_name), candidate))
    if len(competing_entries) != 1 or competing_entries[0][0] != canonicalize_name(distribution_name):
        raise PluginDistributionError("plugin entry point is claimed by multiple or unexpected distributions")

    # Installer metadata is authoritative for Python requirements. Check that
    # every unconditional requirement is present; version solving remains the
    # installer/lock's responsibility and optional extras stay optional.
    for requirement in dist.requires or ():
        if ";" in requirement:
            # Marked requirements are evaluated by the installer for the
            # selected environment/extras; do not misinterpret PEP 508 here.
            continue
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
        if match and not _distribution_matches(match.group(1), installed_distributions):
            raise PluginDistributionError(f"plugin dependency is missing: {match.group(1)}")

    module_file = _module_file(dist, module_name)
    manifest_file = _recorded_file(dist, manifest_path, require_hash=True)
    code_prefix = module_name.split(".", 1)[0] + "/"
    for item in dist.files or ():
        relative = item.as_posix()
        if relative.startswith(code_prefix):
            _recorded_file(dist, relative, require_hash=True)
    top_level = module_name.split(".", 1)[0]
    parts = len(module_name.split("."))
    package_root = (module_file.parents[parts - 1] if module_file.name == "__init__.py"
                    else module_file.parents[max(0, parts - 2)])
    roots = ([Path(item).resolve() for item in allowed_roots] if allowed_roots is not None else
             [Path(sysconfig.get_paths()[key]).resolve()
              for key in ("purelib", "platlib") if sysconfig.get_paths().get(key)])
    if not roots or not any(module_file.is_relative_to(root) for root in roots):
        raise PluginDistributionError("plugin package is outside the interpreter's installed package locations")
    _check_no_shadowing(top_level, package_root)
    return PluginDistribution(dist, entry_point, package_root, module_file, manifest_file)


def verify_loaded_module(module, verified: PluginDistribution) -> None:
    """Recheck code origin after EntryPoint.load, before invoking the factory."""
    origin = getattr(getattr(module, "__spec__", None), "origin", None)
    if not origin or Path(origin).resolve() != verified.module_file:
        raise PluginDistributionError("loaded plugin module does not match the verified distribution")
