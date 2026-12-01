"""Snapshot validation and include resolution. Never reads the filesystem."""

from __future__ import annotations

import fnmatch
import re

from .models import ConfigSnapshot, Diagnostic

MAX_FILES = 256
MAX_FILE_BYTES = 1_048_576
MAX_TOTAL_BYTES = 4_194_304
MAX_INCLUDE_DEPTH = 32
_OPAQUE = re.compile(r"[A-Za-z0-9._:-]{1,160}\Z")


class SnapshotError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def validate_snapshot(snapshot: ConfigSnapshot) -> dict[str, str]:
    if not isinstance(snapshot, ConfigSnapshot):
        raise SnapshotError("snapshot_invalid")
    for value in (snapshot.snapshot_id, snapshot.server_ref, snapshot.provider_id):
        if not isinstance(value, str) or not _OPAQUE.fullmatch(value):
            raise SnapshotError("snapshot_identity_invalid")
    if snapshot.format not in {"caddyfile", "nginx", "apache", "phpfpm"}:
        raise SnapshotError("format_unsupported")
    if not isinstance(snapshot.captured_at, str) or len(snapshot.captured_at) > 64:
        raise SnapshotError("snapshot_timestamp_invalid")
    if not isinstance(snapshot.files, tuple) or not 1 <= len(snapshot.files) <= MAX_FILES:
        raise SnapshotError("snapshot_file_count_invalid")
    result: dict[str, str] = {}
    total = 0
    for item in snapshot.files:
        if not isinstance(item.path, str) or not _safe_path(item.path):
            raise SnapshotError("snapshot_path_invalid")
        if item.path in result or not isinstance(item.content, str):
            raise SnapshotError("snapshot_file_invalid")
        try:
            size = len(item.content.encode("utf-8", errors="strict"))
        except UnicodeError:
            raise SnapshotError("snapshot_encoding_invalid") from None
        if size > MAX_FILE_BYTES:
            raise SnapshotError("snapshot_file_too_large")
        total += size
        if total > MAX_TOTAL_BYTES:
            raise SnapshotError("snapshot_too_large")
        result[item.path] = item.content
    return result


def _safe_path(path: str) -> bool:
    return (path.startswith("/") and len(path) <= 1024 and "\x00" not in path and "\\" not in path
            and all(part not in {".", ".."} for part in path.split("/")))


def resolve_includes(files: dict[str, str], entries: tuple[str, ...], patterns: tuple[str, ...],
                     diagnostics: list[Diagnostic]) -> tuple[tuple[str, str], ...]:
    """Expand only include paths present in the provider's immutable file map."""
    output: list[tuple[str, str]] = []
    visited: set[str] = set()
    active: set[str] = set()

    def visit(path: str, depth: int) -> None:
        if depth > MAX_INCLUDE_DEPTH:
            diagnostics.append(Diagnostic("include_depth_exceeded", "error", path))
            return
        if path in active:
            diagnostics.append(Diagnostic("include_cycle", "error", path))
            return
        if path in visited:
            return
        content = files.get(path)
        if content is None:
            diagnostics.append(Diagnostic("include_not_in_snapshot", "warning", path))
            return
        visited.add(path)
        active.add(path)
        output.append((path, content))
        for expression, line in _extract_includes(content, patterns):
            if (not expression.startswith("/") or len(expression) > 1024 or
                    "\\" in expression or ".." in expression.split("/")):
                diagnostics.append(Diagnostic("include_path_rejected", "error", path, line))
                continue
            matches = sorted(candidate for candidate in files
                             if fnmatch.fnmatchcase(candidate, expression))
            if not matches:
                diagnostics.append(Diagnostic("include_not_in_snapshot", "warning", path, line))
            for candidate in matches:
                visit(candidate, depth + 1)
        active.remove(path)

    for entry in entries:
        visit(entry, 0)
    return tuple(output)


def _extract_includes(content: str, directives: tuple[str, ...]):
    for line_no, line in enumerate(content.splitlines(), 1):
        match = re.match(r"\s*(?:" + "|".join(map(re.escape, directives)) + r")\s+([^;#]+)", line)
        if match:
            value = match.group(1).strip().strip('"\'')
            # Config syntax may list several include globs on one directive.
            for token in re.findall(r'"([^"\n]+)"|\'([^\'\n]+)\'|(\S+)', value):
                expression = next(part for part in token if part)
                yield expression.rstrip(";"), line_no
