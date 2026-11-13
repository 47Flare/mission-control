"""Typed, host-owned plugin lifecycle catalogue and durable operation journal.

This module validates administrative intent and stores an operation queue. It
does not install packages, access the filesystem outside its explicitly
configured SQLite journal, import plugins, or mutate a live composition.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Literal, Mapping, Protocol, Sequence
import hashlib
import json
import re
import secrets
import sqlite3


LifecycleAction = Literal["install", "update", "rollback", "remove"]
LifecycleState = Literal[
    "queued", "claimed", "staging", "staged", "promoting", "promoted",
    "composing", "succeeded", "failed", "recovery_required",
]

_ACTIONS = frozenset({"install", "update", "rollback", "remove"})
_STATES = frozenset({
    "queued", "claimed", "staging", "staged", "promoting", "promoted",
    "composing", "succeeded", "failed", "recovery_required",
})
_TERMINAL = frozenset({"succeeded", "failed"})
_TRANSITIONS = {
    "queued": {"claimed", "failed"},
    "claimed": {"staging", "recovery_required", "failed"},
    "staging": {"staged", "recovery_required", "failed"},
    "staged": {"promoting", "recovery_required", "failed"},
    "promoting": {"promoted", "recovery_required", "failed"},
    "promoted": {"composing", "recovery_required", "failed"},
    "composing": {"succeeded", "recovery_required", "failed"},
    "recovery_required": {"claimed", "failed"},
    "succeeded": set(),
    "failed": set(),
}
_SAFE_ERRORS = frozenset({
    "artifact_invalid", "compatibility_mismatch", "dependency_missing",
    "dependency_version_mismatch", "promotion_failed", "staging_failed",
    "composition_failed", "interrupted", "concurrent_change", "unknown",
})


class LifecycleError(RuntimeError):
    """Base class for lifecycle validation and storage failures."""


class LifecycleConflict(LifecycleError):
    """A revision, idempotency key, or state transition is stale/conflicting."""


class LifecycleValidationError(LifecycleError):
    """An operation or approved catalogue entry violates the contract."""


def _text(value, field: str, *, pattern: str, maximum: int = 160) -> str:
    if (not isinstance(value, str) or not value or len(value) > maximum
            or re.fullmatch(pattern, value) is None):
        raise LifecycleValidationError(f"invalid {field}")
    return value


def _version(value: str, field: str = "version") -> tuple[int, int, int]:
    _text(value, field, pattern=r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", maximum=20)
    return tuple(int(part) for part in value.split("."))


@dataclass(frozen=True)
class PluginDependency:
    """An exact plugin dependency pin, resolved before queueing an operation."""

    plugin_id: str
    version: str

    def __post_init__(self):
        _text(self.plugin_id, "dependency plugin ID", pattern=r"[a-z][a-z0-9-]{0,62}")
        _version(self.version, "dependency version")


@dataclass(frozen=True)
class ApprovedArtifact:
    """Host-approved immutable artifact metadata; ``source_key`` is not a path input."""

    artifact_id: str
    plugin_id: str
    version: str
    core_api_min: str
    core_api_max: str
    sha256: str
    distribution_name: str
    module_name: str
    entry_point_name: str
    manifest_path: str
    source_key: str
    dependencies: tuple[PluginDependency, ...]
    entry_point: str
    predecessor_artifact_id: str | None = None
    permissions: tuple[str, ...] = ()

    def __post_init__(self):
        _text(self.artifact_id, "artifact ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        _text(self.plugin_id, "plugin ID", pattern=r"[a-z][a-z0-9-]{0,62}")
        version = _version(self.version)
        lower, upper = _version(self.core_api_min, "Core API minimum"), _version(self.core_api_max, "Core API maximum")
        if lower > upper or version < (0, 0, 0):
            raise LifecycleValidationError("invalid artifact version range")
        if not isinstance(self.sha256, str) or re.fullmatch(r"[0-9a-f]{64}", self.sha256) is None:
            raise LifecycleValidationError("invalid artifact SHA-256")
        _text(self.distribution_name, "distribution name",
              pattern=r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        _text(self.module_name, "module name",
              pattern=r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
        if self.entry_point_name != self.plugin_id:
            raise LifecycleValidationError("entry point group name must equal plugin ID")
        entry_match = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*):([A-Za-z_][A-Za-z0-9_]*)",
            self.entry_point)
        if entry_match is None or entry_match.group(1) != self.module_name:
            raise LifecycleValidationError("entry point value does not match approved module")
        manifest = PurePosixPath(self.manifest_path) if isinstance(self.manifest_path, str) else None
        if (manifest is None or not manifest.parts or manifest.is_absolute()
                or ".." in manifest.parts or "\\" in self.manifest_path
                or ":" in self.manifest_path or not self.manifest_path.endswith(".json")
                or manifest.parts[0] != self.module_name.split(".", 1)[0]):
            raise LifecycleValidationError("invalid approved manifest path")
        key = PurePosixPath(self.source_key) if isinstance(self.source_key, str) else None
        if (key is None or not key.parts or key.is_absolute() or ".." in key.parts
                or "\\" in self.source_key or ":" in self.source_key):
            raise LifecycleValidationError("invalid approved artifact source key")
        if not isinstance(self.dependencies, tuple) or any(
                not isinstance(item, PluginDependency) for item in self.dependencies):
            raise LifecycleValidationError("invalid artifact dependencies")
        if (not isinstance(self.permissions, tuple)
                or any(not isinstance(permission, str) or not re.fullmatch(
                    r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*", permission)
                    or permission.startswith(("admin:", "core:"))
                    for permission in self.permissions)
                or len(set(self.permissions)) != len(self.permissions)):
            raise LifecycleValidationError("invalid artifact permissions")
        dependency_ids = [item.plugin_id for item in self.dependencies]
        if self.plugin_id in dependency_ids or len(set(dependency_ids)) != len(dependency_ids):
            raise LifecycleValidationError("duplicate or self-referential artifact dependency")
        if self.predecessor_artifact_id is not None:
            _text(self.predecessor_artifact_id, "predecessor artifact ID",
                  pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


@dataclass(frozen=True)
class InstalledArtifact:
    plugin_id: str
    artifact_id: str
    version: str
    enabled: bool = True

    def __post_init__(self):
        _text(self.plugin_id, "installed plugin ID", pattern=r"[a-z][a-z0-9-]{0,62}")
        _text(self.artifact_id, "installed artifact ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        _version(self.version)
        if type(self.enabled) is not bool:
            raise LifecycleValidationError("invalid installed plugin state")


@dataclass(frozen=True)
class LifecycleCommand:
    """Typed user intent. It intentionally contains no filename, path, or argv."""

    operation_id: str
    plugin_id: str
    action: LifecycleAction
    expected_revision: int
    target_artifact_id: str | None

    def __post_init__(self):
        _text(self.operation_id, "operation ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        _text(self.plugin_id, "plugin ID", pattern=r"[a-z][a-z0-9-]{0,62}")
        if self.action not in _ACTIONS:
            raise LifecycleValidationError("unsupported lifecycle action")
        if type(self.expected_revision) is not int or self.expected_revision < 0:
            raise LifecycleValidationError("invalid expected revision")
        if self.action == "remove":
            if self.target_artifact_id is not None:
                raise LifecycleValidationError("remove operations cannot select an artifact")
        else:
            _text(self.target_artifact_id, "target artifact ID",
                  pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


@dataclass(frozen=True)
class LifecycleOperation:
    operation_id: str
    plugin_id: str
    action: LifecycleAction
    state: LifecycleState
    expected_revision: int
    revision: int
    target_artifact_id: str | None
    source_artifact_id: str | None
    artifact_sha256: str | None
    artifact_version: str | None
    artifact_metadata_json: str | None
    actor_ref: str
    idempotency_key: str
    worker_id: str | None
    error_code: str | None
    result_artifact_id: str | None
    created_at: str
    updated_at: str


class LifecycleOperationPort(Protocol):
    """Executor-facing durable operation boundary."""

    def enqueue(self, command: LifecycleCommand, *, actor_ref: str,
                idempotency_key: str, approved_artifact: ApprovedArtifact | None,
                source_artifact_id: str | None = None) -> LifecycleOperation: ...
    def claim_next(self, *, worker_id: str) -> LifecycleOperation | None: ...
    def claim_recovery(self, operation_id: str, *, worker_id: str,
                       expected_revision: int) -> LifecycleOperation: ...
    def transition(self, operation_id: str, *, expected_state: str,
                   expected_revision: int, new_state: str,
                   error_code: str | None = None,
                   result_artifact_id: str | None = None) -> LifecycleOperation: ...
    def get(self, operation_id: str) -> LifecycleOperation | None: ...
    def recoverable(self, *, limit: int = 100) -> tuple[LifecycleOperation, ...]: ...


def validate_approved_catalog(artifacts: Sequence[ApprovedArtifact]) -> Mapping[str, ApprovedArtifact]:
    """Validate unique IDs/versions and pinned dependency targets without importing code."""
    if not isinstance(artifacts, (tuple, list)) or any(
            not isinstance(item, ApprovedArtifact) for item in artifacts):
        raise LifecycleValidationError("approved artifact catalogue must contain typed entries")
    by_id: dict[str, ApprovedArtifact] = {}
    by_version: dict[tuple[str, str], ApprovedArtifact] = {}
    for item in artifacts:
        if item.artifact_id in by_id or (item.plugin_id, item.version) in by_version:
            raise LifecycleValidationError("duplicate approved artifact identity")
        by_id[item.artifact_id] = item
        by_version[(item.plugin_id, item.version)] = item
    for item in artifacts:
        for dep in item.dependencies:
            if (dep.plugin_id, dep.version) not in by_version:
                raise LifecycleValidationError("approved artifact dependency is absent from catalogue")

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(artifact: ApprovedArtifact):
        if artifact.artifact_id in visiting:
            raise LifecycleValidationError("approved artifact dependency cycle")
        if artifact.artifact_id in visited:
            return
        visiting.add(artifact.artifact_id)
        for dep in artifact.dependencies:
            visit(by_version[(dep.plugin_id, dep.version)])
        visiting.remove(artifact.artifact_id)
        visited.add(artifact.artifact_id)

    for artifact in artifacts:
        visit(artifact)
    return dict(by_id)


def validate_lifecycle_request(*, action: LifecycleAction, plugin_id: str,
                               target_artifact_id: str | None,
                               approved_artifacts: Mapping[str, ApprovedArtifact],
                               installed: Mapping[str, InstalledArtifact],
                               core_api_version: str,
                               previously_applied_artifact_ids: Sequence[str] = ()) -> ApprovedArtifact | None:
    """Validate a typed lifecycle request against host-owned snapshots."""
    _text(plugin_id, "plugin ID", pattern=r"[a-z][a-z0-9-]{0,62}")
    core_version = _version(core_api_version, "Core API version")
    if action not in _ACTIONS:
        raise LifecycleValidationError("unsupported lifecycle action")
    current = installed.get(plugin_id)
    if action == "remove":
        if target_artifact_id is not None or current is None:
            raise LifecycleValidationError("remove requires an installed plugin and no target artifact")
        current_approved = approved_artifacts.get(current.artifact_id)
        if (current_approved is None or current_approved.plugin_id != plugin_id
                or current_approved.version != current.version):
            raise LifecycleValidationError("installed artifact metadata is not approved")
        for other in installed.values():
            candidate = approved_artifacts.get(other.artifact_id)
            if candidate is None:
                raise LifecycleValidationError("installed artifact metadata is unavailable")
            if any(dep.plugin_id == plugin_id for dep in candidate.dependencies):
                raise LifecycleValidationError("installed plugins depend on requested removal")
        return None
    target = approved_artifacts.get(target_artifact_id)
    if target is None or target.plugin_id != plugin_id:
        raise LifecycleValidationError("target artifact is not approved for this plugin")
    if not (_version(target.core_api_min) <= core_version <= _version(target.core_api_max)):
        raise LifecycleValidationError("artifact is incompatible with this Core API")
    for dep in target.dependencies:
        present = installed.get(dep.plugin_id)
        if present is None:
            raise LifecycleValidationError("required plugin dependency is not installed")
        if present.version != dep.version:
            raise LifecycleValidationError("installed plugin dependency version does not match pin")
        present_approved = approved_artifacts.get(present.artifact_id)
        if (present_approved is None or present_approved.plugin_id != dep.plugin_id
                or present_approved.version != present.version):
            raise LifecycleValidationError("installed dependency artifact is not approved")
    if action == "install":
        if current is not None:
            raise LifecycleValidationError("plugin is already installed")
    elif action == "update":
        if current is None or current.artifact_id == target.artifact_id:
            raise LifecycleValidationError("update requires an installed plugin and a different target")
        current_approved = approved_artifacts.get(current.artifact_id)
        if (current_approved is None or current_approved.plugin_id != plugin_id
                or current_approved.version != current.version):
            raise LifecycleValidationError("installed artifact metadata is not approved")
        if target.predecessor_artifact_id != current.artifact_id:
            raise LifecycleValidationError("update target does not declare the installed artifact predecessor")
    elif action == "rollback":
        history = set(previously_applied_artifact_ids)
        if current is None or target.artifact_id == current.artifact_id or target.artifact_id not in history:
            raise LifecycleValidationError("rollback target is not a previously applied approved artifact")
        current_approved = approved_artifacts.get(current.artifact_id)
        if (current_approved is None or current_approved.plugin_id != plugin_id
                or current_approved.version != current.version):
            raise LifecycleValidationError("installed artifact metadata is not approved")
    return target


class SQLitePluginLifecycleStore:
    """Explicitly initialized SQLite operation journal for a disposable host lab."""

    def __init__(self, path: str | Path):
        if path is None or str(path).strip() in ("", ":memory:"):
            raise ValueError("an explicit lifecycle journal path is required")
        self.path = Path(path).expanduser().resolve()

    def _connect(self):
        db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def _database(self):
        with closing(self._connect()) as db:
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise

    def initialize_schema(self):
        """Create only this explicit journal; never invoked implicitly by a web request."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._database() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS plugin_lifecycle_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL CHECK(revision>=0));
                INSERT OR IGNORE INTO plugin_lifecycle_meta(singleton,revision) VALUES (1,0);
                CREATE TABLE IF NOT EXISTS plugin_lifecycle_operations (
                    operation_id TEXT PRIMARY KEY,
                    plugin_id TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('install','update','rollback','remove')),
                    state TEXT NOT NULL CHECK(state IN ('queued','claimed','staging','staged','promoting','promoted','composing','succeeded','failed','recovery_required')),
                    expected_revision INTEGER NOT NULL CHECK(expected_revision>=0),
                    revision INTEGER NOT NULL CHECK(revision>=0),
                    target_artifact_id TEXT,
                    source_artifact_id TEXT,
                    artifact_sha256 TEXT,
                    artifact_version TEXT,
                    artifact_metadata TEXT,
                    actor_ref TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    worker_id TEXT,
                    error_code TEXT,
                    result_artifact_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK((action='remove' AND target_artifact_id IS NULL) OR (action!='remove' AND target_artifact_id IS NOT NULL)));
            """)

    def revision(self) -> int:
        with self._database() as db:
            try:
                row = db.execute("SELECT revision FROM plugin_lifecycle_meta WHERE singleton=1").fetchone()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    raise LifecycleError("lifecycle journal schema is not initialized") from None
                raise
            if row is None:
                raise LifecycleError("lifecycle journal schema is not initialized")
            return row["revision"]

    @staticmethod
    def _artifact_data(artifact: ApprovedArtifact | None) -> str | None:
        if artifact is None:
            return None
        value = asdict(artifact)
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    def enqueue(self, command: LifecycleCommand, *, actor_ref: str,
                idempotency_key: str, approved_artifact: ApprovedArtifact | None,
                source_artifact_id: str | None = None) -> LifecycleOperation:
        if not isinstance(command, LifecycleCommand):
            raise LifecycleValidationError("a typed lifecycle command is required")
        _text(actor_ref, "actor reference", pattern=r"[A-Za-z0-9_-]{16,128}")
        _text(idempotency_key, "idempotency key", pattern=r"[A-Za-z0-9_-]{16,128}")
        if command.action == "remove":
            if approved_artifact is not None or source_artifact_id is None:
                raise LifecycleValidationError("remove requires a current artifact reference only")
            _text(source_artifact_id, "source artifact ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        else:
            if (not isinstance(approved_artifact, ApprovedArtifact)
                    or approved_artifact.artifact_id != command.target_artifact_id
                    or approved_artifact.plugin_id != command.plugin_id):
                raise LifecycleValidationError("command target does not match an approved artifact")
            if source_artifact_id is not None:
                _text(source_artifact_id, "source artifact ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        now_sql = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE idempotency_key=?",
                               (idempotency_key,)).fetchone()
            if prior is not None:
                if (prior["plugin_id"] != command.plugin_id
                        or prior["action"] != command.action
                        or prior["target_artifact_id"] != command.target_artifact_id
                        or prior["expected_revision"] != command.expected_revision
                        or prior["actor_ref"] != actor_ref
                        or prior["source_artifact_id"] != source_artifact_id
                        or prior["artifact_metadata"] != self._artifact_data(approved_artifact)):
                    raise LifecycleConflict("idempotency key was already used for a different operation")
                return self._row(prior)
            operation_prior = db.execute("SELECT operation_id FROM plugin_lifecycle_operations WHERE operation_id=?",
                                         (command.operation_id,)).fetchone()
            if operation_prior is not None:
                raise LifecycleConflict("operation ID already exists")
            current_revision = db.execute("SELECT revision FROM plugin_lifecycle_meta WHERE singleton=1").fetchone()
            if current_revision is None:
                raise LifecycleError("lifecycle journal schema is not initialized")
            if current_revision[0] != command.expected_revision:
                raise LifecycleConflict("lifecycle revision is stale")
            artifact = approved_artifact
            db.execute(f"""INSERT INTO plugin_lifecycle_operations(
                operation_id,plugin_id,action,state,expected_revision,revision,target_artifact_id,
                source_artifact_id,artifact_sha256,artifact_version,artifact_metadata,actor_ref,idempotency_key,
                worker_id,error_code,result_artifact_id,created_at,updated_at)
                VALUES (?,?,?,'queued',?,0,?,?,?,?,?,?,?,NULL,NULL,NULL,{now_sql},{now_sql})""",
                       (command.operation_id, command.plugin_id, command.action,
                        command.expected_revision, command.target_artifact_id,
                        source_artifact_id,
                        artifact.sha256 if artifact else None,
                        artifact.version if artifact else None,
                        self._artifact_data(artifact), actor_ref, idempotency_key))
            db.execute("UPDATE plugin_lifecycle_meta SET revision=revision+1 WHERE singleton=1")
            row = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE operation_id=?",
                             (command.operation_id,)).fetchone()
            return self._row(row)

    def claim_next(self, *, worker_id: str) -> LifecycleOperation | None:
        _text(worker_id, "worker ID", pattern=r"[A-Za-z0-9_.-]{1,80}")
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE state='queued' ORDER BY created_at,operation_id LIMIT 1").fetchone()
            if row is None:
                return None
            return self._set_state(db, row, "claimed", worker_id=worker_id)

    def claim_recovery(self, operation_id: str, *, worker_id: str,
                       expected_revision: int) -> LifecycleOperation:
        _text(worker_id, "worker ID", pattern=r"[A-Za-z0-9_.-]{1,80}")
        return self.transition(operation_id, expected_state="recovery_required",
                                expected_revision=expected_revision, new_state="claimed",
                                _worker_id=worker_id)

    def transition(self, operation_id: str, *, expected_state: str,
                   expected_revision: int, new_state: str,
                   error_code: str | None = None,
                   result_artifact_id: str | None = None,
                   _worker_id: str | None = None) -> LifecycleOperation:
        _text(operation_id, "operation ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        if expected_state not in _STATES or new_state not in _STATES:
            raise LifecycleValidationError("unknown lifecycle state")
        if type(expected_revision) is not int or expected_revision < 0:
            raise LifecycleValidationError("invalid operation revision")
        if error_code is not None and error_code not in _SAFE_ERRORS:
            raise LifecycleValidationError("unsafe or unknown lifecycle error code")
        if result_artifact_id is not None:
            _text(result_artifact_id, "result artifact ID", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE operation_id=?",
                             (operation_id,)).fetchone()
            if row is None:
                raise LifecycleValidationError("lifecycle operation does not exist")
            if row["state"] != expected_state or row["revision"] != expected_revision:
                raise LifecycleConflict("lifecycle operation state or revision is stale")
            if new_state not in _TRANSITIONS[expected_state]:
                raise LifecycleValidationError("lifecycle state transition is not allowed")
            if new_state == "succeeded":
                expected_result = None if row["action"] == "remove" else row["target_artifact_id"]
                if result_artifact_id != expected_result or error_code is not None:
                    raise LifecycleValidationError("successful result must match the approved target")
            elif new_state == "failed":
                if error_code is None or result_artifact_id is not None:
                    raise LifecycleValidationError("failed operations require a safe error code only")
            elif error_code is not None and new_state != "recovery_required":
                raise LifecycleValidationError("non-terminal state cannot carry a failure code")
            elif result_artifact_id is not None:
                raise LifecycleValidationError("only a successful operation can carry a result artifact")
            return self._set_state(db, row, new_state, error_code=error_code,
                                   result_artifact_id=result_artifact_id,
                                   worker_id=_worker_id)

    def _set_state(self, db, row, state, *, error_code=None,
                   result_artifact_id=None, worker_id=None):
        now_sql = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        next_revision = row["revision"] + 1
        db.execute(f"""UPDATE plugin_lifecycle_operations SET state=?,revision=?,
            worker_id=COALESCE(?,worker_id),error_code=?,result_artifact_id=?,updated_at={now_sql}
            WHERE operation_id=? AND revision=?""",
                   (state, next_revision, worker_id, error_code, result_artifact_id,
                    row["operation_id"], row["revision"]))
        if db.execute("SELECT changes()").fetchone()[0] != 1:
            raise LifecycleConflict("lifecycle operation was concurrently changed")
        db.execute("UPDATE plugin_lifecycle_meta SET revision=revision+1 WHERE singleton=1")
        updated = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE operation_id=?",
                             (row["operation_id"],)).fetchone()
        return self._row(updated)

    def get(self, operation_id: str) -> LifecycleOperation | None:
        with self._database() as db:
            row = db.execute("SELECT * FROM plugin_lifecycle_operations WHERE operation_id=?",
                             (operation_id,)).fetchone()
        return None if row is None else self._row(row)

    def history(self, *, limit: int = 100) -> tuple[LifecycleOperation, ...]:
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("history limit must be between 1 and 500")
        with self._database() as db:
            rows = db.execute("SELECT * FROM plugin_lifecycle_operations ORDER BY created_at DESC,operation_id DESC LIMIT ?",
                              (limit,)).fetchall()
        return tuple(self._row(row) for row in rows)

    def recoverable(self, *, limit: int = 100) -> tuple[LifecycleOperation, ...]:
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("recovery limit must be between 1 and 500")
        placeholders = ",".join("?" for _ in (_STATES - _TERMINAL))
        states = tuple(sorted(_STATES - _TERMINAL))
        with self._database() as db:
            rows = db.execute(f"SELECT * FROM plugin_lifecycle_operations WHERE state IN ({placeholders}) ORDER BY created_at,operation_id LIMIT ?",
                              (*states, limit)).fetchall()
        return tuple(self._row(row) for row in rows)

    @staticmethod
    def _row(row) -> LifecycleOperation:
        return LifecycleOperation(
            operation_id=row["operation_id"], plugin_id=row["plugin_id"],
            action=row["action"], state=row["state"],
            expected_revision=row["expected_revision"], revision=row["revision"],
            target_artifact_id=row["target_artifact_id"],
            source_artifact_id=row["source_artifact_id"],
            artifact_sha256=row["artifact_sha256"], artifact_version=row["artifact_version"],
            artifact_metadata_json=row["artifact_metadata"],
            actor_ref=row["actor_ref"], idempotency_key=row["idempotency_key"],
            worker_id=row["worker_id"], error_code=row["error_code"],
            result_artifact_id=row["result_artifact_id"], created_at=row["created_at"],
            updated_at=row["updated_at"])


class PluginLifecycleService:
    """Validates host-owned approval/snapshots before adding typed work to the journal."""

    def __init__(self, *, store: SQLitePluginLifecycleStore,
                 approved_artifacts: Sequence[ApprovedArtifact],
                 core_api_version: str,
                 permission_revoker: Callable[[str, str], None] | None = None,
                 event_subscription_revoker: Callable[[str, str], object] | None = None):
        if not isinstance(store, SQLitePluginLifecycleStore):
            raise LifecycleValidationError("a host-owned lifecycle store is required")
        self.store = store
        self.approved_artifacts = validate_approved_catalog(tuple(approved_artifacts))
        self.core_api_version = _version(core_api_version, "Core API version")
        self.core_api_version_text = core_api_version
        if permission_revoker is not None and not callable(permission_revoker):
            raise LifecycleValidationError("permission revoker must be host supplied")
        if event_subscription_revoker is not None and not callable(event_subscription_revoker):
            raise LifecycleValidationError("event subscription revoker must be host supplied")
        self.permission_revoker = permission_revoker
        self.event_subscription_revoker = event_subscription_revoker

    def submit(self, *, plugin_id: str, action: LifecycleAction,
               target_artifact_id: str | None, expected_revision: int,
               installed: Mapping[str, InstalledArtifact], actor_ref: str,
               idempotency_key: str,
               previously_applied_artifact_ids: Sequence[str] = ()) -> LifecycleOperation:
        """Submit a constrained operation; no caller-supplied file or command is accepted."""
        artifact = validate_lifecycle_request(
            action=action, plugin_id=plugin_id, target_artifact_id=target_artifact_id,
            approved_artifacts=self.approved_artifacts, installed=installed,
            core_api_version=self.core_api_version_text,
            previously_applied_artifact_ids=previously_applied_artifact_ids)
        current = installed.get(plugin_id)
        current_artifact = (self.approved_artifacts.get(current.artifact_id)
                            if current is not None else None)
        if action == "remove" and self.event_subscription_revoker is not None:
            try:
                self.event_subscription_revoker(plugin_id, actor_ref)
            except Exception as exc:
                raise LifecycleValidationError(
                    "plugin event subscription revocation is unavailable") from exc
        if action == "remove" and current_artifact and current_artifact.permissions:
            if self.permission_revoker is None:
                raise LifecycleValidationError("plugin permission revocation is unavailable")
            # Revoke before queuing physical uninstall. Reinstallation never
            # recreates user grants; the owner must issue fresh grants.
            self.permission_revoker(plugin_id, actor_ref)
        command = LifecycleCommand(
            operation_id=secrets.token_hex(16), plugin_id=plugin_id, action=action,
            expected_revision=expected_revision, target_artifact_id=target_artifact_id)
        return self.store.enqueue(
            command, actor_ref=actor_ref, idempotency_key=idempotency_key,
            approved_artifact=artifact,
            source_artifact_id=None if current is None else current.artifact_id)


def artifact_fingerprint(artifact: ApprovedArtifact) -> str:
    """Stable local fingerprint of approval metadata; not publisher authentication."""
    if not isinstance(artifact, ApprovedArtifact):
        raise LifecycleValidationError("a typed approved artifact is required")
    payload = json.dumps(asdict(artifact), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
