"""Durable, transaction-serialized gate for domain ownership mutations."""
from __future__ import annotations

from contextlib import contextmanager
import re


WRITER_STATE_KEY = "domain-migration:writer-state"
IMPORT_ACTIVITY_KEY = "domain-migration:import-active"
_OPERATION_ID = re.compile(r"dmo_[a-f0-9]{32}\Z")
_BLOCKING_STATES = frozenset({"frozen", "unfreezing"})


class DomainOwnershipFrozen(RuntimeError):
    def __init__(self, state):
        super().__init__("domain_migration_writer_frozen")
        self.state = dict(state or {})


class DomainWriterConflict(RuntimeError):
    pass


class DomainOwnershipWriteGate:
    """The store's write transaction is also the cross-process writer lock.

    Every ownership write holds the store transaction from the gate check until
    commit. The Atlas plugin storage contract serializes these transactions;
    setting the freeze marker waits for current writers, then prevents later
    transactions, including after process restart.
    """

    def __init__(self, repository, clock):
        self.repository, self.clock = repository, clock

    def status(self):
        state = self.repository.get_state(WRITER_STATE_KEY) or {}
        if not isinstance(state, dict):
            return {"state": "unfrozen", "operation_id": None}
        return {"state": state.get("state", "unfrozen"),
                "operation_id": state.get("operation_id")}

    @contextmanager
    def writer(self):
        with self.repository.transaction():
            state = self.repository.get_state(WRITER_STATE_KEY) or {}
            if state.get("state") in _BLOCKING_STATES:
                raise DomainOwnershipFrozen(state)
            yield

    @contextmanager
    def read_frozen(self, operation_id):
        with self.repository.transaction():
            state = self.repository.get_state(WRITER_STATE_KEY) or {}
            if (state.get("state") != "frozen"
                    or state.get("operation_id") != operation_id):
                raise DomainWriterConflict("domain_migration_freeze_mismatch")
            yield

    def freeze_local(self, operation_id):
        if _OPERATION_ID.fullmatch(operation_id or "") is None:
            raise DomainWriterConflict("domain_migration_operation_id_invalid")
        now = self.clock.now()
        with self.repository.transaction():
            current = self.repository.get_state(WRITER_STATE_KEY) or {}
            if current.get("state") in _BLOCKING_STATES:
                if current.get("operation_id") != operation_id:
                    raise DomainWriterConflict("domain_migration_operation_conflict")
                if current.get("state") == "unfreezing":
                    raise DomainWriterConflict("domain_migration_unfreeze_in_progress")
                return dict(current)
            if current.get("last_operation_id") == operation_id:
                raise DomainWriterConflict("domain_migration_operation_already_completed")
            state = {"state": "frozen", "operation_id": operation_id,
                     "frozen_at": now.isoformat()}
            self.repository.set_state(WRITER_STATE_KEY, state)
            return state

    def acknowledge_freeze(self, adapter, operation_id):
        state = self.status()
        if state != {"state": "frozen", "operation_id": operation_id}:
            raise DomainWriterConflict("domain_migration_freeze_mismatch")
        # A failed ACK deliberately leaves the durable local writer closed.
        return adapter.acknowledge_writer_state(operation_id=operation_id, state="frozen")

    def unfreeze(self, adapter, operation_id, *, confirmation):
        if confirmation != "UNFREEZE_DOMAIN_WRITER":
            raise DomainWriterConflict("domain_migration_confirmation_required")
        try:
            adapter.assert_writer_unfreeze_allowed(operation_id=operation_id)
        except Exception as exc:
            code = getattr(exc, "code", None)
            if isinstance(code, str) and code.startswith("domain_migration_"):
                raise DomainWriterConflict(code) from None
            raise DomainWriterConflict("domain_migration_unfreeze_not_authorized") from None
        with self.repository.transaction():
            current = self.repository.get_state(WRITER_STATE_KEY) or {}
            if current.get("state") not in _BLOCKING_STATES or current.get("operation_id") != operation_id:
                raise DomainWriterConflict("domain_migration_freeze_mismatch")
            active_import = self.repository.get_state(IMPORT_ACTIVITY_KEY) or {}
            if (active_import.get("operation_id") == operation_id
                    and active_import.get("state") in {
                        "import_in_progress", "rollback_in_progress"}):
                raise DomainWriterConflict("domain_migration_import_in_progress")
            if current.get("state") == "frozen":
                self.repository.set_state(WRITER_STATE_KEY, {**current, "state": "unfreezing"})
        # Core must record the plugin unfrozen before its own writer is resumed.
        # If either ACK or the final local commit fails, writes stay blocked.
        result = adapter.acknowledge_writer_state(operation_id=operation_id, state="unfrozen")
        with self.repository.transaction():
            current = self.repository.get_state(WRITER_STATE_KEY) or {}
            if current.get("state") != "unfreezing" or current.get("operation_id") != operation_id:
                raise DomainWriterConflict("domain_migration_freeze_mismatch")
            self.repository.set_state(WRITER_STATE_KEY, {
                "state": "unfrozen", "operation_id": None,
                "last_operation_id": operation_id,
                "unfrozen_at": self.clock.now().isoformat()})
        return result
