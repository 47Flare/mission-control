"""Idempotent journal for superadmin initiated Stalwart mailbox mutations."""
from __future__ import annotations

import re
import uuid
import hashlib
import json
from datetime import datetime, timezone

from maily.core_adapter import core
from maily.domain import EMAIL, MAX_QUOTA, normalize_domain
from maily.errors import EmailProviderError
from maily.services import operation_storage


class OperationConflict(EmailProviderError):
    """A key was reused with different intent or another operation is pending."""
    def __init__(self, code, *, operation_id=None):
        self.code = code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "operation_conflict"
        self.operation_id = (operation_id if isinstance(operation_id, str)
                             and re.fullmatch(r"[0-9a-f]{32}", operation_id) else None)
        super().__init__(self.code)


class OperationUncertain(EmailProviderError):
    """The request may have applied; reconcile with the same key before retrying."""
    def __init__(self, code="operation_uncertain", *, operation_id=None):
        self.code = code if isinstance(code, str) and re.fullmatch(
            r"[a-z][a-z0-9_]{0,63}", code) else "operation_uncertain"
        self.operation_id = (operation_id if isinstance(operation_id, str)
                             and re.fullmatch(r"[0-9a-f]{32}", operation_id) else None)
        super().__init__(self.code)


_KEY = re.compile(r"^[0-9a-f]{32}$")
_ACTIONS = {"quota", "suspend", "reactivate", "alias_add", "alias_remove", "delete"}


def _transaction():
    return operation_storage.transaction()


def _core_mailbox_scope(action, domain, address, remote_id, *,
                        assistant_action_context=None):
    if getattr(core, "resource_context", None) is None:
        return None
    from maily.services.core_write_authorization import authorize_mailbox_operation
    operation = {
        "quota": "mailbox.quota", "password_reset": "mailbox.password",
        "suspend": "mailbox.suspend", "reactivate": "mailbox.reactivate",
        "alias_add": "alias.create", "alias_remove": "alias.delete",
        "delete": "mailbox.delete",
    }.get(action)
    if operation is None:
        raise OperationConflict("unsupported_mailbox_scope")
    return authorize_mailbox_operation(
        domain, remote_id, address, operation,
        assistant_action_context=assistant_action_context)


def _core_domain_scope(domain, action):
    if getattr(core, "resource_context", None) is None:
        return None
    from maily.services.core_write_authorization import authorize_domain_operation
    return authorize_domain_operation(domain, action)


def _core_domain_creation_scope(domain, *, connection=None):
    if getattr(core, "resource_context", None) is None:
        return None
    from maily.services.core_write_authorization import authorize_domain_creation
    return authorize_domain_creation(domain, connection=connection, allow_linked=True)


def _record_operation_scope(db, operation_id, action, scope, *, kind=None):
    if scope is None:
        return
    db.execute("""INSERT INTO maily_remote_operation_scopes
        (operation_id,operation_kind,account_id,service_id,domain,
         domain_association_id,domain_resource_id,mailbox_association_id,
         mailbox_resource_id,mailbox_remote_id,mailbox_address,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (operation_id, kind or ("mailbox_" + action), scope.account_id, scope.service_id,
         scope.domain, scope.domain_association_id, scope.domain_resource_id,
         scope.mailbox_association_id, scope.mailbox_resource_id,
         scope.mailbox_remote_id, scope.mailbox_address, _now()))


def _assert_same_scope(expected, action, domain, address, remote_id, *,
                       assistant_action_context=None):
    if expected is None:
        return
    current = _core_mailbox_scope(action, domain, address, remote_id,
                                  assistant_action_context=assistant_action_context)
    if (current.account_id, current.service_id, current.domain_association_id,
            current.mailbox_association_id, current.domain_resource_id,
            current.mailbox_resource_id) != (
            expected.account_id, expected.service_id, expected.domain_association_id,
            expected.mailbox_association_id, expected.domain_resource_id,
            expected.mailbox_resource_id):
        raise OperationConflict("authorization_changed")


def _assert_same_domain_scope(expected, domain, action):
    if expected is None:
        return
    current = _core_domain_scope(domain, action)
    if (current.account_id, current.service_id, current.domain_association_id,
            current.domain_resource_id) != (
            expected.account_id, expected.service_id, expected.domain_association_id,
            expected.domain_resource_id):
        raise OperationConflict("authorization_changed")


def _stored_operation_scope(db, operation_id, fallback):
    if getattr(core, "resource_context", None) is None:
        return fallback
    row = db.execute(
        "SELECT * FROM maily_remote_operation_scopes WHERE operation_id=?",
        (operation_id,),
    ).fetchone()
    if row is None:
        raise OperationConflict("operation_scope_missing")
    from maily.services.core_write_authorization import AuthorizedMailScope
    return AuthorizedMailScope(
        context=fallback.context, account_id=row["account_id"], service_id=row["service_id"],
        domain=row["domain"], domain_association_id=row["domain_association_id"],
        domain_resource_id=row["domain_resource_id"],
        mailbox_association_id=row["mailbox_association_id"],
        mailbox_resource_id=row["mailbox_resource_id"],
        mailbox_remote_id=row["mailbox_remote_id"],
        mailbox_address=row["mailbox_address"],
    )


def initialise():
    with _transaction() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS maily_remote_operations (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            action TEXT NOT NULL,
            domain TEXT NOT NULL,
            address TEXT NOT NULL COLLATE NOCASE,
            remote_id TEXT NOT NULL,
            desired TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_operations_resource
            ON maily_remote_operations(remote_id,state);
        CREATE TABLE IF NOT EXISTS maily_remote_operation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_operations(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maily_remote_domain_operations (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('create')),
            domain TEXT NOT NULL,
            remote_id TEXT,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE TABLE IF NOT EXISTS maily_remote_domain_operation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_domain_operations(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maily_remote_domain_mutations (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('enable','disable')),
            domain TEXT NOT NULL COLLATE NOCASE,
            remote_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_domain_mutations_resource
            ON maily_remote_domain_mutations(remote_id,state);
        CREATE TABLE IF NOT EXISTS maily_remote_domain_mutation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_domain_mutations(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maily_remote_domain_deletions (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            domain TEXT NOT NULL COLLATE NOCASE,
            remote_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_domain_deletions_resource
            ON maily_remote_domain_deletions(remote_id,state);
        CREATE TABLE IF NOT EXISTS maily_remote_domain_deletion_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_domain_deletions(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maily_remote_account_creates (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            client_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            address TEXT NOT NULL COLLATE NOCASE,
            quota_bytes INTEGER NOT NULL CHECK(quota_bytes>0),
            remote_id TEXT,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_account_creates_resource
            ON maily_remote_account_creates(address,state);
        CREATE TABLE IF NOT EXISTS maily_remote_account_create_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_account_creates(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maily_remote_list_operations (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('create','recipients','delete')),
            address TEXT NOT NULL COLLATE NOCASE,
            domain_id TEXT NOT NULL,
            remote_id TEXT,
            intent_hash TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_list_operations_resource
            ON maily_remote_list_operations(remote_id,state);
        CREATE TABLE IF NOT EXISTS maily_remote_list_operation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_list_operations(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        """)


def schema_statements():
    """Return this package's DDL for the private migration runner."""
    # Kept separate from initialize so importing/lifecycle never reaches a DB.
    import inspect
    import ast
    source = inspect.getsource(initialise)
    tree = ast.parse(source)
    literals = [node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
                and "CREATE TABLE IF NOT EXISTS maily_remote_operations" in node.value]
    if len(literals) != 1:
        raise RuntimeError("maily_remote_schema_unavailable")
    return tuple(item.strip() for item in literals[0].split(";") if item.strip())


def _now():
    return datetime.now(timezone.utc).isoformat()


def _desired(action, value):
    if action == "quota":
        if type(value) is not int or value <= 0 or value > MAX_QUOTA:
            raise ValueError("invalid quota")
        return str(value)
    if action in ("suspend", "reactivate"):
        return "suspended" if action == "suspend" else "active"
    if action in ("alias_add", "alias_remove"):
        if not isinstance(value, str) or "@" not in value:
            raise ValueError("invalid alias")
        return value.casefold()
    if action == "delete":
        return "deleted"
    raise ValueError("unsupported action")


def _matches(provider, row):
    """Observe exact identity and compare desired state; never issue a write."""
    identity = provider.read_individual_identity(row["address"])
    if row["action"] == "delete":
        return identity is None or (isinstance(identity, dict) and identity.get("id") != row["remote_id"])
    if not isinstance(identity, dict) or identity.get("id") != row["remote_id"]:
        return False
    action, desired = row["action"], row["desired"]
    if action == "quota":
        return identity.get("quota") == int(desired)
    if action in ("suspend", "reactivate"):
        return provider.account_suspension_matches(row["remote_id"], desired == "suspended")
    if action == "alias_add":
        return desired in {item.casefold() for item in identity.get("emails", [])}
    if action == "alias_remove":
        return desired not in {item.casefold() for item in identity.get("emails", [])}
    return False


def _apply(provider, row, value):
    action, address, remote_id = row["action"], row["address"], row["remote_id"]
    if action == "quota":
        return provider.set_quota(address, remote_id, value)
    if action in ("suspend", "reactivate"):
        return provider.set_account_suspended(address, remote_id, action == "suspend")
    if action in ("alias_add", "alias_remove"):
        return provider.change_alias(address, remote_id, value, action == "alias_add")
    if action == "delete":
        return provider.delete_account(address, remote_id, address)
    raise ValueError("unsupported action")


def _transition(operation_id, state):
    with _transaction() as db:
        row = db.execute("SELECT state FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone()
        if not row:
            raise OperationConflict("operation_missing")
        if row["state"] == "confirmed":
            return
        db.execute("UPDATE maily_remote_operations SET state=?,updated_at=? WHERE id=?",
                   (state, _now(), operation_id))
        db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id, state, _now()))


def _reconcile(provider, row):
    try:
        matched = _matches(provider, row)
    except EmailProviderError:
        matched = False
    except Exception:
        matched = False
    state = "confirmed" if matched else "uncertain"
    if state == "confirmed" and row["action"] == "delete" and getattr(core, "resource_context", None) is not None:
        _revoke_deleted_mailbox(row)
    _transition(row["id"], state)
    if state != "confirmed":
        raise OperationUncertain("operation_uncertain", operation_id=row["id"])
    return {"id": row["id"], "state": state, "reconciled": True}


def _revoke_deleted_mailbox(operation):
    """Revoke only the Maily association confirmed deleted by a remote read."""
    with _transaction() as db:
        scope = db.execute(
            "SELECT * FROM maily_remote_operation_scopes WHERE operation_id=?",
            (operation["id"],),
        ).fetchone()
        if scope is None or not scope["mailbox_resource_id"]:
            raise OperationConflict("mailbox_delete_scope_missing")
        link = db.execute(
            "SELECT association_id,resource_id,resource_revision,account_id,service_id,state "
            "FROM maily_mailbox_service_links WHERE domain=? COLLATE NOCASE AND remote_id=? "
            "AND address=? COLLATE NOCASE AND state='active'",
            (operation["domain"], operation["remote_id"], operation["address"]),
        ).fetchone()
        if (link is None or link["association_id"] != scope["mailbox_association_id"]
                or link["resource_id"] != scope["mailbox_resource_id"]
                or link["account_id"] != scope["account_id"]
                or link["service_id"] != scope["service_id"]):
            raise OperationConflict("mailbox_delete_association_changed")
        core.resource_context.invalidate(link["resource_id"],
                                         expected_revision=link["resource_revision"])
        db.execute(
            "UPDATE maily_mailbox_service_links SET state='revoked',registry_state='revoked',revoked_at=? "
            "WHERE association_id=? AND state='active'",
            (_now(), link["association_id"]),
        )
        db.execute("DELETE FROM email_accounts WHERE address=? COLLATE NOCASE",
                   (operation["address"],))
        db.execute("""INSERT INTO maily_association_audit
            (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
            VALUES(?,?,?,?,?,?,?,?)""",
            (_now(), operation["actor"], "revoke", "mailbox", link["association_id"],
             link["account_id"], link["service_id"], operation["address"]))


def execute(provider, actor, key, action, domain, address, remote_id, value, *,
            pre_write=None, assistant_action_context=None):
    """Journal intent, apply once, then confirm or reconcile on key replay."""
    if not isinstance(actor, str) or not actor or len(actor) > 256:
        raise OperationConflict("actor_missing")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if action not in _ACTIONS or not isinstance(domain, str) or not isinstance(address, str):
        raise ValueError("invalid operation")
    if not EMAIL.fullmatch(address):
        raise ValueError("invalid address")
    if not isinstance(remote_id, str) or not 1 <= len(remote_id) <= 256 or any(ord(c) < 32 for c in remote_id):
        raise ValueError("invalid remote id")
    desired = _desired(action, value)
    address = address.casefold()
    if address.rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("domain mismatch")
    if action == "delete" and (not isinstance(value, str) or value.casefold() != address):
        raise ValueError("deletion confirmation mismatch")
    if action in ("alias_add", "alias_remove") and value.casefold().rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("alias domain mismatch")
    live_scope = _core_mailbox_scope(
        action, domain, address, remote_id,
        assistant_action_context=assistant_action_context)
    fingerprint = (action, domain.casefold(), address, remote_id, desired)
    replay = False
    with _transaction() as db:
        prior = db.execute("SELECT * FROM maily_remote_operations WHERE actor=? AND idempotency_key=?",
                           (actor, key)).fetchone()
        if prior:
            replay = True
            observed = (prior["action"], prior["domain"].casefold(), prior["address"].casefold(),
                        prior["remote_id"], prior["desired"])
            if observed != fingerprint:
                raise OperationConflict("idempotency_conflict")
            row = dict(prior)
        else:
            if db.execute("""SELECT 1 FROM maily_remote_operations
                            WHERE remote_id=? AND state IN ('pending','uncertain') LIMIT 1""",
                          (remote_id,)).fetchone():
                raise OperationConflict("operation_pending")
            operation_id = uuid.uuid4().hex
            now = _now()
            db.execute("""INSERT INTO maily_remote_operations
                (id,actor,idempotency_key,action,domain,address,remote_id,desired,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?, 'pending',?,?)""",
                       (operation_id, actor, key, action, domain.casefold(), address, remote_id, desired, now, now))
            db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id, "pending", now))
            _record_operation_scope(db, operation_id, action, live_scope)
            row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())
        scope_for_write = _stored_operation_scope(db, row["id"], live_scope)

    if row["state"] == "confirmed":
        return {"id": row["id"], "state": "confirmed", "replayed": True}
    if replay and row["state"] in ("pending", "uncertain"):
        return _reconcile(provider, row)
    if row["state"] == "failed":
        raise OperationConflict("operation_failed")

    if getattr(core, "resource_context", None) is not None and not callable(pre_write):
        raise OperationConflict("core_pre_write_authorization_required")
    if callable(pre_write):
        try:
            _assert_same_scope(scope_for_write, action, domain, address, remote_id,
                               assistant_action_context=assistant_action_context)
            pre_write(row["id"])
        except OperationConflict as exc:
            _transition(row["id"], "failed")
            if exc.operation_id is None:
                exc.operation_id = row["id"]
            raise
        except Exception as exc:
            _transition(row["id"], "failed")
            try:
                exc.operation_id = row["id"]
            except Exception:
                pass
            raise

    try:
        result = _apply(provider, row, value)
        if isinstance(result, dict) and result.get("state") == "confirmed":
            if row["action"] == "delete":
                return _reconcile(provider, row)
            _transition(row["id"], "confirmed")
            return {"id": row["id"], "state": "confirmed"}
        return _reconcile(provider, row)
    except OperationUncertain:
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc, WriteUncertain):
            return _reconcile(provider, row)
        # Adapter preconditions and JMAP notUpdated are definitive rejections;
        # network ambiguity is represented separately by WriteUncertain.
        _transition(row["id"], "failed")
        raise OperationConflict("operation_rejected", operation_id=row["id"]) from None
    except Exception as exc:
        _transition(row["id"], "uncertain")
        try:
            exc.operation_id = row["id"]
        except Exception:
            pass
        raise OperationUncertain("operation_uncertain", operation_id=row["id"]) from None


def execute_password_reset(provider, actor, key, domain, address, remote_id, password, *, pre_write=None):
    """Send one credential reset without persisting the secret or replaying it."""
    if not isinstance(actor, str) or not actor or len(actor) > 256:
        raise OperationConflict("actor_missing")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if not isinstance(domain, str) or not isinstance(address, str) or not EMAIL.fullmatch(address):
        raise ValueError("invalid address")
    if address.casefold().rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("domain mismatch")
    if not isinstance(remote_id, str) or not 1 <= len(remote_id) <= 256 or any(ord(c) < 32 for c in remote_id):
        raise ValueError("invalid remote id")
    if not isinstance(password, str) or not 12 <= len(password) <= 1024:
        raise ValueError("invalid credential")
    live_scope = _core_mailbox_scope("password_reset", domain, address, remote_id)

    with _transaction() as db:
        prior = db.execute("SELECT * FROM maily_remote_operations WHERE actor=? AND idempotency_key=?",
                           (actor, key)).fetchone()
        if prior:
            fingerprint = (prior["action"], prior["domain"].casefold(), prior["address"].casefold(),
                           prior["remote_id"], prior["desired"])
            expected = ("password_reset", domain.casefold(), address.casefold(), remote_id, "credential_reset")
            if fingerprint != expected:
                raise OperationConflict("idempotency_conflict")
            # Passwords are intentionally uncomparable after the request. The
            # same key is status-only and never replays the supplied secret.
            if prior["state"] in ("pending", "uncertain"):
                raise OperationUncertain("credential_reset_uncertain")
            raise OperationConflict("credential_reset_key_used")
        if db.execute("""SELECT 1 FROM maily_remote_operations WHERE remote_id=?
                        AND action!='password_reset' AND state IN ('pending','uncertain') LIMIT 1""",
                      (remote_id,)).fetchone():
            raise OperationConflict("operation_pending")
        operation_id = uuid.uuid4().hex
        created = _now()
        db.execute("""INSERT INTO maily_remote_operations
            (id,actor,idempotency_key,action,domain,address,remote_id,desired,state,created_at,updated_at)
            VALUES(?,?,?,'password_reset',?,?,?,'credential_reset','pending',?,?)""",
                   (operation_id, actor, key, domain.casefold(), address.casefold(), remote_id, created, created))
        db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id, "pending", created))
        _record_operation_scope(db, operation_id, "password_reset", live_scope,
                                kind="mailbox.password_reset")
        row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())

    if getattr(core, "resource_context", None) is not None and not callable(pre_write):
        _transition(operation_id, "failed")
        raise OperationConflict("core_pre_write_authorization_required")
    if callable(pre_write):
        try:
            with _transaction() as db:
                scope_for_write = _stored_operation_scope(db, operation_id, live_scope)
            _assert_same_scope(scope_for_write, "password_reset", domain, address, remote_id)
            pre_write(row["id"])
        except Exception:
            _transition(operation_id, "failed")
            raise

    try:
        identity = provider.read_individual_identity(address)
        if not isinstance(identity, dict) or identity.get("id") != remote_id:
            _transition(operation_id, "failed")
            raise OperationConflict("identity_unconfirmed")
        result = provider.set_account_password_jmap(remote_id, password, domain=domain)
        if not isinstance(result, dict) or result.get("state") not in ("confirmed", "accepted_unverified"):
            _transition(operation_id, "uncertain")
            raise OperationUncertain("credential_reset_uncertain")
        _transition(operation_id, "confirmed")
        return {"id": operation_id, "state": "accepted_unverified"}
    except (OperationConflict, OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc, WriteUncertain):
            _transition(operation_id, "uncertain")
            raise OperationUncertain("credential_reset_uncertain") from None
        _transition(operation_id, "failed")
        raise OperationConflict("credential_reset_rejected") from None
    except Exception:
        _transition(operation_id, "uncertain")
        raise OperationUncertain("credential_reset_uncertain") from None


def _domain_transition(operation_id, state, remote_id=None):
    with _transaction() as db:
        row=db.execute("SELECT state,remote_id FROM maily_remote_domain_operations WHERE id=?",(operation_id,)).fetchone()
        if not row:
            raise OperationConflict("domain_operation_missing")
        if row["state"] == "confirmed":
            return
        selected_id = remote_id if remote_id is not None else row["remote_id"]
        db.execute("UPDATE maily_remote_domain_operations SET state=?,remote_id=?,updated_at=? WHERE id=?",
                   (state,selected_id,_now(),operation_id))
        db.execute("INSERT INTO maily_remote_domain_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,state,_now()))


def _bind_created_domain(operation_id, domain, remote_id):
    with _transaction() as db:
        operation=db.execute("SELECT * FROM maily_remote_domain_operations WHERE id=?",(operation_id,)).fetchone()
        if not operation or operation["domain"]!=domain or operation["remote_id"]!=remote_id:
            raise OperationConflict("domain_identity_conflict")
        if getattr(core, "resource_context", None) is not None:
            scope_row = db.execute(
                "SELECT * FROM maily_remote_operation_scopes WHERE operation_id=? "
                "AND operation_kind='domain_create'", (operation_id,)).fetchone()
            if scope_row is None:
                raise OperationConflict("domain_operation_scope_missing")
            scope = _core_domain_creation_scope(domain, connection=db)
            if (scope.account_id != scope_row["account_id"]
                    or scope.service_id != scope_row["service_id"]):
                raise OperationConflict("domain_creation_authorization_changed")
            from maily.core_limits import LIMIT_PERMISSION, service_snapshot
            service = service_snapshot(core, permission=LIMIT_PERMISSION,
                                       context=scope.context)
            storage_limit = service.value("storage", unit="bytes")
            if storage_limit is None:
                raise OperationConflict("email_entitlement_unknown")
            resource = core.resource_context.register(
                scope.account_id, scope.service_id, "maily.domain", remote_id,
                {"domain": domain})
            resource_id = getattr(resource, "id", None)
            if not isinstance(resource_id, str) or not resource_id:
                raise OperationConflict("domain_resource_registration_failed")
            association_id = uuid.uuid4().hex
            revision = max(1, int(getattr(resource, "revision", 1)))
            existing_link = db.execute(
                "SELECT 1 FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
                (domain,)).fetchone()
            if existing_link:
                core.resource_context.invalidate(resource_id, expected_revision=revision)
                raise OperationConflict("domain_already_linked")
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,resource_id,created_at,association_id,
                 resource_revision,state,registry_state)
                VALUES(?,?,?,?,?,?,?,'active','active')""",
                (domain, scope.account_id, scope.service_id, resource_id, _now(),
                 association_id, revision))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (_now(), str(core.identity.admin_subject()), "associate", "domain",
                 association_id, scope.account_id, scope.service_id, domain))
            db.execute("UPDATE maily_remote_operation_scopes SET domain_association_id=?,domain_resource_id=? WHERE operation_id=?",
                       (association_id, resource_id, operation_id))
            existing = db.execute("SELECT client_id FROM email_domains WHERE domain=? COLLATE NOCASE",
                                  (domain,)).fetchone()
            if existing and existing["client_id"] not in (None, scope.account_id):
                raise OperationConflict("domain_catalog_conflict")
            if existing is None:
                db.execute("""INSERT INTO email_domains
                    (domain,client_id,state,quota_bytes,used_bytes,observed_at)
                    VALUES(?,?,'active',?,0,?)""",
                    (domain, scope.account_id, storage_limit, _now()))
            elif existing["client_id"] is None:
                db.execute("UPDATE email_domains SET client_id=?,state='active',observed_at=? "
                           "WHERE domain=? COLLATE NOCASE AND client_id IS NULL",
                           (scope.account_id, _now(), domain))
            db.execute("UPDATE maily_remote_domain_operations SET state='confirmed',updated_at=? WHERE id=?",
                       (_now(), operation_id))
            db.execute("INSERT INTO maily_remote_domain_operation_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id, "confirmed", _now()))
            return
        existing=db.execute("SELECT * FROM email_domains WHERE domain=?",(domain,)).fetchone()
        if existing is None:
            db.execute("INSERT INTO email_domains(domain,client_id,state,quota_bytes,used_bytes,observed_at) VALUES(?,NULL,'active',0,0,?)",
                       (domain,_now()))
        db.execute("UPDATE maily_remote_domain_operations SET state='confirmed',updated_at=? WHERE id=?",
                   (_now(),operation_id))
        db.execute("INSERT INTO maily_remote_domain_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,"confirmed",_now()))


def _reconcile_domain_create(provider, row):
    remote_id=row["remote_id"]
    if not remote_id:
        raise OperationUncertain("domain_create_uncertain")
    try:
        matches=[item for item in provider.list_principals("domain")
                 if item.get("id")==remote_id and item.get("name","").casefold()==row["domain"].casefold()]
    except Exception:
        _domain_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_create_uncertain") from None
    if len(matches)!=1:
        _domain_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_create_uncertain")
    try:
        _bind_created_domain(row["id"],row["domain"],remote_id)
    except Exception:
        _domain_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_catalog_binding_uncertain") from None
    return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","reconciled":True}


def execute_domain_create(provider, actor, key, domain, *, pre_write=None):
    """Create one Stalwart domain, journal it, and leave Core ownership empty."""
    try:
        domain=normalize_domain(domain)
    except (TypeError,ValueError) as exc:
        raise ValueError("invalid domain") from exc
    if not isinstance(actor,str) or not actor or len(actor)>256:
        raise OperationConflict("actor_missing")
    if not isinstance(key,str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    live_scope = _core_domain_creation_scope(domain)
    if getattr(core, "resource_context", None) is not None and not callable(pre_write):
        raise OperationConflict("core_pre_write_authorization_required")
    replay=False
    with _transaction() as db:
        prior=db.execute("SELECT * FROM maily_remote_domain_operations WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
        if prior:
            if (prior["action"],prior["domain"].casefold()) != ("create",domain.casefold()):
                raise OperationConflict("idempotency_conflict")
            row=dict(prior);replay=True
        else:
            if (db.execute("SELECT 1 FROM email_domains WHERE domain=? LIMIT 1",(domain,)).fetchone()
                    or operation_storage.domain_has_any_assignment(domain, connection=db)):
                raise OperationConflict("domain_already_catalogued")
            lifecycle_pending=db.execute("""SELECT 1 FROM maily_remote_domain_operations
                WHERE domain=? AND state IN ('pending','uncertain')
                UNION SELECT 1 FROM maily_remote_domain_mutations
                WHERE domain=? AND state IN ('pending','uncertain')
                UNION SELECT 1 FROM maily_remote_domain_deletions
                WHERE domain=? AND state IN ('pending','uncertain') LIMIT 1""",
                (domain,domain,domain)).fetchone()
            if lifecycle_pending:
                raise OperationConflict("domain_operation_pending")
            operation_id=uuid.uuid4().hex
            created=_now()
            db.execute("""INSERT INTO maily_remote_domain_operations
                (id,actor,idempotency_key,action,domain,state,created_at,updated_at)
                VALUES(?,?,?,'create',?,'pending',?,?)""",(operation_id,actor,key,domain,created,created))
            db.execute("INSERT INTO maily_remote_domain_operation_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id,"pending",created))
            _record_operation_scope(db, operation_id, "create", live_scope,
                                    kind="domain_create")
            row=dict(db.execute("SELECT * FROM maily_remote_domain_operations WHERE id=?",(operation_id,)).fetchone())
        scope_for_write = _stored_operation_scope(db, row["id"], live_scope) if live_scope else None
    if replay:
        if row["state"]=="confirmed":
            return {"id":row["id"],"remote_id":row["remote_id"],"state":"confirmed","replayed":True}
        if row["state"]=="failed":
            raise OperationConflict("domain_create_failed")
        return _reconcile_domain_create(provider,row)
    try:
        if scope_for_write is not None:
            current_scope = _core_domain_creation_scope(domain)
            if (current_scope.account_id != scope_for_write.account_id
                    or current_scope.service_id != scope_for_write.service_id):
                raise OperationConflict("domain_creation_authorization_changed")
            pre_write(row["id"])
        result=provider.create_domain(domain)
        remote_id=result.get("id") if isinstance(result,dict) else None
        if not isinstance(remote_id,str) or not 1<=len(remote_id)<=256 or any(ord(c)<32 for c in remote_id):
            _domain_transition(row["id"],"uncertain")
            raise OperationUncertain("domain_create_uncertain")
        _domain_transition(row["id"],"pending",remote_id)
        _bind_created_domain(row["id"],domain,remote_id)
        return {"id":row["id"],"remote_id":remote_id,"state":"confirmed"}
    except (OperationConflict,OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc,WriteUncertain):
            _domain_transition(row["id"],"uncertain",getattr(exc,"remote_id",None))
            raise OperationUncertain("domain_create_uncertain") from None
        _domain_transition(row["id"],"failed")
        raise OperationConflict("domain_create_rejected") from None
    except Exception:
        _domain_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_catalog_binding_uncertain") from None


def _domain_mutation_transition(operation_id, state):
    with _transaction() as db:
        row=db.execute("SELECT state FROM maily_remote_domain_mutations WHERE id=?",(operation_id,)).fetchone()
        if not row:
            raise OperationConflict("domain_mutation_missing")
        if row["state"] == "confirmed":
            return
        db.execute("UPDATE maily_remote_domain_mutations SET state=?,updated_at=? WHERE id=?",
                   (state,_now(),operation_id))
        db.execute("INSERT INTO maily_remote_domain_mutation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,state,_now()))


def execute_domain_update(provider, actor, key, domain, remote_id, enabled):
    """Change the enabled flag once; repeat submissions only reconcile by read."""
    domain=normalize_domain(domain)
    if not isinstance(actor,str) or not actor or len(actor)>256:
        raise OperationConflict("actor_missing")
    if not isinstance(key,str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if (not isinstance(remote_id,str) or not 1<=len(remote_id)<=256
            or any(ord(char)<32 for char in remote_id) or type(enabled) is not bool):
        raise ValueError("invalid domain mutation")
    action="enable" if enabled else "disable"
    core_action = "domain.enable" if enabled else "domain.disable"
    live_scope = _core_domain_scope(domain, core_action)
    with _transaction() as db:
        prior=db.execute("SELECT * FROM maily_remote_domain_mutations WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
        if prior:
            row=dict(prior)
            if (row["action"],row["domain"].casefold(),row["remote_id"]) != (action,domain.casefold(),remote_id):
                raise OperationConflict("idempotency_conflict")
            replay=True
        else:
            lifecycle_pending=db.execute("""SELECT 1 FROM maily_remote_domain_deletions
                WHERE domain=? AND state IN ('pending','uncertain')
                UNION SELECT 1 FROM maily_remote_domain_operations
                WHERE domain=? AND state IN ('pending','uncertain') LIMIT 1""",
                (domain,domain)).fetchone()
            if lifecycle_pending:
                raise OperationConflict("domain_operation_pending")
            pending=db.execute("SELECT 1 FROM maily_remote_domain_mutations WHERE (remote_id=? OR domain=?) AND state IN ('pending','uncertain') LIMIT 1",
                               (remote_id,domain)).fetchone()
            if pending:
                raise OperationConflict("domain_mutation_pending")
            operation_id=uuid.uuid4().hex
            now=_now()
            db.execute("""INSERT INTO maily_remote_domain_mutations
                (id,actor,idempotency_key,action,domain,remote_id,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'pending',?,?)""",
                (operation_id,actor,key,action,domain,remote_id,now,now))
            db.execute("INSERT INTO maily_remote_domain_mutation_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id,"pending",now))
            _record_operation_scope(db, operation_id, action, live_scope,
                                    kind=core_action)
            row=dict(db.execute("SELECT * FROM maily_remote_domain_mutations WHERE id=?",(operation_id,)).fetchone())
            replay=False
        scope_for_write = _stored_operation_scope(db, row["id"], live_scope) if live_scope else None
    if replay and row["state"] == "confirmed":
        return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","replayed":True}
    if replay and row["state"] == "failed":
        raise OperationConflict("domain_mutation_failed")
    try:
        observed=[item for item in provider.list_principals("domain")
                  if item.get("id")==remote_id and item.get("name","").casefold()==domain.casefold()]
        if len(observed)!=1:
            _domain_mutation_transition(row["id"],"uncertain" if replay else "failed")
            if replay:
                raise OperationUncertain("domain_mutation_uncertain")
            raise OperationConflict("domain_identity_unconfirmed")
        if observed[0].get("enable") is enabled:
            if row["state"]!="confirmed":
                # A no-op is confirmed from the read without issuing a write.
                _domain_mutation_transition(row["id"],"confirmed")
            return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","replayed":replay}
        if replay:
            _domain_mutation_transition(row["id"],"uncertain")
            raise OperationUncertain("domain_mutation_uncertain")
        _assert_same_domain_scope(scope_for_write, domain, core_action)
        provider.update_domain(remote_id,enabled)
        after=[item for item in provider.list_principals("domain")
               if item.get("id")==remote_id and item.get("name","").casefold()==domain.casefold()]
        if len(after)!=1 or after[0].get("enable") is not enabled:
            _domain_mutation_transition(row["id"],"uncertain")
            raise OperationUncertain("domain_mutation_uncertain")
        _domain_mutation_transition(row["id"],"confirmed")
        return {"id":row["id"],"remote_id":remote_id,"state":"confirmed"}
    except (OperationConflict,OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        uncertain=isinstance(exc,WriteUncertain) or replay
        _domain_mutation_transition(row["id"],"uncertain" if uncertain else "failed")
        if uncertain:
            raise OperationUncertain("domain_mutation_uncertain") from None
        raise OperationConflict("domain_mutation_rejected") from None
    except Exception:
        _domain_mutation_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_mutation_uncertain") from None


def _domain_deletion_transition(operation_id, state):
    with _transaction() as db:
        row=db.execute("SELECT state FROM maily_remote_domain_deletions WHERE id=?",(operation_id,)).fetchone()
        if not row:
            raise OperationConflict("domain_deletion_missing")
        if row["state"] == "confirmed":
            return
        db.execute("UPDATE maily_remote_domain_deletions SET state=?,updated_at=? WHERE id=?",
                   (state,_now(),operation_id))
        db.execute("INSERT INTO maily_remote_domain_deletion_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,state,_now()))


def _assert_domain_unassigned(db, domain):
    if getattr(core, "resource_context", None) is not None:
        assigned = db.execute(
            "SELECT 1 FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE "
            "AND state='active' LIMIT 1", (domain,)).fetchone()
        if assigned is None:
            raise OperationConflict("domain_service_association_missing")
        if db.execute(
                "SELECT 1 FROM maily_mailbox_service_links WHERE domain=? COLLATE NOCASE "
                "AND state='active' LIMIT 1", (domain,)).fetchone():
            raise OperationConflict("domain_has_local_accounts")
        if db.execute(
                "SELECT 1 FROM email_accounts WHERE domain=? COLLATE NOCASE LIMIT 1",
                (domain,)).fetchone():
            raise OperationConflict("domain_has_local_accounts")
        return
    if operation_storage.domain_has_any_assignment(domain):
        raise OperationConflict("domain_assigned")
    if db.execute("SELECT 1 FROM email_domains WHERE domain=? AND client_id IS NOT NULL LIMIT 1",(domain,)).fetchone():
        raise OperationConflict("domain_assigned")
    if db.execute("SELECT 1 FROM email_accounts WHERE domain=? LIMIT 1",(domain,)).fetchone():
        raise OperationConflict("domain_has_local_accounts")


def _confirm_domain_deletion(operation_id, domain, remote_id):
    with _transaction() as db:
        row=db.execute("SELECT * FROM maily_remote_domain_deletions WHERE id=?",(operation_id,)).fetchone()
        if not row or (row["domain"].casefold(),row["remote_id"]) != (domain.casefold(),remote_id):
            raise OperationConflict("domain_deletion_identity_conflict")
        _assert_domain_unassigned(db,domain)
        if getattr(core, "resource_context", None) is not None:
            link = db.execute(
                "SELECT association_id,account_id,service_id,resource_id,resource_revision "
                "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE "
                "AND state='active'", (domain,)).fetchone()
            if not link:
                raise OperationConflict("domain_service_association_missing")
            operation_scope = db.execute(
                "SELECT account_id,service_id,domain_association_id,domain_resource_id "
                "FROM maily_remote_operation_scopes WHERE operation_id=? "
                "AND operation_kind='domain.delete'", (operation_id,)).fetchone()
            if (operation_scope is None
                    or operation_scope["account_id"] != link["account_id"]
                    or operation_scope["service_id"] != link["service_id"]
                    or operation_scope["domain_association_id"] != link["association_id"]
                    or operation_scope["domain_resource_id"] != link["resource_id"]):
                raise OperationConflict("domain_delete_association_changed")
            local_domain = db.execute(
                "SELECT client_id FROM email_domains WHERE domain=? COLLATE NOCASE",
                (domain,)).fetchone()
            if local_domain and local_domain["client_id"] not in (None, link["account_id"]):
                raise OperationConflict("domain_catalog_owner_changed")
            core.resource_context.invalidate(
                link["resource_id"], expected_revision=link["resource_revision"])
            db.execute("UPDATE maily_domain_service_links SET state='revoked',registry_state='revoked',revoked_at=? "
                       "WHERE domain=? COLLATE NOCASE AND state='active'", (_now(), domain))
            db.execute("""INSERT INTO maily_association_audit
                (at,actor,action,resource_type,association_id,account_id,service_id,resource_ref)
                VALUES(?,?,?,?,?,?,?,?)""",
                (_now(), str(core.identity.admin_subject()), "revoke", "domain",
                 link["association_id"], link["account_id"], link["service_id"], domain))
        if getattr(core, "resource_context", None) is not None:
            db.execute("DELETE FROM email_domains WHERE domain=? COLLATE NOCASE "
                       "AND (client_id IS NULL OR client_id=?)", (domain, link["account_id"]))
        else:
            db.execute("DELETE FROM email_domains WHERE domain=? AND client_id IS NULL",(domain,))
        db.execute("UPDATE maily_remote_domain_deletions SET state='confirmed',updated_at=? WHERE id=?",
                   (_now(),operation_id))
        db.execute("INSERT INTO maily_remote_domain_deletion_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,"confirmed",_now()))


def _reconcile_domain_deletion(provider, row):
    domain,remote_id=row["domain"],row["remote_id"]
    try:
        domains=provider.list_principals("domain")
        matches=[item for item in domains if item.get("id")==remote_id
                 or item.get("name","").casefold()==domain.casefold()]
    except Exception:
        _domain_deletion_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_deletion_uncertain") from None
    if matches:
        _domain_deletion_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_deletion_uncertain")
    try:
        _confirm_domain_deletion(row["id"],domain,remote_id)
    except Exception:
        _domain_deletion_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_deletion_binding_uncertain") from None
    return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","replayed":True}


def execute_domain_delete(provider, actor, key, domain, remote_id, confirmation):
    """Delete only a confirmed, unassigned empty domain, once per operation key."""
    domain=normalize_domain(domain)
    if not isinstance(actor,str) or not actor or len(actor)>256:
        raise OperationConflict("actor_missing")
    if not isinstance(key,str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if (not isinstance(remote_id,str) or not 1<=len(remote_id)<=256
            or any(ord(char)<32 for char in remote_id) or confirmation!=domain):
        raise ValueError("invalid domain deletion")
    live_scope = _core_domain_scope(domain, "domain.delete")
    with _transaction() as db:
        _assert_domain_unassigned(db,domain)
        prior=db.execute("SELECT * FROM maily_remote_domain_deletions WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
        if prior:
            row=dict(prior)
            if (row["domain"].casefold(),row["remote_id"]) != (domain.casefold(),remote_id):
                raise OperationConflict("idempotency_conflict")
            replay=True
        else:
            lifecycle_pending=db.execute("""SELECT 1 FROM maily_remote_domain_deletions
                WHERE (remote_id=? OR domain=?) AND state IN ('pending','uncertain')
                UNION SELECT 1 FROM maily_remote_domain_mutations
                WHERE (remote_id=? OR domain=?) AND state IN ('pending','uncertain')
                UNION SELECT 1 FROM maily_remote_domain_operations
                WHERE domain=? AND state IN ('pending','uncertain') LIMIT 1""",
                (remote_id,domain,remote_id,domain,domain)).fetchone()
            pending=lifecycle_pending
            if pending:
                raise OperationConflict("domain_deletion_pending")
            operation_id=uuid.uuid4().hex
            now=_now()
            db.execute("""INSERT INTO maily_remote_domain_deletions
                (id,actor,idempotency_key,domain,remote_id,state,created_at,updated_at)
                VALUES(?,?,?,?,?,'pending',?,?)""",
                (operation_id,actor,key,domain,remote_id,now,now))
            db.execute("INSERT INTO maily_remote_domain_deletion_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id,"pending",now))
            _record_operation_scope(db, operation_id, "delete", live_scope,
                                    kind="domain.delete")
            row=dict(db.execute("SELECT * FROM maily_remote_domain_deletions WHERE id=?",(operation_id,)).fetchone())
            replay=False
        scope_for_write = _stored_operation_scope(db, row["id"], live_scope) if live_scope else None
    if replay and row["state"]=="confirmed":
        return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","replayed":True}
    if replay and row["state"]=="failed":
        raise OperationConflict("domain_deletion_failed")
    if replay:
        return _reconcile_domain_deletion(provider,row)
    try:
        matches=[item for item in provider.list_principals("domain")
                 if item.get("id")==remote_id and item.get("name","").casefold()==domain.casefold()]
        if len(matches)!=1:
            _domain_deletion_transition(row["id"],"failed")
            raise OperationConflict("domain_identity_unconfirmed")
        _assert_same_domain_scope(scope_for_write, domain, "domain.delete")
        provider.delete_domain(domain,remote_id,confirmation)
        domains=provider.list_principals("domain")
        remaining=[item for item in domains if item.get("id")==remote_id
                   or item.get("name","").casefold()==domain.casefold()]
        if remaining:
            _domain_deletion_transition(row["id"],"uncertain")
            raise OperationUncertain("domain_deletion_uncertain")
        _confirm_domain_deletion(row["id"],domain,remote_id)
        return {"id":row["id"],"remote_id":remote_id,"state":"confirmed"}
    except (OperationConflict,OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        uncertain=isinstance(exc,WriteUncertain)
        _domain_deletion_transition(row["id"],"uncertain" if uncertain else "failed")
        if uncertain:
            raise OperationUncertain("domain_deletion_uncertain") from None
        raise OperationConflict("domain_deletion_rejected") from None
    except Exception:
        _domain_deletion_transition(row["id"],"uncertain")
        raise OperationUncertain("domain_deletion_uncertain") from None


def _account_create_transition(operation_id, state, remote_id=None):
    with _transaction() as db:
        row=db.execute("SELECT state,remote_id FROM maily_remote_account_creates WHERE id=?",(operation_id,)).fetchone()
        if not row:
            raise OperationConflict("account_create_missing")
        if row["state"] == "confirmed":
            return
        selected_id=remote_id if remote_id is not None else row["remote_id"]
        db.execute("UPDATE maily_remote_account_creates SET state=?,remote_id=?,updated_at=? WHERE id=?",
                   (state,selected_id,_now(),operation_id))
        db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,state,_now()))


def _account_create_authorised(db, client_id, domain, expected_association_id=None):
    from maily.services.mail_authorization import authorised
    return authorised(db,client_id,domain,
                      expected_association_id=expected_association_id)


def _bind_created_account(operation_id, remote_id):
    with _transaction() as db:
        operation=db.execute("SELECT * FROM maily_remote_account_creates WHERE id=?",(operation_id,)).fetchone()
        if not operation or operation["remote_id"]!=remote_id:
            raise OperationConflict("account_create_identity_conflict")
        operation_scope = (db.execute(
            "SELECT domain_association_id FROM maily_remote_operation_scopes "
            "WHERE operation_id=? AND operation_kind='account_create'",
            (operation_id,)).fetchone() if getattr(core, "resource_context", None) is not None else None)
        expected_association = (operation_scope["domain_association_id"]
                                if operation_scope else None)
        if (getattr(core, "resource_context", None) is not None and operation_scope is None) or not _account_create_authorised(
                db,operation["client_id"],operation["domain"],expected_association):
            db.execute("UPDATE maily_remote_account_creates SET state='uncertain',updated_at=? WHERE id=?",
                       (_now(),operation_id))
            if not db.execute("SELECT 1 FROM maily_remote_account_create_events WHERE operation_id=? AND state='authorization_revoked'",
                              (operation_id,)).fetchone():
                db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                           (operation_id,"authorization_revoked",_now()))
                db.execute("INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                           (_now(),operation["actor"],"mailbox_remote_confirmed_unassociated",operation["address"],
                            "operation_id="+operation_id+"; remote_id="+remote_id+"; authorization_revoked=true"))
            return False
        existing=db.execute("SELECT id,client_id,domain,quota_bytes FROM email_accounts WHERE address=? COLLATE NOCASE",
                            (operation["address"],)).fetchone()
        if existing:
            if (existing["client_id"],existing["domain"],existing["quota_bytes"]) != (
                    operation["client_id"],operation["domain"],operation["quota_bytes"]):
                raise OperationConflict("account_catalog_conflict")
        else:
            if getattr(core, "resource_context", None) is not None:
                from maily.core_limits import LIMIT_PERMISSION, service_snapshot
                context = core.account_context(operation["client_id"])
                service = service_snapshot(core, permission=LIMIT_PERMISSION,
                                           context=context)
                domain_limit = service.value("storage", unit="bytes")
                if domain_limit is None:
                    raise OperationConflict("email_entitlement_unknown")
                domain_row = db.execute(
                    "SELECT client_id FROM email_domains WHERE domain=? COLLATE NOCASE",
                    (operation["domain"],)).fetchone()
                if domain_row and domain_row["client_id"] not in (None, operation["client_id"]):
                    raise OperationConflict("domain_catalog_conflict")
                if domain_row is None:
                    db.execute("""INSERT INTO email_domains
                        (domain,client_id,state,quota_bytes,used_bytes,observed_at)
                        VALUES(?,?,'active',?,0,?)""",
                        (operation["domain"], operation["client_id"], domain_limit, _now()))
                elif domain_row["client_id"] is None:
                    db.execute("UPDATE email_domains SET client_id=?,state='active',observed_at=? "
                               "WHERE domain=? COLLATE NOCASE AND client_id IS NULL",
                               (operation["client_id"], _now(), operation["domain"]))
            db.execute("INSERT INTO email_accounts(id,address,domain,client_id,state,quota_bytes,used_bytes,observed_at) VALUES(?,?,?,?,'active',?,0,?)",
                       (uuid.uuid4().hex,operation["address"],operation["domain"],operation["client_id"],
                        operation["quota_bytes"],_now()))
            from maily.handlers.email_manager import bind_account_service
            bound = bind_account_service(db, db.execute(
                'SELECT id FROM email_accounts WHERE address=? COLLATE NOCASE',
                (operation['address'],)).fetchone()['id'], operation['client_id'],
                operation['domain'], remote_id=remote_id)
            if not bound:
                raise OperationConflict("mailbox_service_binding_failed")
        db.execute("UPDATE maily_remote_account_creates SET state='confirmed',updated_at=? WHERE id=?",
                   (_now(),operation_id))
        db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,"confirmed",_now()))
        db.execute("INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                   (_now(),operation["actor"],"mailbox_create_confirmed",operation["address"],
                    "correlation_id="+operation_id+"; operation_id="+operation_id+
                    "; remote_id="+remote_id+"; credential=accepted_unverified"))
        return True


def _reconcile_account_create(provider, row):
    remote_id=row.get("remote_id")
    if not remote_id:
        raise OperationUncertain("account_create_identity_unknown", operation_id=row["id"])
    with _transaction() as db:
        operation_scope = (db.execute(
            "SELECT domain_association_id FROM maily_remote_operation_scopes "
            "WHERE operation_id=? AND operation_kind='account_create'",
            (row["id"],)).fetchone() if getattr(core, "resource_context", None) is not None else None)
        expected_association = (operation_scope["domain_association_id"]
                                if operation_scope else None)
        currently_authorised = not (getattr(core, "resource_context", None) is not None
                                    and operation_scope is None) and _account_create_authorised(
            db,row["client_id"],row["domain"],expected_association)
    if not currently_authorised:
        _account_create_transition(row["id"],"uncertain")
        with _transaction() as db:
            recorded=db.execute("SELECT 1 FROM maily_remote_account_create_events WHERE operation_id=? AND state='authorization_revoked'",
                                (row["id"],)).fetchone()
            if not recorded:
                db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                           (row["id"],"authorization_revoked",_now()))
                db.execute("INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                           (_now(),row["actor"],"mailbox_remote_confirmed_unassociated",row["address"],
                            "operation_id="+row["id"]+"; remote_id="+remote_id+"; authorization_revoked=true"))
        raise OperationUncertain("account_create_authorization_changed", operation_id=row["id"])
    try:
        identity=provider.read_individual_identity(row["address"])
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain", operation_id=row["id"]) from None
    if (not isinstance(identity,dict) or identity.get("id")!=remote_id
            or identity.get("type")!="individual"
            or row["address"].casefold() not in {item.casefold() for item in identity.get("emails",[])}
            or identity.get("quota")!=row["quota_bytes"]):
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain", operation_id=row["id"])
    try:
        bound=_bind_created_account(row["id"],remote_id)
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_catalog_binding_uncertain", operation_id=row["id"]) from None
    if not bound:
        raise OperationUncertain("account_create_authorization_changed", operation_id=row["id"])
    return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","reconciled":True}


def execute_account_create(provider, actor, key, client_id, domain, address, quota_bytes, password, *, pre_write=None):
    """Create one JMAP mailbox and bind it only after identity and Core recheck.

    The password is passed only to the provider during this request. It is
    deliberately absent from the operation journal, events, audit and replay.
    """
    try:
        domain=normalize_domain(domain)
    except (TypeError,ValueError) as exc:
        raise ValueError("invalid domain") from exc
    address=address.casefold() if isinstance(address,str) else address
    if (not isinstance(address,str) or not EMAIL.fullmatch(address)
            or address.rsplit("@",1)[-1]!=domain.casefold()):
        raise ValueError("invalid address")
    if type(quota_bytes) is not int or quota_bytes<=0 or quota_bytes>MAX_QUOTA:
        raise ValueError("invalid quota")
    if not isinstance(password,str) or not 12<=len(password)<=1024:
        raise ValueError("invalid credential")
    if not isinstance(actor,str) or not actor or len(actor)>256:
        raise OperationConflict("actor_missing")
    if not isinstance(client_id,str) or not client_id or len(client_id)>256:
        raise OperationConflict("client_missing")
    if not isinstance(key,str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    from maily.adapters import stalwart_write
    if getattr(core, "resource_context", None) is not None:
        if not callable(pre_write):
            raise OperationConflict("core_pre_write_authorization_required")
    elif not (stalwart_write.OPERATIONAL_WRITES_ENABLED and stalwart_write.JMAP_WRITE_ENABLED):
        raise EmailProviderError("Stalwart writes disabled")

    replay=False
    with _transaction() as db:
        prior=db.execute("SELECT * FROM maily_remote_account_creates WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
        if prior:
            fingerprint=(prior["client_id"],prior["domain"].casefold(),prior["address"].casefold(),prior["quota_bytes"])
            if fingerprint!=(client_id,domain.casefold(),address.casefold(),quota_bytes):
                raise OperationConflict("idempotency_conflict")
            row=dict(prior);replay=True
        else:
            if not _account_create_authorised(db,client_id,domain):
                raise OperationConflict("account_create_unauthorized")
            if db.execute("SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE",(address,)).fetchone():
                raise OperationConflict("account_already_catalogued")
            if db.execute("SELECT 1 FROM maily_remote_account_creates WHERE address=? COLLATE NOCASE AND state IN ('pending','uncertain') LIMIT 1",
                          (address,)).fetchone():
                raise OperationConflict("account_create_pending")
            operation_id=uuid.uuid4().hex;created=_now()
            db.execute("""INSERT INTO maily_remote_account_creates
                (id,actor,idempotency_key,client_id,domain,address,quota_bytes,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,'pending',?,?)""",
                       (operation_id,actor,key,client_id,domain,address,quota_bytes,created,created))
            db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id,"pending",created))
            row=dict(db.execute("SELECT * FROM maily_remote_account_creates WHERE id=?",(operation_id,)).fetchone())
            if getattr(core, "resource_context", None) is not None:
                domain_link = db.execute(
                    "SELECT account_id,service_id,association_id,resource_id,state "
                    "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
                    (domain,)).fetchone()
                if (domain_link is None or domain_link["state"] != "active"
                        or domain_link["account_id"] != client_id
                        or not domain_link["resource_id"]):
                    raise OperationConflict("account_create_scope_changed", operation_id=operation_id)
                db.execute("""INSERT INTO maily_remote_operation_scopes
                    (operation_id,operation_kind,account_id,service_id,domain,
                     domain_association_id,domain_resource_id,created_at)
                    VALUES(?,'account_create',?,?,?,?,?,?)""",
                    (operation_id,client_id,domain_link["service_id"],domain,
                     domain_link["association_id"],domain_link["resource_id"],created))
    if replay:
        if row["state"]=="confirmed":
            return {"id":row["id"],"remote_id":row["remote_id"],"state":"confirmed","replayed":True}
        if row["state"]=="failed":
            raise OperationConflict("account_create_failed", operation_id=row["id"])
        return _reconcile_account_create(provider,row)

    if callable(pre_write):
        try:
            with _transaction() as db:
                scope_row = db.execute(
                    "SELECT domain_association_id FROM maily_remote_operation_scopes "
                    "WHERE operation_id=? AND operation_kind='account_create'",
                    (row["id"],)).fetchone()
                # The Core's real SQLitePluginStorage closes the connection
                # when its transaction context exits. Keep the live-link
                # authorization check inside the transaction that owns db.
                authorized = (scope_row is not None and _account_create_authorised(
                    db, client_id, domain, scope_row["domain_association_id"]))
            if not authorized:
                raise OperationConflict("account_create_authorization_changed", operation_id=row["id"])
            pre_write(row["id"])
        except Exception as exc:
            _account_create_transition(row["id"], "failed")
            if getattr(exc, "operation_id", None) is None:
                try:
                    exc.operation_id = row["id"]
                except Exception:
                    pass
            raise

    try:
        result=provider.create_individual(address,quota_bytes,password=password)
        remote_id=result.get("id") if isinstance(result,dict) else None
        if not isinstance(remote_id,str) or not 1<=len(remote_id)<=256 or any(ord(c)<32 for c in remote_id):
            _account_create_transition(row["id"],"uncertain")
            raise OperationUncertain("account_create_uncertain", operation_id=row["id"])
        _account_create_transition(row["id"],"pending",remote_id)
    except (OperationConflict,OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc,WriteUncertain):
            _account_create_transition(row["id"],"uncertain",getattr(exc,"remote_id",None))
            raise OperationUncertain("account_create_uncertain", operation_id=row["id"]) from None
        _account_create_transition(row["id"],"failed")
        raise OperationConflict("account_create_rejected", operation_id=row["id"]) from None
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain", operation_id=row["id"]) from None
    return _reconcile_account_create(provider,{**row,"remote_id":remote_id})


def reconcile_account_create(provider, actor, key, client_id, domain, address, quota_bytes):
    """Read-only replay path; it has no password parameter and cannot create."""
    try:
        domain=normalize_domain(domain)
    except (TypeError,ValueError) as exc:
        raise ValueError("invalid domain") from exc
    address=address.casefold() if isinstance(address,str) else address
    if (not isinstance(address,str) or not EMAIL.fullmatch(address)
            or address.rsplit("@",1)[-1]!=domain.casefold()
            or type(quota_bytes) is not int or quota_bytes<=0 or quota_bytes>MAX_QUOTA
            or not isinstance(actor,str) or not actor or len(actor)>256
            or not isinstance(client_id,str) or not client_id or len(client_id)>256
            or not isinstance(key,str) or not _KEY.fullmatch(key)):
        raise ValueError("invalid account reconciliation request")
    with _transaction() as db:
        prior=db.execute("SELECT * FROM maily_remote_account_creates WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
    if not prior:
        raise OperationConflict("account_create_missing")
    row=dict(prior)
    fingerprint=(row["client_id"],row["domain"].casefold(),row["address"].casefold(),row["quota_bytes"])
    if fingerprint!=(client_id,domain.casefold(),address.casefold(),quota_bytes):
        raise OperationConflict("idempotency_conflict")
    if row["state"]=="confirmed":
        return {"id":row["id"],"remote_id":row["remote_id"],"state":"confirmed","replayed":True}
    if row["state"]=="failed":
        raise OperationConflict("account_create_failed", operation_id=row["id"])
    return _reconcile_account_create(provider,row)


def _list_intent_hash(action, address, description, recipients):
    payload = {'action': action, 'address': address.casefold(),
               'description': description, 'recipients': sorted(recipients, key=str.casefold)}
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(raw).hexdigest()


def _list_transition(operation_id, state, remote_id=None):
    with _transaction() as db:
        row = db.execute('SELECT state,remote_id FROM maily_remote_list_operations WHERE id=?',
                         (operation_id,)).fetchone()
        if not row:
            raise OperationConflict('mailing_list_operation_missing')
        if row['state'] == 'confirmed':
            return
        selected_id = remote_id if remote_id is not None else row['remote_id']
        db.execute('UPDATE maily_remote_list_operations SET state=?,remote_id=?,updated_at=? WHERE id=?',
                   (state, selected_id, _now(), operation_id))
        db.execute('INSERT INTO maily_remote_list_operation_events(operation_id,state,at) VALUES(?,?,?)',
                   (operation_id, state, _now()))


def _reconcile_list_operation(provider, row, description, recipients):
    remote_id = row['remote_id']
    try:
        observed = provider.read_mailing_list(remote_id) if remote_id else None
        if row['action'] == 'create' and observed is None:
            matches = [item for item in provider.list_mailing_lists(row['domain_id'])
                       if item.get('emailAddress', '').casefold() == row['address'].casefold()]
            if len(matches) == 1:
                remote_id = matches[0]['id']
                observed = provider.read_mailing_list(remote_id)
                _list_transition(row['id'], 'uncertain', remote_id)
        if row['action'] == 'delete':
            matched = observed is None
        elif observed is None or observed.get('emailAddress', '').casefold() != row['address'].casefold():
            matched = False
        elif row['action'] == 'recipients':
            actual = sorted(observed.get('recipients', []), key=str.casefold)
            matched = _list_intent_hash('recipients', row['address'], '', actual) == row['intent_hash']
        else:
            actual = sorted(observed.get('recipients', []), key=str.casefold)
            matched = _list_intent_hash('create', row['address'], observed.get('description', ''), actual) == row['intent_hash']
    except Exception:
        matched = False
    state = 'confirmed' if matched else 'uncertain'
    _list_transition(row['id'], state, remote_id if row['action'] == 'create' else None)
    if not matched:
        raise OperationUncertain('mailing_list_operation_uncertain')
    return {'id': row['id'], 'remote_id': remote_id, 'state': 'confirmed', 'replayed': True}


def execute_mailing_list_operation(provider, actor, key, action, domain_id, address, *,
                                   remote_id=None, recipients=(), description='', confirmation='',
                                   domain=None, pre_write=None):
    """Journal a mailing-list change without storing member addresses in the journal."""
    from maily.adapters import stalwart_write
    if not (stalwart_write.OPERATIONAL_WRITES_ENABLED and stalwart_write.JMAP_WRITE_ENABLED):
        raise EmailProviderError('Stalwart writes disabled')
    if not isinstance(actor, str) or not actor or len(actor) > 256:
        raise OperationConflict('actor_missing')
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError('invalid idempotency key')
    if action not in ('create', 'recipients', 'delete'):
        raise ValueError('invalid mailing list operation')
    if not isinstance(domain_id, str) or not domain_id or len(domain_id) > 256:
        raise ValueError('invalid domain id')
    if not isinstance(address, str) or not EMAIL.fullmatch(address):
        raise ValueError('invalid mailing list address')
    if not isinstance(recipients, (list, tuple, set)) or len(recipients) > 500:
        raise ValueError('invalid recipients')
    if any(not isinstance(item, str) or not EMAIL.fullmatch(item) for item in recipients):
        raise ValueError('invalid recipient address')
    recipients = sorted(set(recipients), key=str.casefold)
    if not isinstance(description, str) or len(description) > 500:
        raise ValueError('invalid description')
    if action == 'delete' and (not isinstance(confirmation, str)
                               or confirmation.casefold() != address.casefold()):
        raise ValueError('mailing list deletion confirmation mismatch')
    live_scope = _core_domain_scope(domain, {
        'create': 'list.create', 'recipients': 'list.update', 'delete': 'list.delete'
    }[action]) if isinstance(domain, str) else None
    if getattr(core, 'resource_context', None) is not None and not callable(pre_write):
        raise OperationConflict('core_pre_write_authorization_required')
    fingerprint = _list_intent_hash(action, address, description if action == 'create' else '', recipients)
    replay = False
    with _transaction() as db:
        prior = db.execute('SELECT * FROM maily_remote_list_operations WHERE actor=? AND idempotency_key=?',
                           (actor, key)).fetchone()
        if prior:
            expected = (prior['action'], prior['address'].casefold(), prior['domain_id'],
                        prior['intent_hash'])
            requested = (action, address.casefold(), domain_id, fingerprint)
            if action != 'create' and prior['remote_id'] != remote_id:
                raise OperationConflict('mailing_list_idempotency_conflict')
            if expected != requested:
                raise OperationConflict('mailing_list_idempotency_conflict')
            row = dict(prior)
            replay = True
        else:
            if action != 'create' and (not isinstance(remote_id, str) or not remote_id or len(remote_id) > 256):
                raise ValueError('invalid mailing list id')
            if action == 'create':
                conflict = db.execute("""SELECT 1 FROM maily_remote_list_operations
                    WHERE address=? COLLATE NOCASE AND action='create' AND state IN ('pending','uncertain') LIMIT 1""",
                    (address,)).fetchone()
            else:
                conflict = db.execute("""SELECT 1 FROM maily_remote_list_operations
                    WHERE remote_id=? AND state IN ('pending','uncertain') LIMIT 1""", (remote_id,)).fetchone()
            if conflict:
                raise OperationConflict('mailing_list_operation_pending')
            ident = uuid.uuid4().hex
            now = _now()
            db.execute('''INSERT INTO maily_remote_list_operations
                (id,actor,idempotency_key,action,address,domain_id,remote_id,intent_hash,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?, 'pending',?,?)''',
                (ident, actor, key, action, address, domain_id, remote_id, fingerprint, now, now))
            db.execute('INSERT INTO maily_remote_list_operation_events(operation_id,state,at) VALUES(?,?,?)',
                       (ident, 'pending', now))
            _record_operation_scope(db, ident, action, live_scope,
                                    kind='list.' + action if action != 'recipients' else 'list.update')
            row = dict(db.execute('SELECT * FROM maily_remote_list_operations WHERE id=?', (ident,)).fetchone())
        scope_for_write = _stored_operation_scope(db, row['id'], live_scope) if live_scope else None
    if replay:
        if row['state'] == 'confirmed':
            return {'id': row['id'], 'remote_id': row['remote_id'], 'state': 'confirmed', 'replayed': True}
        if row['state'] == 'failed':
            raise OperationConflict('mailing_list_operation_failed')
        return _reconcile_list_operation(provider, row, description, recipients)
    try:
        if scope_for_write is not None:
            _assert_same_domain_scope(scope_for_write, domain,
                                      {'create': 'list.create', 'recipients': 'list.update',
                                       'delete': 'list.delete'}[action])
            pre_write(row['id'])
        if action == 'create':
            result = provider.create_mailing_list(address, recipients, description)
            selected_id = result.get('id') if isinstance(result, dict) else None
            if not isinstance(selected_id, str) or not selected_id:
                raise OperationUncertain('mailing_list_operation_uncertain')
            _list_transition(row['id'], 'pending', selected_id)
            row['remote_id'] = selected_id
        elif action == 'recipients':
            provider.set_mailing_list_recipients(remote_id, address, recipients)
        else:
            provider.delete_mailing_list(remote_id, address, confirmation)
        return _reconcile_list_operation(provider, row, description, recipients)
    except (OperationConflict, OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc, WriteUncertain):
            _list_transition(row['id'], 'uncertain', getattr(exc, 'remote_id', None))
            raise OperationUncertain('mailing_list_operation_uncertain') from None
        _list_transition(row['id'], 'failed')
        raise OperationConflict('mailing_list_operation_rejected') from None
    except Exception:
        _list_transition(row['id'], 'uncertain')
        raise OperationUncertain('mailing_list_operation_uncertain') from None
