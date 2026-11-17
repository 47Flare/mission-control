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


class OperationConflict(EmailProviderError):
    """A key was reused with different intent or another operation is pending."""


class OperationUncertain(EmailProviderError):
    """The request may have applied; reconcile with the same key before retrying."""


_KEY = re.compile(r"^[0-9a-f]{32}$")
_ACTIONS = {"quota", "suspend", "reactivate", "alias_add", "alias_remove", "delete"}


def initialise():
    with core.repository.transaction() as db:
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
    _transition(row["id"], state)
    if state != "confirmed":
        raise OperationUncertain("operation_uncertain")
    return {"id": row["id"], "state": state, "reconciled": True}


def execute(provider, actor, key, action, domain, address, remote_id, value):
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
    fingerprint = (action, domain.casefold(), address, remote_id, desired)
    replay = False
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
            row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())

    if row["state"] == "confirmed":
        return {"id": row["id"], "state": "confirmed", "replayed": True}
    if replay and row["state"] in ("pending", "uncertain"):
        return _reconcile(provider, row)
    if row["state"] == "failed":
        raise OperationConflict("operation_failed")

    try:
        result = _apply(provider, row, value)
        if isinstance(result, dict) and result.get("state") == "confirmed":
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
        raise OperationConflict("operation_rejected") from None
    except Exception:
        _transition(row["id"], "uncertain")
        raise OperationUncertain("operation_uncertain") from None


def execute_password_reset(provider, actor, key, domain, address, remote_id, password):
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

    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
        row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())

    try:
        identity = provider.read_individual_identity(address)
        if not isinstance(identity, dict) or identity.get("id") != remote_id:
            _transition(operation_id, "failed")
            raise OperationConflict("identity_unconfirmed")
        result = provider.set_account_password_jmap(remote_id, password)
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        operation=db.execute("SELECT * FROM maily_remote_domain_operations WHERE id=?",(operation_id,)).fetchone()
        if not operation or operation["domain"]!=domain or operation["remote_id"]!=remote_id:
            raise OperationConflict("domain_identity_conflict")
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


def execute_domain_create(provider, actor, key, domain):
    """Create one Stalwart domain, journal it, and leave Core ownership empty."""
    try:
        domain=normalize_domain(domain)
    except (TypeError,ValueError) as exc:
        raise ValueError("invalid domain") from exc
    if not isinstance(actor,str) or not actor or len(actor)>256:
        raise OperationConflict("actor_missing")
    if not isinstance(key,str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    replay=False
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        prior=db.execute("SELECT * FROM maily_remote_domain_operations WHERE actor=? AND idempotency_key=?",
                         (actor,key)).fetchone()
        if prior:
            if (prior["action"],prior["domain"].casefold()) != ("create",domain.casefold()):
                raise OperationConflict("idempotency_conflict")
            row=dict(prior);replay=True
        else:
            if (db.execute("SELECT 1 FROM email_domains WHERE domain=? LIMIT 1",(domain,)).fetchone()
                    or core.hosting.domain_has_any_assignment(domain)):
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
            row=dict(db.execute("SELECT * FROM maily_remote_domain_operations WHERE id=?",(operation_id,)).fetchone())
    if replay:
        if row["state"]=="confirmed":
            return {"id":row["id"],"remote_id":row["remote_id"],"state":"confirmed","replayed":True}
        if row["state"]=="failed":
            raise OperationConflict("domain_create_failed")
        return _reconcile_domain_create(provider,row)
    try:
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
            row=dict(db.execute("SELECT * FROM maily_remote_domain_mutations WHERE id=?",(operation_id,)).fetchone())
            replay=False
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
    if core.hosting.domain_has_any_assignment(domain):
        raise OperationConflict("domain_assigned")
    if db.execute("SELECT 1 FROM email_domains WHERE domain=? AND client_id IS NOT NULL LIMIT 1",(domain,)).fetchone():
        raise OperationConflict("domain_assigned")
    if db.execute("SELECT 1 FROM email_accounts WHERE domain=? LIMIT 1",(domain,)).fetchone():
        raise OperationConflict("domain_has_local_accounts")


def _confirm_domain_deletion(operation_id, domain, remote_id):
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT * FROM maily_remote_domain_deletions WHERE id=?",(operation_id,)).fetchone()
        if not row or (row["domain"].casefold(),row["remote_id"]) != (domain.casefold(),remote_id):
            raise OperationConflict("domain_deletion_identity_conflict")
        _assert_domain_unassigned(db,domain)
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
            row=dict(db.execute("SELECT * FROM maily_remote_domain_deletions WHERE id=?",(operation_id,)).fetchone())
            replay=False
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
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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


def _account_create_authorised(db, client_id, domain):
    from maily.services.mail_authorization import authorised
    return authorised(db,client_id,domain)


def _bind_created_account(operation_id, remote_id):
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        operation=db.execute("SELECT * FROM maily_remote_account_creates WHERE id=?",(operation_id,)).fetchone()
        if not operation or operation["remote_id"]!=remote_id:
            raise OperationConflict("account_create_identity_conflict")
        if not _account_create_authorised(db,operation["client_id"],operation["domain"]):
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
            db.execute("INSERT INTO email_accounts(id,address,domain,client_id,state,quota_bytes,used_bytes,observed_at) VALUES(?,?,?,?,'active',?,0,?)",
                       (uuid.uuid4().hex,operation["address"],operation["domain"],operation["client_id"],
                        operation["quota_bytes"],_now()))
            from maily.handlers.email_manager import bind_account_service
            bind_account_service(db, db.execute('SELECT id FROM email_accounts WHERE address=? COLLATE NOCASE',
                (operation['address'],)).fetchone()['id'], operation['client_id'], operation['domain'])
        db.execute("UPDATE maily_remote_account_creates SET state='confirmed',updated_at=? WHERE id=?",
                   (_now(),operation_id))
        db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id,"confirmed",_now()))
        db.execute("INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                   (_now(),operation["actor"],"mailbox_create_confirmed",operation["address"],
                    "operation_id="+operation_id+"; remote_id="+remote_id+"; credential=accepted_unverified"))
        return True


def _reconcile_account_create(provider, row):
    remote_id=row.get("remote_id")
    if not remote_id:
        raise OperationUncertain("account_create_identity_unknown")
    with core.repository.transaction() as db:
        currently_authorised=_account_create_authorised(db,row["client_id"],row["domain"])
    if not currently_authorised:
        _account_create_transition(row["id"],"uncertain")
        with core.repository.transaction() as db:
            recorded=db.execute("SELECT 1 FROM maily_remote_account_create_events WHERE operation_id=? AND state='authorization_revoked'",
                                (row["id"],)).fetchone()
            if not recorded:
                db.execute("INSERT INTO maily_remote_account_create_events(operation_id,state,at) VALUES(?,?,?)",
                           (row["id"],"authorization_revoked",_now()))
                db.execute("INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                           (_now(),row["actor"],"mailbox_remote_confirmed_unassociated",row["address"],
                            "operation_id="+row["id"]+"; remote_id="+remote_id+"; authorization_revoked=true"))
        raise OperationUncertain("account_create_authorization_changed")
    try:
        identity=provider.read_individual_identity(row["address"])
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain") from None
    if (not isinstance(identity,dict) or identity.get("id")!=remote_id
            or identity.get("type")!="individual"
            or row["address"].casefold() not in {item.casefold() for item in identity.get("emails",[])}
            or identity.get("quota")!=row["quota_bytes"]):
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain")
    try:
        bound=_bind_created_account(row["id"],remote_id)
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_catalog_binding_uncertain") from None
    if not bound:
        raise OperationUncertain("account_create_authorization_changed")
    return {"id":row["id"],"remote_id":remote_id,"state":"confirmed","reconciled":True}


def execute_account_create(provider, actor, key, client_id, domain, address, quota_bytes, password):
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
    if not (stalwart_write.OPERATIONAL_WRITES_ENABLED and stalwart_write.JMAP_WRITE_ENABLED):
        raise EmailProviderError("Stalwart writes disabled")

    replay=False
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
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
    if replay:
        if row["state"]=="confirmed":
            return {"id":row["id"],"remote_id":row["remote_id"],"state":"confirmed","replayed":True}
        if row["state"]=="failed":
            raise OperationConflict("account_create_failed")
        return _reconcile_account_create(provider,row)

    try:
        result=provider.create_individual(address,quota_bytes,password=password)
        remote_id=result.get("id") if isinstance(result,dict) else None
        if not isinstance(remote_id,str) or not 1<=len(remote_id)<=256 or any(ord(c)<32 for c in remote_id):
            _account_create_transition(row["id"],"uncertain")
            raise OperationUncertain("account_create_uncertain")
        _account_create_transition(row["id"],"pending",remote_id)
    except (OperationConflict,OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc,WriteUncertain):
            _account_create_transition(row["id"],"uncertain",getattr(exc,"remote_id",None))
            raise OperationUncertain("account_create_uncertain") from None
        _account_create_transition(row["id"],"failed")
        raise OperationConflict("account_create_rejected") from None
    except Exception:
        _account_create_transition(row["id"],"uncertain")
        raise OperationUncertain("account_create_uncertain") from None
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
    with core.repository.transaction() as db:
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
        raise OperationConflict("account_create_failed")
    return _reconcile_account_create(provider,row)


def _list_intent_hash(action, address, description, recipients):
    payload = {'action': action, 'address': address.casefold(),
               'description': description, 'recipients': sorted(recipients, key=str.casefold)}
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(raw).hexdigest()


def _list_transition(operation_id, state, remote_id=None):
    with core.repository.transaction() as db:
        db.execute('BEGIN IMMEDIATE')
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
                                   remote_id=None, recipients=(), description='', confirmation=''):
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
    fingerprint = _list_intent_hash(action, address, description if action == 'create' else '', recipients)
    replay = False
    with core.repository.transaction() as db:
        db.execute('BEGIN IMMEDIATE')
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
            row = dict(db.execute('SELECT * FROM maily_remote_list_operations WHERE id=?', (ident,)).fetchone())
    if replay:
        if row['state'] == 'confirmed':
            return {'id': row['id'], 'remote_id': row['remote_id'], 'state': 'confirmed', 'replayed': True}
        if row['state'] == 'failed':
            raise OperationConflict('mailing_list_operation_failed')
        return _reconcile_list_operation(provider, row, description, recipients)
    try:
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
