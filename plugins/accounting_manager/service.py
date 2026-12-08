"""Operational finance service with scoped transactions and immutable entries."""
from __future__ import annotations

from datetime import date, datetime, timezone
from contextlib import closing
import hashlib
import json
import re
import uuid

from .models import ForecastPoint
from .money import Money
from .scope import FinancialScope
from .store import AccountingStore


class IdempotencyConflict(ValueError):
    pass


class AccountingService:
    def __init__(self, store: AccountingStore):
        self.store = store

    @staticmethod
    def _optional_text(value, maximum, label):
        if value is None or value == "":
            return None
        if (not isinstance(value, str) or len(value) > maximum
                or any(ord(char) < 32 and char not in "\r\n\t" for char in value)):
            raise ValueError(f"invalid {label}")
        value = value.strip()
        return value or None

    @staticmethod
    def _assistant_action_digest(action_id, request):
        encoded = json.dumps({"action_id": action_id, **request}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _read_assistant_action_receipt(db, tenant, ledger, action_id,
                                       idempotency_key, request_digest):
        if idempotency_key is None:
            return None
        if (not isinstance(idempotency_key, str) or not idempotency_key.strip()
                or len(idempotency_key) > 200):
            raise ValueError("a bounded idempotency key is required")
        row = db.execute("""SELECT request_digest,result_json
            FROM accounting_assistant_action_receipts
            WHERE tenant_account_id=? AND ledger_scope=? AND action_id=?
              AND idempotency_key=?""",
            (tenant, ledger, action_id, idempotency_key)).fetchone()
        if row is None:
            return None
        if row["request_digest"] != request_digest:
            raise IdempotencyConflict("idempotency key was used for another request")
        try:
            result = json.loads(row["result_json"])
        except (TypeError, ValueError):
            raise RuntimeError("assistant action receipt is invalid") from None
        if not isinstance(result, dict):
            raise RuntimeError("assistant action receipt is invalid")
        return result

    @staticmethod
    def _write_assistant_action_receipt(db, tenant, ledger, action_id,
                                        idempotency_key, request_digest, result):
        if idempotency_key is None:
            return
        result_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
        if len(result_json) > 4096:
            raise ValueError("assistant action receipt is too large")
        db.execute("""INSERT INTO accounting_assistant_action_receipts
            (tenant_account_id,ledger_scope,action_id,idempotency_key,request_digest,result_json)
            VALUES(?,?,?,?,?,?)""",
            (tenant, ledger, action_id, idempotency_key, request_digest, result_json))

    @staticmethod
    def _write_core_command_receipt(db, scope, *, command_id, binding_digest,
                                    request_digest, result):
        tenant, ledger = AccountingStore.validate_scope(scope)
        if (not isinstance(command_id, str) or not command_id.strip()
                or len(command_id) > 200
                or not isinstance(binding_digest, str) or len(binding_digest) != 64
                or any(char not in "0123456789abcdef" for char in binding_digest)
                or not isinstance(request_digest, str) or len(request_digest) != 64
                or any(char not in "0123456789abcdef" for char in request_digest)):
            raise ValueError("a valid Core command binding is required")
        if (not isinstance(result, dict) or set(result) != {"entry_id"}
                or not isinstance(result.get("entry_id"), str)
                or re.fullmatch(r"entry-[a-f0-9]{32}", result["entry_id"]) is None):
            raise ValueError("assistant command result is invalid")
        result_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
        if len(result_json) > 4096:
            raise ValueError("assistant action receipt is too large")
        row = db.execute("""SELECT action_id,binding_digest,request_digest,result_json,
            tenant_account_id,ledger_scope FROM accounting_core_command_receipts
            WHERE command_id=?""", (command_id,)).fetchone()
        if row is not None:
            if (row["action_id"] != "accounting-manager.receivables.create"
                    or row["binding_digest"] != binding_digest
                    or row["request_digest"] != request_digest
                    or row["tenant_account_id"] != tenant
                    or row["ledger_scope"] != ledger
                    or row["result_json"] != result_json):
                raise IdempotencyConflict("Core command receipt binding conflict")
            return
        db.execute("""INSERT INTO accounting_core_command_receipts
            (command_id,action_id,binding_digest,request_digest,tenant_account_id,
             ledger_scope,result_json) VALUES(?,?,?,?,?,?,?)""",
            (command_id, "accounting-manager.receivables.create", binding_digest,
             request_digest, tenant, ledger, result_json))

    def assistant_action_receipt(self, *, command_id, binding_digest):
        """Resolve only the durable receipt for the exact Core command binding."""
        if (not isinstance(command_id, str) or not command_id.strip()
                or len(command_id) > 200
                or not isinstance(binding_digest, str) or len(binding_digest) != 64
                or any(char not in "0123456789abcdef" for char in binding_digest)):
            return {"status": "conflict", "binding_digest": binding_digest}
        with closing(self.store._connect()) as db:
            row = db.execute("""SELECT action_id,binding_digest,result_json
                FROM accounting_core_command_receipts WHERE command_id=?""",
                (command_id,)).fetchone()
        if row is None:
            return {"status": "pending", "binding_digest": binding_digest}
        if (row["action_id"] != "accounting-manager.receivables.create"
                or row["binding_digest"] != binding_digest):
            return {"status": "conflict", "binding_digest": binding_digest}
        try:
            result = json.loads(row["result_json"])
        except (TypeError, ValueError):
            return {"status": "conflict", "binding_digest": binding_digest}
        if (not isinstance(result, dict) or set(result) != {"entry_id"}
                or not isinstance(result.get("entry_id"), str)
                or re.fullmatch(r"entry-[a-f0-9]{32}", result["entry_id"]) is None):
            return {"status": "conflict", "binding_digest": binding_digest}
        return {"status": "completed", "binding_digest": binding_digest,
                "result": result}

    @classmethod
    def _payment_metadata(cls, method, reference, note, document_reference):
        method = cls._optional_text(method, 32, "payment method")
        if method not in {None, "bank_transfer", "cash", "card", "mbway", "multibanco", "other"}:
            raise ValueError("invalid payment method")
        return (method, cls._optional_text(reference, 160, "payment reference"),
                cls._optional_text(note, 1000, "payment note"),
                cls._optional_text(document_reference, 300, "document reference"))

    @staticmethod
    def _identifier(prefix: str) -> str:
        return f"{prefix}-{uuid.uuid4().hex}"

    @staticmethod
    def _audit(db, scope, actor_ref, action, record_ref, detail, *, event_service_id=None):
        if not actor_ref or len(actor_ref) > 200:
            raise ValueError("a bounded actor reference is required")
        db.execute("""INSERT INTO accounting_audit
            (tenant_account_id,ledger_scope,actor_ref,action,record_ref,detail_json)
            VALUES(?,?,?,?,?,?)""", (*AccountingStore.validate_scope(scope), actor_ref,
                                           action, record_ref, json.dumps(detail, sort_keys=True)))
        event_type = None
        if action == "entry.posted" and detail.get("kind") == "revenue":
            event_type = "accounting-manager.revenue.recorded"
        elif action == "entry.posted" and detail.get("kind") == "expense":
            event_type = "accounting-manager.expense.recorded"
        elif action == "payment.recorded":
            event_type = "accounting-manager.payment.received"
        if event_type:
            tenant, ledger = AccountingStore.validate_scope(scope)
            event_id = hashlib.sha256(
                f"{tenant}:{ledger}:{event_type}:{record_ref}".encode("utf-8")).hexdigest()
            payload = json.dumps({"event_ref": event_id}, sort_keys=True, separators=(",", ":"))
            db.execute("""INSERT OR IGNORE INTO accounting_event_outbox
                (event_id,tenant_account_id,ledger_scope,event_type,idempotency_key,service_id,payload_json)
                VALUES(?,?,?,?,?,?,?)""",
                (event_id, tenant, ledger, event_type, event_id, event_service_id, payload))

    def pending_events(self, scope: FinancialScope, *, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid event outbox limit")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT event_id,event_type,idempotency_key,payload_json
                FROM accounting_event_outbox WHERE tenant_account_id=? AND ledger_scope=?
                AND delivery_state='pending' ORDER BY created_at,event_id LIMIT ?""",
                (tenant, ledger, limit)).fetchall()
            return [dict(row) for row in rows]

    def pending_events_all(self, *, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid event outbox limit")
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT event_id,tenant_account_id,ledger_scope,event_type,
                idempotency_key,service_id,payload_json,attempt_count FROM accounting_event_outbox
                WHERE delivery_state='pending' ORDER BY created_at,event_id LIMIT ?""",
                (limit,)).fetchall()
            return [dict(row) for row in rows]

    def mark_event_enqueued(self, scope: FinancialScope, event_id: str) -> bool:
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            cursor = db.execute("""UPDATE accounting_event_outbox
                SET delivery_state='enqueued',enqueued_at=CURRENT_TIMESTAMP,attempt_count=attempt_count+1
                WHERE tenant_account_id=? AND ledger_scope=? AND event_id=? AND delivery_state='pending'""",
                (tenant, ledger, event_id))
            return cursor.rowcount == 1

    def mark_event_attempt(self, scope: FinancialScope, event_id: str) -> None:
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            db.execute("""UPDATE accounting_event_outbox SET attempt_count=attempt_count+1
                WHERE tenant_account_id=? AND ledger_scope=? AND event_id=? AND delivery_state='pending'""",
                (tenant, ledger, event_id))

    def add_party(self, scope: FinancialScope, *, kind: str, name: str,
                  actor_ref: str, external_ref: str | None = None, party_id: str | None = None) -> str:
        if kind not in {"customer", "supplier"} or not name.strip() or len(name) > 240:
            raise ValueError("invalid party")
        if external_ref is not None and (not external_ref.strip() or len(external_ref) > 240):
            raise ValueError("invalid external reference")
        party_id = party_id or self._identifier("party")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            db.execute("""INSERT INTO accounting_parties
                (tenant_account_id,ledger_scope,party_id,kind,name,external_ref)
                VALUES(?,?,?,?,?,?)""", (tenant, ledger, party_id, kind, name.strip(), external_ref))
            self._audit(db, scope, actor_ref, "party.created", party_id, {"kind": kind})
        return party_id

    def add_category(self, scope: FinancialScope, *, name: str, kind: str,
                     actor_ref: str, category_id: str | None = None) -> str:
        if kind not in {"revenue", "expense", "both"} or not name.strip() or len(name) > 120:
            raise ValueError("invalid category")
        category_id = category_id or self._identifier("category")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            db.execute("""INSERT INTO accounting_categories
                (tenant_account_id,ledger_scope,category_id,name,kind) VALUES(?,?,?,?,?)""",
                       (tenant, ledger, category_id, name.strip(), kind))
            self._audit(db, scope, actor_ref, "category.created", category_id, {"kind": kind})
        return category_id

    def list_parties(self, scope: FinancialScope, *, kind: str | None = None) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        if kind is not None and kind not in {"customer", "supplier"}:
            raise ValueError("invalid party kind")
        with closing(self.store._connect()) as db:
            if kind:
                rows = db.execute("""SELECT * FROM accounting_parties
                    WHERE tenant_account_id=? AND ledger_scope=? AND kind=? ORDER BY name""",
                    (tenant, ledger, kind)).fetchall()
            else:
                rows = db.execute("""SELECT * FROM accounting_parties
                    WHERE tenant_account_id=? AND ledger_scope=? ORDER BY kind,name""",
                    (tenant, ledger)).fetchall()
            return [dict(row) for row in rows]

    def list_categories(self, scope: FinancialScope) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_categories
                WHERE tenant_account_id=? AND ledger_scope=? ORDER BY kind,name""",
                (tenant, ledger)).fetchall()
            return [dict(row) for row in rows]

    def update_category(self, scope: FinancialScope, category_id: str, *, name: str,
                        kind: str, actor_ref: str) -> None:
        if kind not in {"revenue", "expense", "both"} or not name.strip() or len(name) > 120:
            raise ValueError("invalid category")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            cursor = db.execute("""UPDATE accounting_categories SET name=?,kind=?
                WHERE tenant_account_id=? AND ledger_scope=? AND category_id=?""",
                (name.strip(), kind, tenant, ledger, category_id))
            if cursor.rowcount != 1:
                raise KeyError("category not found")
            self._audit(db, scope, actor_ref, "category.updated", category_id, {"kind": kind})

    def audit_history(self, scope: FinancialScope, *, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid audit history limit")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_audit
                WHERE tenant_account_id=? AND ledger_scope=? ORDER BY sequence DESC LIMIT ?""",
                (tenant, ledger, limit)).fetchall()
            return [dict(row) for row in rows]

    def reminder_policies(self, scope: FinancialScope) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_reminder_policies
                WHERE tenant_account_id=? AND ledger_scope=?
                ORDER BY selector_type,selector_ref,recipient_type,days_offset,policy_id""",
                (tenant, ledger)).fetchall()
            policies = [dict(row) for row in rows]
            for policy in policies:
                # The current candidate has only customer in-app delivery
                # approved; Superadmin delivery is deliberately held.
                policy["host_approval_pending"] = policy["recipient_type"] == "admin"
            return policies

    def seed_default_reminder_policies(self, scope: FinancialScope, *, actor_ref: str) -> int:
        """Install suggested rules disabled; delivery requires explicit enablement."""
        tenant, ledger = self.store.validate_scope(scope)
        suggestions = [("default-admin-d3", "admin", 3)]
        if scope.ledger_scope.value == "platform_customer":
            suggestions.insert(0, ("default-customer-d10", "customer", 10))
        inserted = 0
        with self.store.transaction() as db:
            for policy_id, recipient, days_offset in suggestions:
                cursor = db.execute("""INSERT OR IGNORE INTO accounting_reminder_policies
                    (tenant_account_id,ledger_scope,policy_id,selector_type,selector_ref,
                     recipient_type,days_offset,enabled,message,updated_by)
                    VALUES(?,?,?,'global',NULL,?,?,0,NULL,?)""",
                    (tenant, ledger, policy_id, recipient, days_offset, actor_ref))
                inserted += cursor.rowcount
            if inserted:
                self._audit(db, scope, actor_ref, "reminder.defaults_added", "global",
                    {"count": inserted, "enabled": False})
        return inserted

    def save_reminder_policy(self, scope: FinancialScope, *, selector_type: str,
                             selector_ref: str | None, recipient_type: str,
                             days_offset: int, enabled: bool, actor_ref: str,
                             message: str | None = None,
                             policy_id: str | None = None) -> str:
        if selector_type not in {"global", "customer", "service", "entry"}:
            raise ValueError("invalid reminder selector")
        if (selector_type == "global") != (selector_ref is None):
            raise ValueError("reminder selector reference mismatch")
        if selector_ref is not None and (not isinstance(selector_ref, str)
                or not selector_ref.strip() or len(selector_ref) > 200):
            raise ValueError("invalid reminder selector reference")
        if recipient_type not in {"customer", "admin"}:
            raise ValueError("invalid reminder recipient")
        if recipient_type == "admin" and enabled:
            raise ValueError("Superadmin reminder delivery awaits host approval")
        if recipient_type == "customer" and scope.ledger_scope.value == "platform_internal":
            raise ValueError("internal ledger cannot notify a customer")
        if isinstance(days_offset, bool) or not isinstance(days_offset, int) or not -365 <= days_offset <= 365:
            raise ValueError("reminder day offset is out of range")
        if type(enabled) is not bool:
            raise ValueError("invalid reminder state")
        # Core notification body fields are scalar values capped at 240 chars.
        message = self._optional_text(message, 240, "reminder message")
        if selector_type == "customer":
            tenant, ledger = self.store.validate_scope(scope)
            with closing(self.store._connect()) as db:
                party = db.execute("""SELECT 1 FROM accounting_parties WHERE tenant_account_id=?
                    AND ledger_scope=? AND party_id=? AND kind='customer'""",
                    (tenant, ledger, selector_ref)).fetchone()
            if party is None:
                raise KeyError("customer not found")
        if selector_type == "entry":
            tenant, ledger = self.store.validate_scope(scope)
            with closing(self.store._connect()) as db:
                entry = db.execute("""SELECT 1 FROM accounting_entries WHERE tenant_account_id=?
                    AND ledger_scope=? AND entry_id=? AND status='posted'""",
                    (tenant, ledger, selector_ref)).fetchone()
            if entry is None:
                raise KeyError("entry not found")
        tenant, ledger = self.store.validate_scope(scope)
        policy_id = policy_id or self._identifier("reminder")
        with self.store.transaction() as db:
            try:
                db.execute("""INSERT INTO accounting_reminder_policies
                    (tenant_account_id,ledger_scope,policy_id,selector_type,selector_ref,
                     recipient_type,days_offset,enabled,message,updated_by)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(tenant_account_id,ledger_scope,policy_id) DO UPDATE SET
                     selector_type=excluded.selector_type,selector_ref=excluded.selector_ref,
                     recipient_type=excluded.recipient_type,days_offset=excluded.days_offset,
                     enabled=excluded.enabled,message=excluded.message,updated_by=excluded.updated_by,
                     updated_at=CURRENT_TIMESTAMP""",
                    (tenant, ledger, policy_id, selector_type, selector_ref, recipient_type,
                     days_offset, int(enabled), message, actor_ref))
            except Exception as exc:
                if "UNIQUE" in str(exc).upper():
                    raise ValueError("a reminder policy already exists for this target and day") from exc
                raise
            self._audit(db, scope, actor_ref, "reminder.policy_saved", policy_id,
                {"selector_type": selector_type, "recipient_type": recipient_type,
                 "days_offset": days_offset, "enabled": enabled})
        return policy_id

    def delete_reminder_policy(self, scope: FinancialScope, policy_id: str, *, actor_ref: str) -> None:
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            changed = db.execute("""DELETE FROM accounting_reminder_policies
                WHERE tenant_account_id=? AND ledger_scope=? AND policy_id=?""",
                (tenant, ledger, policy_id)).rowcount
            if changed != 1:
                raise KeyError("reminder policy not found")
            self._audit(db, scope, actor_ref, "reminder.policy_deleted", policy_id, {})

    @staticmethod
    def _notice_event(scope, recipient_type):
        if recipient_type not in {"customer", "admin"}:
            raise ValueError("invalid notice recipient")
        if scope.ledger_scope.value == "platform_customer":
            kind = "customer-notice" if recipient_type == "customer" else "admin-alert"
            permission = "accounting:read" if recipient_type == "customer" else "accounting:payments_manage"
            return ("accounting-manager.billing." + kind, permission)
        if recipient_type == "admin":
            return ("accounting-manager.books.admin-alert", "accounting:payments_manage")
        # A party in an autonomous tenant ledger is not necessarily a Core
        # account member. Keep its customer notice local; never invent email.
        return ("local.notice.customer", "local.draft")

    @staticmethod
    def _notice_message(days_delta: int, due_date: str, *, language="pt",
                        recipient_type="customer", renewal=False) -> str:
        subject_pt = "A renovação do serviço" if renewal else "O pagamento"
        subject_en = "The service renewal" if renewal else "The payment"
        if days_delta > 0:
            text = (f"{subject_pt} vence dentro de {days_delta} dias ({due_date})." if language == "pt"
                    else f"{subject_en} is due in {days_delta} days ({due_date}).")
        elif days_delta == 0:
            text = (f"{subject_pt} vence hoje ({due_date})." if language == "pt"
                    else f"{subject_en} is due today ({due_date}).")
        else:
            overdue = abs(days_delta)
            text = (f"{subject_pt} está em atraso há {overdue} dias (vencimento {due_date})." if language == "pt"
                    else f"{subject_en} is {overdue} days overdue (due {due_date}).")
        if recipient_type == "admin":
            text = ("Alerta administrativo: " + text if language == "pt"
                    else "Administrative alert: " + text)
        return text

    def _queue_notice(self, scope: FinancialScope, *, entry_id: str, policy_id: str,
                      recipient_type: str, days_delta: int, due_date: str,
                      message: str, service_id: str, idempotency_key: str,
                      actor_ref: str, expires_at: str) -> str:
        if recipient_type not in {"customer", "admin"} or not service_id:
            raise ValueError("invalid notice destination")
        if recipient_type == "admin":
            raise ValueError("Superadmin notice delivery awaits host approval")
        # Keep payloads within Core's documented notification field limit.
        message = self._optional_text(message, 240, "notice message")
        if not message or not isinstance(due_date, str):
            raise ValueError("notice message and due date are required")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 200:
            raise ValueError("invalid notice idempotency key")
        tenant, ledger = self.store.validate_scope(scope)
        binding = self.store.ledger_binding(scope)
        registry_resource_id = None
        if (binding and binding.get("state") == "active"
                and binding.get("service_id") == service_id
                and isinstance(binding.get("resource_id"), str)
                and binding["resource_id"].startswith("res_")):
            registry_resource_id = binding["resource_id"]
        event_type, permission = self._notice_event(scope, recipient_type)
        resource_id = hashlib.sha256(f"{tenant}:{ledger}:{entry_id}".encode()).hexdigest()
        request = {"entry_id": entry_id, "policy_id": policy_id,
            "recipient_type": recipient_type, "days_delta": days_delta,
            "due_date": due_date, "message": message, "service_id": service_id,
            "event_type": event_type}
        digest = hashlib.sha256(json.dumps(request, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        with self.store.transaction() as db:
            prior = db.execute("""SELECT notice_id,request_digest FROM accounting_notice_outbox
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("notice key was reused for another request")
                return prior["notice_id"]
            notice_id = self._identifier("notice")
            db.execute("""INSERT INTO accounting_notice_outbox
                (tenant_account_id,ledger_scope,notice_id,entry_id,policy_id,recipient_type,
                 event_type,permission,service_id,idempotency_key,request_digest,message,
                 due_date,days_delta,resource_id,registry_resource_id,expires_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (tenant, ledger, notice_id, entry_id, policy_id, recipient_type,
                 event_type, permission, service_id, idempotency_key, digest, message,
                 due_date, days_delta, resource_id, registry_resource_id, expires_at))
            self._audit(db, scope, actor_ref, "notice.draft_saved", notice_id,
                {"entry_id": entry_id, "recipient_type": recipient_type,
                 "event_type": event_type, "days_delta": days_delta})
        return notice_id

    def check_notice_eligibility(self, *, plugin_id: str, account_id: str,
                                 event_type: str, service_key: str, service_id: str,
                                 permission: str, resource_id: str,
                                 notification_ref: str, channel: str,
                                 event_specs: dict[str, dict[str, str]],
                                 as_of: date) -> str:
        """Return a Core allowlisted decision code after a local read-only check."""
        from .scope import LedgerScope

        spec = event_specs.get(event_type)
        if (plugin_id != "accounting-manager" or spec is None
                or not isinstance(account_id, str) or not account_id
                or not isinstance(notification_ref, str)
                or not notification_ref.startswith("notice-")
                or len(notification_ref) > 160
                or channel not in {"in_app", "email"}):
            return "invalid_reference"
        if (spec.get("service_key") != service_key
                or spec.get("permission") != permission):
            return "resource_changed"
        record = self.store.notice_guard_record(account_id, notification_ref)
        if record is None:
            return "invalid_reference"
        try:
            ledger = LedgerScope(record["ledger_scope"])
        except (ValueError, KeyError):
            return "invalid_reference"
        expected_key = {
            LedgerScope.TENANT_BOOKS: "accounting-manager.tenant-books",
            LedgerScope.PLATFORM_CUSTOMER: "accounting-manager.platform-billing",
            LedgerScope.PLATFORM_INTERNAL: "accounting-manager.tenant-books",
        }.get(ledger)
        if (expected_key != service_key or record["service_key"] != service_key
                or record["service_id"] != service_id
                or record["recipient_type"] != spec.get("recipient_type")):
            return "resource_changed"
        if (record["binding_state"] != "active"
                or record["bound_service_id"] != service_id
                or record["bound_resource_id"] != resource_id
                or record["registry_resource_id"] != resource_id):
            return "resource_unavailable"
        if record["state"] not in {"pending", "enqueued"}:
            return "resource_closed"
        if record["expires_at"] < as_of.isoformat():
            return "expired"
        if (record["entry_status"] != "posted" or record["entry_kind"] != "revenue"
                or record["outstanding_minor"] <= 0):
            return "resource_closed"
        if not record["entry_due_date"] or record["entry_due_date"] != record["due_date"]:
            return "resource_changed"
        if (date.fromisoformat(record["entry_due_date"]) - as_of).days != record["days_delta"]:
            return "resource_changed"
        if record["policy_id"] != "manual":
            if record["policy_enabled"] != 1:
                return "resource_changed"
            selector_type, selector_ref = record["selector_type"], record["selector_ref"]
            matches = (selector_type == "global"
                or selector_type == "customer" and selector_ref == record["entry_party_id"]
                or selector_type == "service" and selector_ref == record["entry_service_ref"]
                or selector_type == "entry" and selector_ref == record["entry_id"])
            if (not matches or not isinstance(record["policy_days_offset"], int)
                    or (date.fromisoformat(record["entry_due_date"]) - as_of).days
                        != record["policy_days_offset"]):
                return "resource_changed"
        return "eligible"

    def record_notice_core_event(self, scope: FinancialScope, notice_id: str,
                                 event_id: str) -> bool:
        """Link an idempotently published Core event to its local draft."""
        if (not isinstance(event_id, str) or len(event_id) != 64
                or any(ch not in "0123456789abcdef" for ch in event_id)):
            raise ValueError("notification event ID is invalid")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            row = db.execute("""SELECT core_event_id,state FROM accounting_notice_outbox
                WHERE tenant_account_id=? AND ledger_scope=? AND notice_id=?""",
                (tenant, ledger, notice_id)).fetchone()
            if row is None:
                raise KeyError("notice not found")
            if row["core_event_id"] and row["core_event_id"] != event_id:
                raise IdempotencyConflict("notice already maps to another Core event")
            if row["state"] not in {"pending", "enqueued"}:
                return False
            db.execute("""UPDATE accounting_notice_outbox SET core_event_id=?,state='enqueued',
                enqueued_at=COALESCE(enqueued_at,CURRENT_TIMESTAMP),
                attempt_count=attempt_count+1,last_error_code=NULL
                WHERE tenant_account_id=? AND ledger_scope=? AND notice_id=?""",
                (event_id, tenant, ledger, notice_id))
            self._audit(db, scope, "worker:accounting", "notice.core_event_accepted",
                notice_id, {"state": "pending"})
            return True

    def record_notice_core_status(self, scope: FinancialScope, notice_id: str,
                                  status: dict) -> bool:
        """Persist only the Core's sanitized aggregate state, never delivery payload."""
        allowed_state = {"pending", "processing", "partial", "accepted",
                         "suppressed", "failed", "uncertain"}
        allowed_reason = {None, "guard_unavailable", "guard_busy", "guard_timeout",
            "event_invalid", "service_inactive", "invalid_reference", "resource_unavailable",
            "guard_error", "guard_result_invalid", "eligible", "resource_closed",
            "resource_changed", "account_inactive", "expired", "notification_dispatch_failed",
            "event_permission_mismatch", "plugin_inactive"}
        channels = status.get("channels") if isinstance(status, dict) else None
        if (not isinstance(status, dict) or status.get("state") not in allowed_state
                or status.get("reason_code") not in allowed_reason
                or not isinstance(channels, dict)
                or any(key not in {"in_app", "email"} or value not in {
                    "accepted", "queued", "sending", "cancelled", "failed",
                    "uncertain", "disabled", "partial"}
                    for key, value in channels.items())):
            raise ValueError("Core notification status is invalid")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            prior = db.execute("""SELECT core_status,core_channels_json
                FROM accounting_notice_outbox WHERE tenant_account_id=? AND ledger_scope=?
                  AND notice_id=? AND core_event_id IS NOT NULL""",
                (tenant, ledger, notice_id)).fetchone()
            if prior is None:
                return False
            channels_json = json.dumps(channels, sort_keys=True)
            cursor = db.execute("""UPDATE accounting_notice_outbox SET core_status=?,
                core_channels_json=?,core_status_checked_at=CURRENT_TIMESTAMP
                WHERE tenant_account_id=? AND ledger_scope=? AND notice_id=?
                  AND core_event_id IS NOT NULL""",
                (status["state"], channels_json,
                 tenant, ledger, notice_id))
            if cursor.rowcount and (prior["core_status"] != status["state"]
                                    or prior["core_channels_json"] != channels_json):
                self._audit(db, scope, "core:notification-status", "notice.core_status_updated",
                    notice_id, {"state": status["state"],
                                "reason": status["reason_code"]})
            return cursor.rowcount == 1

    def queue_manual_notice(self, scope: FinancialScope, *, entry_id: str,
                            recipient_type: str, message: str, as_of: date,
                            service_id: str, idempotency_key: str,
                            actor_ref: str) -> str:
        if not isinstance(as_of, date):
            raise ValueError("invalid notice date")
        if recipient_type == "customer" and scope.ledger_scope.value == "platform_internal":
            raise ValueError("internal ledger cannot notify a customer")
        message = self._optional_text(message, 240, "notice message")
        if not message:
            raise ValueError("notice message is required")
        tenant, ledger = self.store.validate_scope(scope)
        row = next((item for item in self.outstanding(scope, as_of=as_of)
                    if item["entry_id"] == entry_id), None)
        if row is None:
            raise KeyError("open receivable not found")
        days_delta = (date.fromisoformat(row["due_date"]) - as_of).days
        # A retry on the same day with the same message maps to one notice and
        # one Core event even if the form token was rotated on reload.
        digest = hashlib.sha256(message.encode("utf-8")).hexdigest()[:24]
        stable_key = f"manual:{tenant}:{ledger}:{entry_id}:{recipient_type}:{as_of.isoformat()}:{digest}"
        return self._queue_notice(scope, entry_id=entry_id, policy_id="manual",
            recipient_type=recipient_type, days_delta=days_delta,
            due_date=row["due_date"], message=message, service_id=service_id,
            idempotency_key=stable_key, actor_ref=actor_ref,
            expires_at=date.fromordinal(as_of.toordinal() + 7).isoformat())

    def notice_history(self, scope: FinancialScope, *, entry_id: str | None = None,
                       limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid notice history limit")
        tenant, ledger = self.store.validate_scope(scope)
        sql = """SELECT notice_id,entry_id,policy_id,recipient_type,event_type,message,due_date,
            days_delta,state,attempt_count,last_error_code,created_at,enqueued_at,
            registry_resource_id,core_event_id,core_status,core_channels_json,core_status_checked_at
            FROM accounting_notice_outbox WHERE tenant_account_id=? AND ledger_scope=?"""
        args: list[object] = [tenant, ledger]
        if entry_id:
            sql += " AND entry_id=?"
            args.append(entry_id)
        sql += " ORDER BY created_at DESC,notice_id LIMIT ?"
        args.append(limit)
        with closing(self.store._connect()) as db:
            return [dict(row) for row in db.execute(sql, args).fetchall()]

    def queue_due_reminders(self, scope: FinancialScope, *, service_id: str,
                            as_of: date, language: str = "pt") -> int:
        if not isinstance(as_of, date) or not service_id:
            raise ValueError("reminder worker context required")
        if language not in {"pt", "en"}:
            language = "pt"
        policies = [row for row in self.reminder_policies(scope)
                    if row["enabled"] and row["recipient_type"] == "customer"]
        if not policies:
            return 0
        parties = {row["party_id"]: row for row in self.list_parties(scope)}
        entries = self.list_entries(scope)
        entry_map = {row["entry_id"]: row for row in entries}
        open_items = self.outstanding(scope, as_of=as_of)
        inserted = 0
        for item in open_items:
            entry = entry_map.get(item["entry_id"], {})
            due = date.fromisoformat(item["due_date"])
            days_delta = (due - as_of).days
            for recipient in ("customer",):
                if recipient == "customer" and (scope.ledger_scope.value == "platform_internal"
                        or entry.get("kind") != "revenue"):
                    continue
                matches = []
                for policy in policies:
                    if policy["recipient_type"] != recipient:
                        continue
                    selector = policy["selector_type"]
                    target = policy["selector_ref"]
                    match = (selector == "global" or
                        selector == "customer" and target == entry.get("party_id") and
                            parties.get(target, {}).get("kind") == "customer" or
                        selector == "service" and target == entry.get("service_ref") or
                        selector == "entry" and target == item["entry_id"])
                    if match:
                        specificity = {"global": 0, "service": 1,
                                       "customer": 2, "entry": 3}[selector]
                        matches.append((specificity, policy))
                if not matches:
                    continue
                top = max(specificity for specificity, _ in matches)
                for _specificity, policy in matches:
                    # A specific customer/service/entry policy replaces the
                    # broader policy even before its own offset is reached.
                    if _specificity != top:
                        continue
                    trigger_date = due.toordinal() - policy["days_offset"]
                    # Offsets describe one exact reminder day, not every day
                    # after that threshold. Late worker runs fail closed.
                    if as_of.toordinal() != trigger_date:
                        continue
                    stable = f"auto:{item['entry_id']}:{policy['policy_id']}:{policy['days_offset']}"
                    message = policy.get("message") or self._notice_message(
                        days_delta, item["due_date"], language=language,
                        recipient_type=recipient,
                        renewal=bool(entry.get("recurring_key")))
                    try:
                        tenant, ledger = self.store.validate_scope(scope)
                        with closing(self.store._connect()) as db:
                            prior = db.execute("""SELECT 1 FROM accounting_notice_outbox
                                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                                (tenant, ledger, stable)).fetchone()
                        self._queue_notice(scope, entry_id=item["entry_id"],
                            policy_id=policy["policy_id"], recipient_type=recipient,
                            days_delta=days_delta, due_date=item["due_date"], message=message,
                            service_id=service_id, idempotency_key=stable, actor_ref="worker:accounting",
                            expires_at=date.fromordinal(as_of.toordinal() + 7).isoformat())
                        if prior is None:
                            inserted += 1
                    except IdempotencyConflict:
                        continue
        tenant, ledger = self.store.validate_scope(scope)
        open_items = {row["entry_id"]: row for row in self.outstanding(scope, as_of=as_of)}
        current_policies = {row["policy_id"]: row for row in self.reminder_policies(scope)}
        with self.store.transaction() as db:
            pending = db.execute("""SELECT notice_id,entry_id,policy_id,due_date FROM accounting_notice_outbox
                WHERE tenant_account_id=? AND ledger_scope=? AND state='pending'""",
                (tenant, ledger)).fetchall()
            for notice in pending:
                item = open_items.get(notice["entry_id"])
                reason = ("receivable_settled" if item is None else
                          "due_date_changed" if item["due_date"] != notice["due_date"] else
                          "policy_disabled" if notice["policy_id"] != "manual" and
                            (notice["policy_id"] not in current_policies
                             or not current_policies[notice["policy_id"]]["enabled"]) else None)
                if reason:
                    db.execute("""UPDATE accounting_notice_outbox SET state='cancelled',
                        last_error_code=? WHERE tenant_account_id=?
                        AND ledger_scope=? AND notice_id=? AND state='pending'""",
                        (reason, tenant, ledger, notice["notice_id"]))
            db.execute("""UPDATE accounting_notice_outbox SET state='cancelled',last_error_code='expired'
                WHERE tenant_account_id=? AND ledger_scope=? AND state='pending' AND expires_at<?""",
                (tenant, ledger, as_of.isoformat()))
        return inserted

    def pending_notices_all(self, *, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid notice outbox limit")
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT tenant_account_id,ledger_scope,notice_id,entry_id,event_type,
                permission,service_id,idempotency_key,message,due_date,days_delta,
                registry_resource_id,expires_at
                FROM accounting_notice_outbox WHERE state='pending'
                ORDER BY created_at,notice_id LIMIT ?""", (limit,)).fetchall()
            return [dict(row) for row in rows]

    def pending_notices(self, scope: FinancialScope, *, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500:
            raise ValueError("invalid notice outbox limit")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT notice_id,entry_id,event_type,permission,service_id,
                idempotency_key,message,due_date,days_delta,registry_resource_id,expires_at
                FROM accounting_notice_outbox WHERE tenant_account_id=? AND ledger_scope=?
                  AND state='pending' ORDER BY created_at,notice_id LIMIT ?""",
                (tenant, ledger, limit)).fetchall()
            return [dict(row) for row in rows]

    def latest_notices(self, scope: FinancialScope, *, recipient_type: str | None = None) -> dict[str, dict]:
        if recipient_type not in {None, "customer", "admin"}:
            raise ValueError("invalid notice recipient")
        if recipient_type == "admin":
            raise ValueError("Superadmin notice delivery awaits host approval")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            sql = """SELECT notice_id,core_event_id,entry_id,recipient_type,state,attempt_count,
                last_error_code,created_at,enqueued_at,core_status,core_channels_json,
                core_status_checked_at FROM accounting_notice_outbox
                WHERE tenant_account_id=? AND ledger_scope=?"""
            args: list[object] = [tenant, ledger]
            if recipient_type:
                sql += " AND recipient_type=?"
                args.append(recipient_type)
            sql += " ORDER BY created_at DESC,notice_id DESC"
            rows = db.execute(sql, args).fetchall()
            result = {}
            for row in rows:
                item = dict(row)
                try:
                    item["core_channels"] = json.loads(item["core_channels_json"] or "{}")
                except (TypeError, ValueError):
                    item["core_channels"] = {}
                result.setdefault(item["entry_id"], item)
            return result

    def cancel_notice(self, scope: FinancialScope, notice_id: str, *, reason: str) -> bool:
        if reason not in {"expired", "receivable_settled", "due_date_changed", "policy_disabled"}:
            raise ValueError("invalid notice cancellation reason")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            changed = db.execute("""UPDATE accounting_notice_outbox SET state='cancelled',
                last_error_code=? WHERE tenant_account_id=? AND ledger_scope=?
                AND notice_id=? AND state='pending'""", (reason, tenant, ledger, notice_id)).rowcount
            if changed:
                self._audit(db, scope, "worker:accounting", "notice.cancelled", notice_id,
                    {"reason": reason})
            return changed == 1

    def mark_notice_enqueued(self, scope: FinancialScope, notice_id: str) -> bool:
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            changed = db.execute("""UPDATE accounting_notice_outbox
                SET state='enqueued',enqueued_at=CURRENT_TIMESTAMP,attempt_count=attempt_count+1,
                    last_error_code=NULL WHERE tenant_account_id=? AND ledger_scope=?
                AND notice_id=? AND state='pending'""", (tenant, ledger, notice_id)).rowcount
            return changed == 1

    def mark_notice_attempt(self, scope: FinancialScope, notice_id: str, *, error_code="publish_failed") -> None:
        error_code = error_code if error_code in {"publish_failed", "service_inactive", "account_inactive"} else "publish_failed"
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            db.execute("""UPDATE accounting_notice_outbox SET attempt_count=attempt_count+1,
                last_error_code=? WHERE tenant_account_id=? AND ledger_scope=?
                AND notice_id=? AND state='pending'""", (error_code, tenant, ledger, notice_id))

    def _reversal_origin_kinds(self, scope: FinancialScope, rows: list[dict]) -> dict[str, str]:
        identifiers = sorted({row.get("reverses_entry_id") for row in rows
                              if row.get("kind") == "refund" and row.get("reverses_entry_id")})
        if not identifiers:
            return {}
        tenant, ledger = self.store.validate_scope(scope)
        placeholders = ",".join("?" for _ in identifiers)
        with closing(self.store._connect()) as db:
            found = db.execute(f"""SELECT entry_id,kind FROM accounting_entries
                WHERE tenant_account_id=? AND ledger_scope=? AND entry_id IN ({placeholders})""",
                [tenant, ledger, *identifiers]).fetchall()
        return {row["entry_id"]: row["kind"] for row in found}

    def recurring_schedules(self, scope: FinancialScope) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_recurring_schedules
                WHERE tenant_account_id=? AND ledger_scope=? ORDER BY next_due,recurring_key""",
                (tenant, ledger)).fetchall()
            return [dict(row) for row in rows]

    def preferences(self, scope: FinancialScope) -> dict[str, str]:
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT preference_key,preference_value FROM accounting_preferences
                WHERE tenant_account_id=? AND ledger_scope=?""", (tenant, ledger)).fetchall()
            result = {row["preference_key"]: row["preference_value"] for row in rows}
        return {"base_currency": result.get("base_currency", "EUR"),
                "locale": result.get("locale", "pt")}

    def update_preferences(self, scope: FinancialScope, *, base_currency: str,
                           locale: str, actor_ref: str) -> dict[str, str]:
        if (not isinstance(base_currency, str) or len(base_currency) != 3
                or not base_currency.isascii() or not base_currency.isalpha()):
            raise ValueError("currency must be a three-letter code")
        if locale not in {"pt", "en"}:
            raise ValueError("locale must be pt or en")
        values = {"base_currency": base_currency.upper(), "locale": locale}
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            for key, value in values.items():
                db.execute("""INSERT INTO accounting_preferences
                    (tenant_account_id,ledger_scope,preference_key,preference_value)
                    VALUES(?,?,?,?) ON CONFLICT(tenant_account_id,ledger_scope,preference_key)
                    DO UPDATE SET preference_value=excluded.preference_value,updated_at=CURRENT_TIMESTAMP""",
                    (tenant, ledger, key, value))
            self._audit(db, scope, actor_ref, "settings.updated", "accounting",
                        {"base_currency": values["base_currency"], "locale": locale})
        return values

    def monthly_report(self, scope: FinancialScope, *, start: date, end: date,
                       party_id: str | None = None, service_ref: str | None = None,
                       category_id: str | None = None) -> list[dict]:
        entries = self.list_entries(scope, start=start, end=end, party_id=party_id,
                                    service_ref=service_ref, category_id=category_id)
        reversal_origins = self._reversal_origin_kinds(scope, entries)
        months: dict[tuple[str, str], dict] = {}
        for row in entries:
            period, currency = row["effective_date"][:7], row["currency"]
            bucket = months.setdefault((period, currency), {"period": period, "currency": currency,
                "revenue_minor": 0, "expense_minor": 0, "entry_count": 0})
            bucket["entry_count"] += 1
            if row["kind"] == "revenue":
                bucket["revenue_minor"] += row["amount_minor"]
            elif row["kind"] in {"expense", "adjustment"}:
                bucket["expense_minor"] += row["amount_minor"]
            elif row["kind"] == "refund":
                if reversal_origins.get(row.get("reverses_entry_id")) == "expense":
                    bucket["expense_minor"] -= row["amount_minor"]
                else:
                    bucket["revenue_minor"] -= row["amount_minor"]
        for bucket in months.values():
            bucket["net_minor"] = bucket["revenue_minor"] - bucket["expense_minor"]
        return [months[key] for key in sorted(months)]

    @staticmethod
    def _entry_digest(scope, *, kind, amount, effective_date, description,
                      party_id, category_id, service_ref, resource_ref, due_date,
                      recurring_key, external_reference=None, document_reference=None,
                      payment_method=None, payment_reference=None, note=None):
        request = {
            "scope": [scope.tenant_account_id, scope.ledger_scope.value], "kind": kind,
            "amount": [amount.minor_units, amount.currency], "effective_date": effective_date.isoformat(),
            "description": description, "party_id": party_id, "category_id": category_id,
            "service_ref": service_ref, "resource_ref": resource_ref,
            "due_date": due_date.isoformat() if due_date else None, "recurring_key": recurring_key,
        }
        # Keep the pre-migration digest for calls that do not use the new
        # metadata, so a safe retry from a 0.1.4 form remains idempotent.
        if any((external_reference, document_reference, payment_method,
                payment_reference, note)):
            request.update({"external_reference": external_reference,
                "document_reference": document_reference, "payment_method": payment_method,
                "payment_reference": payment_reference, "note": note})
        return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def post_entry(self, scope: FinancialScope, *, kind: str, amount: Money,
                   effective_date: date, description: str, actor_ref: str,
                   idempotency_key: str, party_id: str | None = None,
                   category_id: str | None = None, service_ref: str | None = None,
                   resource_ref: str | None = None, due_date: date | None = None,
                   recurring_key: str | None = None,
                   external_reference: str | None = None,
                   document_reference: str | None = None,
                   event_service_id: str | None = None,
                   assistant_command_id: str | None = None,
                   assistant_binding_digest: str | None = None) -> str:
        if kind not in {"revenue", "expense", "payment", "refund", "adjustment"}:
            raise ValueError("invalid entry kind")
        if not isinstance(amount, Money) or amount.minor_units <= 0:
            raise ValueError("entry amount must be a positive Money value")
        if not isinstance(effective_date, date) or not description.strip() or len(description) > 500:
            raise ValueError("invalid entry details")
        external_reference = self._optional_text(external_reference, 200, "external reference")
        document_reference = self._optional_text(document_reference, 300, "document reference")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 200:
            raise ValueError("a bounded idempotency key is required")
        tenant, ledger = self.store.validate_scope(scope)
        digest = self._entry_digest(scope, kind=kind, amount=amount,
            effective_date=effective_date, description=description.strip(), party_id=party_id,
            category_id=category_id, service_ref=service_ref, resource_ref=resource_ref,
            due_date=due_date, recurring_key=recurring_key,
            external_reference=external_reference, document_reference=document_reference)
        if (assistant_command_id is None) != (assistant_binding_digest is None):
            raise ValueError("Core command receipt fields must be provided together")
        with self.store.transaction() as db:
            prior = db.execute("""SELECT request_digest,entry_id FROM accounting_idempotency
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                               (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("idempotency key was used for another request")
                if assistant_command_id is not None:
                    self._write_core_command_receipt(db, scope,
                        command_id=assistant_command_id,
                        binding_digest=assistant_binding_digest,
                        request_digest=digest, result={"entry_id": prior["entry_id"]})
                return prior["entry_id"]
            entry_id = self._identifier("entry")
            db.execute("""INSERT INTO accounting_entries
                (tenant_account_id,ledger_scope,entry_id,kind,amount_minor,currency,
                 effective_date,description,party_id,category_id,service_ref,resource_ref,
                 due_date,recurring_key)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (tenant, ledger, entry_id, kind,
                amount.minor_units, amount.currency, effective_date.isoformat(), description.strip(),
                party_id, category_id, service_ref, resource_ref,
                due_date.isoformat() if due_date else None, recurring_key))
            db.execute("""INSERT INTO accounting_idempotency
                (tenant_account_id,ledger_scope,idempotency_key,request_digest,entry_id)
                VALUES(?,?,?,?,?)""", (tenant, ledger, idempotency_key, digest, entry_id))
            if external_reference or document_reference:
                db.execute("""INSERT INTO accounting_entry_metadata
                    (tenant_account_id,ledger_scope,entry_id,external_reference,document_reference)
                    VALUES(?,?,?,?,?)""", (tenant, ledger, entry_id,
                    external_reference, document_reference))
            self._audit(db, scope, actor_ref, "entry.posted", entry_id,
                        {"kind": kind, "amount_minor": amount.minor_units, "currency": amount.currency},
                        event_service_id=event_service_id)
            if assistant_command_id is not None:
                self._write_core_command_receipt(db, scope,
                    command_id=assistant_command_id,
                    binding_digest=assistant_binding_digest,
                    request_digest=digest, result={"entry_id": entry_id})
            return entry_id

    def reverse_entry(self, scope: FinancialScope, entry_id: str, *, actor_ref: str,
                      idempotency_key: str, effective_date: date | None = None) -> str:
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            already_reversed = db.execute("""SELECT entry_id FROM accounting_entries
                WHERE tenant_account_id=? AND ledger_scope=? AND reverses_entry_id=?""",
                (tenant, ledger, entry_id)).fetchone()
            if already_reversed:
                return already_reversed["entry_id"]
            original = db.execute("""SELECT * FROM accounting_entries
                WHERE tenant_account_id=? AND ledger_scope=? AND entry_id=? AND status='posted'""",
                                  (tenant, ledger, entry_id)).fetchone()
            if original is None:
                raise KeyError("financial entry not found")
            if original["kind"] not in {"revenue", "expense"}:
                raise ValueError("only revenue or expense entries can be corrected here")
            return_kind = "refund"
            reversal_date = effective_date or date.today()
            amount = Money(original["amount_minor"], original["currency"])
            digest = self._entry_digest(scope, kind=return_kind, amount=amount,
                effective_date=reversal_date, description=f"Reversal of {entry_id}",
                party_id=original["party_id"], category_id=original["category_id"],
                service_ref=original["service_ref"], resource_ref=original["resource_ref"],
                due_date=None, recurring_key=None)
            prior = db.execute("""SELECT request_digest,entry_id FROM accounting_idempotency
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                               (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("idempotency key was used for another request")
                return prior["entry_id"]
            return_id = self._identifier("entry")
            db.execute("""INSERT INTO accounting_entries
                (tenant_account_id,ledger_scope,entry_id,kind,amount_minor,currency,effective_date,
                 description,party_id,category_id,service_ref,resource_ref,reverses_entry_id)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (tenant, ledger, return_id, return_kind,
                amount.minor_units, amount.currency, reversal_date.isoformat(),
                f"Reversal of {entry_id}", original["party_id"], original["category_id"],
                original["service_ref"], original["resource_ref"], entry_id))
            db.execute("""INSERT INTO accounting_idempotency
                (tenant_account_id,ledger_scope,idempotency_key,request_digest,entry_id)
                VALUES(?,?,?,?,?)""", (tenant, ledger, idempotency_key, digest, return_id))
            self._audit(db, scope, actor_ref, "entry.reversed", entry_id, {"compensating_entry_id": return_id})
            return return_id

    def list_entries(self, scope: FinancialScope, *, start: date | None = None,
                     end: date | None = None, party_id: str | None = None,
                     service_ref: str | None = None, resource_ref: str | None = None,
                     category_id: str | None = None, kind: str | None = None,
                     party_kind: str | None = None, status: str = "posted") -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        where = ["e.tenant_account_id=?", "e.ledger_scope=?", "e.status=?"]
        args: list[object] = [tenant, ledger, status]
        for column, value in (("e.effective_date >=", start.isoformat() if start else None),
                              ("e.effective_date <=", end.isoformat() if end else None),
                              ("e.party_id =", party_id), ("e.service_ref =", service_ref),
                              ("e.resource_ref =", resource_ref), ("e.category_id =", category_id),
                              ("e.kind =", kind)):
            if value is not None:
                where.append(column.replace(" =", "=") + "?")
                args.append(value)
        columns = "e.*,m.external_reference,m.document_reference,m.payment_method,m.payment_reference,m.note"
        joins = (" FROM accounting_entries e LEFT JOIN accounting_entry_metadata m ON "
                 "m.tenant_account_id=e.tenant_account_id AND m.ledger_scope=e.ledger_scope "
                 "AND m.entry_id=e.entry_id")
        sql = "SELECT " + columns + joins + " WHERE " + " AND ".join(where) + " ORDER BY e.effective_date,e.entry_id"
        with closing(self.store._connect()) as db:
            if party_kind:
                if party_kind not in {"customer", "supplier"}:
                    raise ValueError("invalid party kind")
                sql = "SELECT " + columns + joins + " LEFT JOIN accounting_parties p ON p.tenant_account_id=e.tenant_account_id AND p.ledger_scope=e.ledger_scope AND p.party_id=e.party_id WHERE " + " AND ".join(where) + " AND p.kind=? ORDER BY e.effective_date,e.entry_id"
                args.append(party_kind)
            return [dict(row) for row in db.execute(sql, args).fetchall()]

    def summary(self, scope: FinancialScope, *, start: date, end: date) -> dict:
        entries = self.list_entries(scope, start=start, end=end)
        reversal_origins = self._reversal_origin_kinds(scope, entries)
        by_currency: dict[str, dict[str, int]] = {}
        for row in entries:
            bucket = by_currency.setdefault(row["currency"], {"revenue_minor": 0, "expense_minor": 0})
            if row["kind"] == "revenue":
                bucket["revenue_minor"] += row["amount_minor"]
            elif row["kind"] in {"expense", "adjustment"}:
                bucket["expense_minor"] += row["amount_minor"]
            elif row["kind"] == "refund":
                if reversal_origins.get(row.get("reverses_entry_id")) == "expense":
                    bucket["expense_minor"] -= row["amount_minor"]
                else:
                    bucket["revenue_minor"] -= row["amount_minor"]
        for bucket in by_currency.values():
            bucket["net_minor"] = bucket["revenue_minor"] - bucket["expense_minor"]
        return {"scope": scope, "period_start": start, "period_end": end,
                "by_currency": by_currency, "entry_count": len(entries)}

    def outstanding(self, scope: FinancialScope, *, as_of: date) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT e.*,
                e.amount_minor-COALESCE((SELECT SUM(a.amount_minor) FROM accounting_payment_allocations a
                    WHERE a.tenant_account_id=e.tenant_account_id AND a.ledger_scope=e.ledger_scope
                      AND a.invoice_entry_id=e.entry_id),0)-COALESCE((SELECT SUM(r.amount_minor)
                    FROM accounting_entries r WHERE r.tenant_account_id=e.tenant_account_id
                      AND r.ledger_scope=e.ledger_scope AND r.reverses_entry_id=e.entry_id
                      AND r.kind='refund' AND r.status='posted'),0) AS outstanding_minor
                FROM accounting_entries e WHERE e.tenant_account_id=?
                AND ledger_scope=? AND kind='revenue' AND status='posted' AND due_date IS NOT NULL
                ORDER BY due_date,entry_id""", (tenant, ledger)).fetchall()
            return [dict(row) for row in rows if row["outstanding_minor"] > 0]

    def record_payment(self, scope: FinancialScope, *, party_id: str, amount: Money,
                       effective_date: date, actor_ref: str, idempotency_key: str,
                       allocations: dict[str, int], description: str = "Payment received",
                       payment_method: str | None = None,
                       payment_reference: str | None = None,
                       note: str | None = None,
                       document_reference: str | None = None,
                       event_service_id: str | None = None) -> str:
        """Record one payment and allocate it to open receivables atomically."""
        if not allocations or any(isinstance(value, bool) or not isinstance(value, int) or value <= 0
                                  for value in allocations.values()):
            raise ValueError("positive explicit payment allocations are required")
        if sum(allocations.values()) != amount.minor_units:
            raise ValueError("payment allocations must equal the payment amount")
        payment_method, payment_reference, note, document_reference = self._payment_metadata(
            payment_method, payment_reference, note, document_reference)
        tenant, ledger = self.store.validate_scope(scope)
        request = {"party": party_id, "amount": [amount.minor_units, amount.currency],
            "date": effective_date.isoformat(), "allocations": sorted(allocations.items()),
        }
        # Preserve retries of pre-0.1.5 payment submissions without metadata.
        if any((payment_method, payment_reference, note, document_reference)):
            request.update({"payment_method": payment_method,
                "payment_reference": payment_reference, "note": note,
                "document_reference": document_reference})
        digest = hashlib.sha256(json.dumps(request,
            separators=(",", ":")).encode()).hexdigest()
        with self.store.transaction() as db:
            prior = db.execute("""SELECT request_digest,entry_id FROM accounting_idempotency
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                               (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("idempotency key was used for another request")
                return prior["entry_id"]
            party = db.execute("""SELECT party_id,kind FROM accounting_parties
                WHERE tenant_account_id=? AND ledger_scope=? AND party_id=?""",
                               (tenant, ledger, party_id)).fetchone()
            if party is None or party["kind"] != "customer":
                raise KeyError("customer not found in this financial scope")
            for invoice_id, allocated in allocations.items():
                invoice = db.execute("""SELECT e.amount_minor,e.currency,e.party_id,e.kind,
                    e.amount_minor-COALESCE(SUM(a.amount_minor),0)-COALESCE((SELECT SUM(r.amount_minor)
                        FROM accounting_entries r WHERE r.tenant_account_id=e.tenant_account_id
                          AND r.ledger_scope=e.ledger_scope AND r.reverses_entry_id=e.entry_id
                          AND r.kind='refund' AND r.status='posted'),0) AS outstanding_minor
                    FROM accounting_entries e LEFT JOIN accounting_payment_allocations a
                    ON a.tenant_account_id=e.tenant_account_id AND a.ledger_scope=e.ledger_scope
                       AND a.invoice_entry_id=e.entry_id
                    WHERE e.tenant_account_id=? AND e.ledger_scope=? AND e.entry_id=? AND e.status='posted'
                    GROUP BY e.entry_id""", (tenant, ledger, invoice_id)).fetchone()
                if (invoice is None or invoice["kind"] != "revenue" or invoice["party_id"] != party_id
                        or invoice["currency"] != amount.currency or allocated > invoice["outstanding_minor"]):
                    raise ValueError("allocation does not match an open receivable")
            payment_id = self._identifier("entry")
            db.execute("""INSERT INTO accounting_entries
                (tenant_account_id,ledger_scope,entry_id,kind,amount_minor,currency,effective_date,
                 description,party_id) VALUES(?,?,?,?,?,?,?,?,?)""",
                (tenant, ledger, payment_id, "payment", amount.minor_units, amount.currency,
                 effective_date.isoformat(), description[:500], party_id))
            for invoice_id, allocated in sorted(allocations.items()):
                db.execute("""INSERT INTO accounting_payment_allocations
                    (tenant_account_id,ledger_scope,payment_entry_id,invoice_entry_id,amount_minor)
                    VALUES(?,?,?,?,?)""", (tenant, ledger, payment_id, invoice_id, allocated))
            if any((payment_method, payment_reference, note, document_reference)):
                db.execute("""INSERT INTO accounting_entry_metadata
                    (tenant_account_id,ledger_scope,entry_id,payment_method,payment_reference,note,document_reference)
                    VALUES(?,?,?,?,?,?,?)""", (tenant, ledger, payment_id, payment_method,
                    payment_reference, note, document_reference))
            db.execute("""INSERT INTO accounting_idempotency
                (tenant_account_id,ledger_scope,idempotency_key,request_digest,entry_id)
                VALUES(?,?,?,?,?)""", (tenant, ledger, idempotency_key, digest, payment_id))
            self._audit(db, scope, actor_ref, "payment.recorded", payment_id,
                        {"amount_minor": amount.minor_units, "currency": amount.currency,
                         "allocation_count": len(allocations)},
                        event_service_id=event_service_id)
            return payment_id

    def upcoming(self, scope: FinancialScope, *, start: date, end: date) -> list[dict]:
        if end < start:
            raise ValueError("end date precedes start date")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_entries WHERE tenant_account_id=?
                AND ledger_scope=? AND status='posted' AND due_date BETWEEN ? AND ?
                ORDER BY due_date,kind,entry_id""", (tenant, ledger, start.isoformat(), end.isoformat())).fetchall()
            return [dict(row) for row in rows]

    def submit_payment_report(self, scope: FinancialScope, *, invoice_entry_id: str,
                              amount: Money, reported_date: date, actor_ref: str,
                              idempotency_key: str, payment_method: str | None = None,
                              payment_reference: str | None = None, note: str | None = None,
                              document_reference: str | None = None) -> str:
        """Record a customer's claim of payment; it never creates a ledger movement."""
        if not isinstance(amount, Money) or amount.minor_units <= 0:
            raise ValueError("payment report amount must be positive")
        if not isinstance(reported_date, date):
            raise ValueError("invalid reported date")
        if (not isinstance(invoice_entry_id, str) or not invoice_entry_id
                or not isinstance(idempotency_key, str)
                or not idempotency_key.strip() or len(idempotency_key) > 200):
            raise ValueError("invalid payment report request")
        method, reference, note, document = self._payment_metadata(
            payment_method, payment_reference, note, document_reference)
        tenant, ledger = self.store.validate_scope(scope)
        request = {"invoice": invoice_entry_id, "amount": [amount.minor_units, amount.currency],
                   "date": reported_date.isoformat(), "method": method, "reference": reference,
                   "note": note, "document": document}
        digest = hashlib.sha256(json.dumps(request, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        with self.store.transaction() as db:
            prior = db.execute("""SELECT report_id,request_digest FROM accounting_payment_reports
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("idempotency key was used for another payment report")
                return prior["report_id"]
            invoice = db.execute("""SELECT e.amount_minor,e.currency,e.kind,e.status,
                e.amount_minor-COALESCE((SELECT SUM(a.amount_minor) FROM accounting_payment_allocations a
                    WHERE a.tenant_account_id=e.tenant_account_id AND a.ledger_scope=e.ledger_scope
                      AND a.invoice_entry_id=e.entry_id),0)-COALESCE((SELECT SUM(r.amount_minor)
                    FROM accounting_entries r WHERE r.tenant_account_id=e.tenant_account_id
                      AND r.ledger_scope=e.ledger_scope AND r.reverses_entry_id=e.entry_id
                      AND r.kind='refund' AND r.status='posted'),0) AS outstanding_minor
                FROM accounting_entries e WHERE e.tenant_account_id=? AND e.ledger_scope=?
                  AND e.entry_id=?""", (tenant, ledger, invoice_entry_id)).fetchone()
            if (invoice is None or invoice["kind"] != "revenue" or invoice["status"] != "posted"
                    or invoice["currency"] != amount.currency):
                raise KeyError("receivable not found")
            already_reported = db.execute("""SELECT COALESCE(SUM(amount_minor),0)
                FROM accounting_payment_reports WHERE tenant_account_id=? AND ledger_scope=?
                  AND invoice_entry_id=? AND state='reported'""",
                (tenant, ledger, invoice_entry_id)).fetchone()[0]
            if amount.minor_units > invoice["outstanding_minor"] - already_reported:
                raise ValueError("reported amount exceeds unallocated receivable")
            report_id = self._identifier("payment-report")
            db.execute("""INSERT INTO accounting_payment_reports
                (tenant_account_id,ledger_scope,report_id,idempotency_key,request_digest,
                 invoice_entry_id,amount_minor,currency,reported_date,payment_method,
                 payment_reference,note,document_reference)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (tenant, ledger, report_id,
                idempotency_key, digest, invoice_entry_id, amount.minor_units, amount.currency,
                reported_date.isoformat(), method, reference, note, document))
            self._audit(db, scope, actor_ref, "payment.reported", report_id,
                {"invoice_entry_id": invoice_entry_id, "amount_minor": amount.minor_units,
                 "currency": amount.currency})
            return report_id

    def payment_reports(self, scope: FinancialScope, *, state: str | None = None) -> list[dict]:
        if state is not None and state not in {"reported", "confirmed", "rejected"}:
            raise ValueError("invalid payment report state")
        tenant, ledger = self.store.validate_scope(scope)
        sql = """SELECT r.*,e.description AS invoice_description,e.due_date
            FROM accounting_payment_reports r JOIN accounting_entries e
              ON e.tenant_account_id=r.tenant_account_id AND e.ledger_scope=r.ledger_scope
             AND e.entry_id=r.invoice_entry_id
            WHERE r.tenant_account_id=? AND r.ledger_scope=?"""
        args: list[object] = [tenant, ledger]
        if state is not None:
            sql += " AND r.state=?"
            args.append(state)
        sql += " ORDER BY r.created_at DESC,r.report_id"
        with closing(self.store._connect()) as db:
            return [dict(row) for row in db.execute(sql, args).fetchall()]

    def confirm_payment_report(self, scope: FinancialScope, report_id: str, *,
                               actor_ref: str, event_service_id: str | None = None,
                               idempotency_key: str | None = None) -> str:
        """Admin confirms a client report; report state and payment post atomically."""
        tenant, ledger = self.store.validate_scope(scope)
        request_digest = self._assistant_action_digest("payments.confirm_report",
            {"report_id": report_id, "actor_ref": actor_ref,
             "event_service_id": event_service_id})
        with self.store.transaction() as db:
            prior = self._read_assistant_action_receipt(db, tenant, ledger,
                "payments.confirm_report", idempotency_key, request_digest)
            if prior is not None:
                payment_id = prior.get("payment_entry_id")
                if not isinstance(payment_id, str) or not payment_id:
                    raise RuntimeError("assistant action receipt is invalid")
                return payment_id
            report = db.execute("""SELECT * FROM accounting_payment_reports
                WHERE tenant_account_id=? AND ledger_scope=? AND report_id=?""",
                (tenant, ledger, report_id)).fetchone()
            if report is None:
                raise KeyError("payment report not found")
            if report["state"] == "confirmed" and report["payment_entry_id"]:
                payment_id = report["payment_entry_id"]
                self._write_assistant_action_receipt(db, tenant, ledger,
                    "payments.confirm_report", idempotency_key, request_digest,
                    {"payment_entry_id": payment_id})
                return payment_id
            if report["state"] != "reported":
                raise ValueError("payment report is no longer pending")
            invoice = db.execute("""SELECT e.amount_minor,e.currency,e.party_id,e.kind,e.status,
                e.amount_minor-COALESCE((SELECT SUM(a.amount_minor) FROM accounting_payment_allocations a
                    WHERE a.tenant_account_id=e.tenant_account_id AND a.ledger_scope=e.ledger_scope
                      AND a.invoice_entry_id=e.entry_id),0)-COALESCE((SELECT SUM(r.amount_minor)
                    FROM accounting_entries r WHERE r.tenant_account_id=e.tenant_account_id
                      AND r.ledger_scope=e.ledger_scope AND r.reverses_entry_id=e.entry_id
                      AND r.kind='refund' AND r.status='posted'),0) AS outstanding_minor
                FROM accounting_entries e WHERE e.tenant_account_id=? AND e.ledger_scope=?
                  AND e.entry_id=?""", (tenant, ledger, report["invoice_entry_id"])).fetchone()
            if (invoice is None or invoice["kind"] != "revenue" or invoice["status"] != "posted"
                    or invoice["currency"] != report["currency"]
                    or report["amount_minor"] > invoice["outstanding_minor"]):
                raise ValueError("reported amount no longer matches an open receivable")
            payment_id = self._identifier("entry")
            description = "Payment reported by customer"
            db.execute("""INSERT INTO accounting_entries
                (tenant_account_id,ledger_scope,entry_id,kind,amount_minor,currency,
                 effective_date,description,party_id) VALUES(?,?,?,?,?,?,?,?,?)""",
                (tenant, ledger, payment_id, "payment", report["amount_minor"],
                 report["currency"], report["reported_date"], description, invoice["party_id"]))
            db.execute("""INSERT INTO accounting_payment_allocations
                (tenant_account_id,ledger_scope,payment_entry_id,invoice_entry_id,amount_minor)
                VALUES(?,?,?,?,?)""", (tenant, ledger, payment_id,
                report["invoice_entry_id"], report["amount_minor"]))
            if any((report["payment_method"], report["payment_reference"], report["note"],
                    report["document_reference"])):
                db.execute("""INSERT INTO accounting_entry_metadata
                    (tenant_account_id,ledger_scope,entry_id,payment_method,payment_reference,note,document_reference)
                    VALUES(?,?,?,?,?,?,?)""", (tenant, ledger, payment_id,
                    report["payment_method"], report["payment_reference"], report["note"],
                    report["document_reference"]))
            idempotency_key = f"customer-payment-report:{report_id}"
            digest = hashlib.sha256(json.dumps({"report_id": report_id,
                "amount_minor": report["amount_minor"], "currency": report["currency"],
                "invoice_entry_id": report["invoice_entry_id"]}, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest()
            db.execute("""INSERT INTO accounting_idempotency
                (tenant_account_id,ledger_scope,idempotency_key,request_digest,entry_id)
                VALUES(?,?,?,?,?)""", (tenant, ledger, idempotency_key, digest, payment_id))
            db.execute("""UPDATE accounting_payment_reports SET state='confirmed',
                payment_entry_id=?,resolved_at=CURRENT_TIMESTAMP
                WHERE tenant_account_id=? AND ledger_scope=? AND report_id=? AND state='reported'""",
                (payment_id, tenant, ledger, report_id))
            self._audit(db, scope, actor_ref, "payment.recorded", payment_id,
                {"amount_minor": report["amount_minor"], "currency": report["currency"],
                 "allocation_count": 1}, event_service_id=event_service_id)
            self._audit(db, scope, actor_ref, "payment.report.confirmed", report_id,
                {"payment_entry_id": payment_id})
            self._write_assistant_action_receipt(db, tenant, ledger,
                "payments.confirm_report", idempotency_key, request_digest,
                {"payment_entry_id": payment_id})
            return payment_id

    def reject_payment_report(self, scope: FinancialScope, report_id: str, *,
                              actor_ref: str, reason: str = "",
                              idempotency_key: str | None = None) -> None:
        reason = self._optional_text(reason, 500, "rejection reason")
        tenant, ledger = self.store.validate_scope(scope)
        request_digest = self._assistant_action_digest("payments.reject_report",
            {"report_id": report_id, "reason": reason, "actor_ref": actor_ref})
        with self.store.transaction() as db:
            prior = self._read_assistant_action_receipt(db, tenant, ledger,
                "payments.reject_report", idempotency_key, request_digest)
            if prior is not None:
                if prior != {"rejected": True}:
                    raise RuntimeError("assistant action receipt is invalid")
                return
            report = db.execute("""SELECT state FROM accounting_payment_reports
                WHERE tenant_account_id=? AND ledger_scope=? AND report_id=?""",
                (tenant, ledger, report_id)).fetchone()
            if report is None:
                raise KeyError("payment report not found")
            if report["state"] == "rejected":
                self._write_assistant_action_receipt(db, tenant, ledger,
                    "payments.reject_report", idempotency_key, request_digest,
                    {"rejected": True})
                return
            if report["state"] != "reported":
                raise KeyError("pending payment report not found")
            cursor = db.execute("""UPDATE accounting_payment_reports SET state='rejected',
                resolved_at=CURRENT_TIMESTAMP WHERE tenant_account_id=? AND ledger_scope=?
                AND report_id=? AND state='reported'""", (tenant, ledger, report_id))
            if cursor.rowcount != 1:
                raise KeyError("pending payment report not found")
            self._audit(db, scope, actor_ref, "payment.report.rejected", report_id,
                {"reason": reason or "unspecified"})
            self._write_assistant_action_receipt(db, tenant, ledger,
                "payments.reject_report", idempotency_key, request_digest,
                {"rejected": True})

    def account_balance(self, scope: FinancialScope, party_id: str) -> dict[str, int]:
        tenant, ledger = self.store.validate_scope(scope)
        rows = self.list_entries(scope, party_id=party_id)
        reversal_origins = self._reversal_origin_kinds(scope, rows)
        balance: dict[str, int] = {}
        for row in rows:
            currency = row["currency"]
            balance.setdefault(currency, 0)
            if row["kind"] == "revenue":
                balance[currency] += row["amount_minor"]
            elif row["kind"] in {"payment", "refund"}:
                if row["kind"] == "refund" and reversal_origins.get(row.get("reverses_entry_id")) == "expense":
                    balance[currency] += row["amount_minor"]
                else:
                    balance[currency] -= row["amount_minor"]
            elif row["kind"] in {"expense", "adjustment"}:
                balance[currency] -= row["amount_minor"]
        return balance

    def payment_allocations(self, scope: FinancialScope, *, payment_entry_id: str | None = None) -> list[dict]:
        tenant, ledger = self.store.validate_scope(scope)
        sql = """SELECT a.payment_entry_id,a.invoice_entry_id,a.amount_minor,
            p.currency,p.effective_date AS payment_date,i.due_date,i.description,
            m.payment_method,m.payment_reference,m.note,m.document_reference
            FROM accounting_payment_allocations a
            JOIN accounting_entries p ON p.tenant_account_id=a.tenant_account_id
              AND p.ledger_scope=a.ledger_scope AND p.entry_id=a.payment_entry_id
            JOIN accounting_entries i ON i.tenant_account_id=a.tenant_account_id
              AND i.ledger_scope=a.ledger_scope AND i.entry_id=a.invoice_entry_id
            LEFT JOIN accounting_entry_metadata m ON m.tenant_account_id=p.tenant_account_id
              AND m.ledger_scope=p.ledger_scope AND m.entry_id=p.entry_id
            WHERE a.tenant_account_id=? AND a.ledger_scope=?"""
        args: list[object] = [tenant, ledger]
        if payment_entry_id:
            sql += " AND a.payment_entry_id=?"
            args.append(payment_entry_id)
        sql += " ORDER BY p.effective_date,p.entry_id,i.entry_id"
        with closing(self.store._connect()) as db:
            return [dict(row) for row in db.execute(sql, args).fetchall()]

    def recent_entries(self, scope: FinancialScope, *, limit: int = 20) -> list[dict]:
        if isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_entries WHERE tenant_account_id=?
                AND ledger_scope=? ORDER BY created_at DESC,entry_id DESC LIMIT ?""",
                              (tenant, ledger, limit)).fetchall()
            return [dict(row) for row in rows]

    def profitability(self, scope: FinancialScope, *, start: date, end: date,
                      dimension: str = "party", party_id: str | None = None,
                      service_ref: str | None = None,
                      category_id: str | None = None) -> dict[str, dict[str, int]]:
        if dimension not in {"party", "service", "resource"}:
            raise ValueError("unsupported profitability dimension")
        totals: dict[str, dict[str, int]] = {}
        entries = self.list_entries(scope, start=start, end=end, party_id=party_id,
                                    service_ref=service_ref, category_id=category_id)
        reversal_origins = self._reversal_origin_kinds(scope, entries)
        for row in entries:
            key = row[{"party": "party_id", "service": "service_ref", "resource": "resource_ref"}[dimension]]
            if not key:
                continue
            bucket = totals.setdefault(key, {"revenue_minor": 0, "cost_minor": 0})
            if row["kind"] == "revenue":
                bucket["revenue_minor"] += row["amount_minor"]
            elif row["kind"] == "expense":
                bucket["cost_minor"] += row["amount_minor"]
            elif row["kind"] == "refund" and reversal_origins.get(row.get("reverses_entry_id")) == "expense":
                bucket["cost_minor"] -= row["amount_minor"]
            elif row["kind"] == "refund":
                bucket["revenue_minor"] -= row["amount_minor"]
        for bucket in totals.values():
            bucket["margin_minor"] = bucket["revenue_minor"] - bucket["cost_minor"]
        return totals

    def forecast(self, scope: FinancialScope, *, through_months: int,
                 from_date: date | None = None) -> list[ForecastPoint]:
        if not 1 <= through_months <= 36:
            raise ValueError("forecast horizon must be between 1 and 36 months")
        start = from_date or date.today()
        tenant, ledger = self.store.validate_scope(scope)
        with closing(self.store._connect()) as db:
            rows = db.execute("""SELECT * FROM accounting_entries WHERE tenant_account_id=?
                AND ledger_scope=? AND status='posted' AND due_date IS NOT NULL AND due_date>=?""",
                              (tenant, ledger, start.isoformat())).fetchall()
        totals: dict[str, dict[str, dict[str, int]]] = {}
        for row in rows:
            due = date.fromisoformat(row["due_date"])
            delta = (due.year - start.year) * 12 + due.month - start.month
            if not (0 <= delta < through_months):
                continue
            month = f"{due.year:04d}-{due.month:02d}"
            currency = row["currency"]
            bucket = totals.setdefault(month, {}).setdefault(currency, {"revenue": 0, "expenses": 0})
            if row["kind"] == "revenue":
                bucket["revenue"] += row["amount_minor"]
            elif row["kind"] == "expense":
                bucket["expenses"] += row["amount_minor"]
        result = []
        for delta in range(through_months):
            serial = start.year * 12 + start.month - 1 + delta
            year, month_num = divmod(serial, 12)
            period = f"{year:04d}-{month_num + 1:02d}"
            currencies = set(totals.get(period, {}))
            if not currencies:
                currencies = {"EUR"}
            for currency in sorted(currencies):
                bucket = totals.get(period, {}).get(currency, {"revenue": 0, "expenses": 0})
                revenue, expenses = Money(bucket["revenue"], currency), Money(bucket["expenses"], currency)
                result.append(ForecastPoint(period, revenue, expenses, revenue - expenses))
        return result

    def generate_recurring_occurrences(self, scope: FinancialScope, *, recurring_key: str,
                                       kind: str, amount: Money, description: str,
                                       first_due: date, through: date, cadence_months: int,
                                       actor_ref: str, party_id: str | None = None,
                                       category_id: str | None = None,
                                       service_ref: str | None = None,
                                       resource_ref: str | None = None,
                                       event_service_id: str | None = None) -> list[str]:
        """Materialize a previewable recurring schedule as idempotent due entries.

        This records planned receivables/payables only; it never initiates payment.
        """
        if cadence_months not in {1, 3, 6, 12} or through < first_due:
            raise ValueError("invalid recurring schedule")
        tenant, ledger = self.store.validate_scope(scope)
        with self.store.transaction() as db:
            db.execute("""INSERT INTO accounting_recurring_schedules
                (tenant_account_id,ledger_scope,recurring_key,kind,amount_minor,currency,
                 description,cadence_months,next_due,party_id,service_ref,resource_ref)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_account_id,ledger_scope,recurring_key)
                DO UPDATE SET kind=excluded.kind,amount_minor=excluded.amount_minor,currency=excluded.currency,
                    description=excluded.description,cadence_months=excluded.cadence_months,
                    next_due=excluded.next_due,party_id=excluded.party_id,
                    service_ref=excluded.service_ref,resource_ref=excluded.resource_ref""",
                (tenant, ledger, recurring_key, kind, amount.minor_units, amount.currency,
                 description, cadence_months, first_due.isoformat(), party_id, service_ref, resource_ref))
            self._audit(db, scope, actor_ref, "recurring.schedule_saved", recurring_key,
                        {"kind": kind, "cadence_months": cadence_months})
        generated = []
        serial = first_due.year * 12 + first_due.month - 1
        limit = through.year * 12 + through.month - 1
        while serial <= limit:
            year, month0 = divmod(serial, 12)
            month = month0 + 1
            due = date(year, month, min(first_due.day, __import__("calendar").monthrange(year, month)[1]))
            occurrence_key = f"recurring:{recurring_key}:{due.isoformat()}"
            generated.append(self.post_entry(scope, kind=kind, amount=amount,
                effective_date=due, description=description, actor_ref=actor_ref,
                idempotency_key=occurrence_key, party_id=party_id, category_id=category_id,
                service_ref=service_ref, resource_ref=resource_ref, due_date=due,
                recurring_key=recurring_key, event_service_id=event_service_id))
            serial += cadence_months
        return generated
