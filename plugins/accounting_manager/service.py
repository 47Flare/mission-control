"""Operational finance service with scoped transactions and immutable entries."""
from __future__ import annotations

from datetime import date, datetime, timezone
from contextlib import closing
import hashlib
import json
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
                idempotency_key,service_id,payload_json FROM accounting_event_outbox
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
                      recurring_key):
        request = {
            "scope": [scope.tenant_account_id, scope.ledger_scope.value], "kind": kind,
            "amount": [amount.minor_units, amount.currency], "effective_date": effective_date.isoformat(),
            "description": description, "party_id": party_id, "category_id": category_id,
            "service_ref": service_ref, "resource_ref": resource_ref,
            "due_date": due_date.isoformat() if due_date else None, "recurring_key": recurring_key,
        }
        return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def post_entry(self, scope: FinancialScope, *, kind: str, amount: Money,
                   effective_date: date, description: str, actor_ref: str,
                   idempotency_key: str, party_id: str | None = None,
                   category_id: str | None = None, service_ref: str | None = None,
                   resource_ref: str | None = None, due_date: date | None = None,
                   recurring_key: str | None = None,
                   event_service_id: str | None = None) -> str:
        if kind not in {"revenue", "expense", "payment", "refund", "adjustment"}:
            raise ValueError("invalid entry kind")
        if not isinstance(amount, Money) or amount.minor_units <= 0:
            raise ValueError("entry amount must be a positive Money value")
        if not isinstance(effective_date, date) or not description.strip() or len(description) > 500:
            raise ValueError("invalid entry details")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 200:
            raise ValueError("a bounded idempotency key is required")
        tenant, ledger = self.store.validate_scope(scope)
        digest = self._entry_digest(scope, kind=kind, amount=amount,
            effective_date=effective_date, description=description.strip(), party_id=party_id,
            category_id=category_id, service_ref=service_ref, resource_ref=resource_ref,
            due_date=due_date, recurring_key=recurring_key)
        with self.store.transaction() as db:
            prior = db.execute("""SELECT request_digest,entry_id FROM accounting_idempotency
                WHERE tenant_account_id=? AND ledger_scope=? AND idempotency_key=?""",
                               (tenant, ledger, idempotency_key)).fetchone()
            if prior:
                if prior["request_digest"] != digest:
                    raise IdempotencyConflict("idempotency key was used for another request")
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
            self._audit(db, scope, actor_ref, "entry.posted", entry_id,
                        {"kind": kind, "amount_minor": amount.minor_units, "currency": amount.currency},
                        event_service_id=event_service_id)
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
        where = ["tenant_account_id=?", "ledger_scope=?", "status=?"]
        args: list[object] = [tenant, ledger, status]
        for column, value in (("effective_date >=", start.isoformat() if start else None),
                              ("effective_date <=", end.isoformat() if end else None),
                              ("party_id =", party_id), ("service_ref =", service_ref),
                              ("resource_ref =", resource_ref), ("category_id =", category_id),
                              ("kind =", kind)):
            if value is not None:
                where.append(column.replace(" =", "=") + "?")
                args.append(value)
        sql = "SELECT * FROM accounting_entries WHERE " + " AND ".join(where) + " ORDER BY effective_date,entry_id"
        with closing(self.store._connect()) as db:
            if party_kind:
                if party_kind not in {"customer", "supplier"}:
                    raise ValueError("invalid party kind")
                sql = "SELECT accounting_entries.* FROM accounting_entries LEFT JOIN accounting_parties ON accounting_parties.tenant_account_id=accounting_entries.tenant_account_id AND accounting_parties.ledger_scope=accounting_entries.ledger_scope AND accounting_parties.party_id=accounting_entries.party_id WHERE " + " AND ".join("accounting_entries." + item for item in where) + " AND accounting_parties.kind=? ORDER BY accounting_entries.effective_date,accounting_entries.entry_id"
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
                       event_service_id: str | None = None) -> str:
        """Record one payment and allocate it to open receivables atomically."""
        if not allocations or any(isinstance(value, bool) or not isinstance(value, int) or value <= 0
                                  for value in allocations.values()):
            raise ValueError("positive explicit payment allocations are required")
        if sum(allocations.values()) != amount.minor_units:
            raise ValueError("payment allocations must equal the payment amount")
        tenant, ledger = self.store.validate_scope(scope)
        digest = hashlib.sha256(json.dumps({"party": party_id, "amount": [amount.minor_units, amount.currency],
            "date": effective_date.isoformat(), "allocations": sorted(allocations.items())},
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
            p.currency,p.effective_date AS payment_date,i.due_date,i.description
            FROM accounting_payment_allocations a
            JOIN accounting_entries p ON p.tenant_account_id=a.tenant_account_id
              AND p.ledger_scope=a.ledger_scope AND p.entry_id=a.payment_entry_id
            JOIN accounting_entries i ON i.tenant_account_id=a.tenant_account_id
              AND i.ledger_scope=a.ledger_scope AND i.entry_id=a.invoice_entry_id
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
