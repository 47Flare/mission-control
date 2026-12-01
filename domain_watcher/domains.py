"""Domain inventory and TXT ownership challenge lifecycle."""
from __future__ import annotations

from dataclasses import replace
from contextlib import nullcontext
from datetime import timedelta
from functools import wraps
import hashlib
import secrets
import uuid

from .contracts import Domain
from .dns_resolver import DNSResolutionError
from .security import canonical_domain


class DomainConflict(ValueError): pass
class VerificationError(ValueError): pass


def _ownership_write(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        scope = self.write_gate.writer() if self.write_gate is not None else nullcontext()
        with scope:
            return method(self, *args, **kwargs)
    return wrapped


class DomainService:
    DEFAULT_RECORD_PREFIX = "47flare-verification="

    def __init__(self, repository, dns, clock, *, token_ttl=timedelta(hours=1),
                 write_gate=None):
        self.repo, self.dns, self.clock, self.token_ttl = repository, dns, clock, token_ttl
        self.write_gate = write_gate

    @_ownership_write
    def add_admin(self, name, account_id=None, *, domain_kind=None):
        name = canonical_domain(name)
        if domain_kind is None:
            domain_kind = "customer_associated" if account_id else "platform_managed"
        if domain_kind not in {"customer_associated", "platform_managed", "external_monitor_only"}:
            raise ValueError("domain_kind_invalid")
        if account_id and domain_kind != "customer_associated":
            raise ValueError("domain_kind_account_conflict")
        with self.repo.transaction():
            if self.repo.find_domain(name): raise DomainConflict("domain already exists")
            now = self.clock.now()
            domain = Domain(str(uuid.uuid4()), name, account_id, False, False, now, now, domain_kind)
            self.repo.save_domain(domain)
        return domain

    @_ownership_write
    def begin_verification(self, name, account_id):
        if not account_id: raise VerificationError("account context required")
        name = canonical_domain(name)
        token = secrets.token_urlsafe(32)
        challenge = {"token_hash": hashlib.sha256(token.encode()).hexdigest(),
                     "account_id": account_id,
                     "expires_at": (self.clock.now() + self.token_ttl).isoformat(),
                     "used": False,
                     "state": "pending_verification",
                     "record_name": "_47flare-verification." + name,
                     "record_value_prefix": self.DEFAULT_RECORD_PREFIX}
        with self.repo.transaction():
            existing = self.repo.find_domain(name)
            if existing and existing.account_id != account_id:
                raise DomainConflict("domain conflict requires administrator transfer")
            if existing and existing.verified:
                raise DomainConflict("domain already verified for account")
            self.repo.set_state("challenge:" + name, challenge)
        return {"domain": name, "record_name": "_47flare-verification." + name,
                "record_value": "47flare-verification=" + token,
                "expires_at": challenge["expires_at"]}

    @_ownership_write
    def confirm_verification(self, name, account_id):
        name = canonical_domain(name)
        challenge = self.repo.get_state("challenge:" + name)
        if (not challenge or challenge.get("used")
                or challenge.get("state", "pending_verification") != "pending_verification"
                or challenge.get("account_id") != account_id):
            raise VerificationError("challenge unavailable")
        if self.clock.now().isoformat() >= str(challenge.get("expires_at")):
            self._expire_imported_challenge(name, challenge)
            raise VerificationError("challenge expired")
        # Compare hashes of complete TXT values; malformed TXT entries are ignored.
        try:
            record_name = challenge.get("record_name") or ("_47flare-verification." + name)
            records = self.dns.txt_records(record_name)
        except DNSResolutionError as exc:
            self._record_imported_failure(name, challenge)
            raise VerificationError("DNS proof is not currently resolvable") from exc
        matched = False
        prefix = challenge.get("record_value_prefix", self.DEFAULT_RECORD_PREFIX)
        for record in records:
            if not isinstance(record, str):
                continue
            if prefix:
                if not record.startswith(prefix):
                    continue
                proof = record[len(prefix):]
            else:
                proof = record
            if proof:
                got = hashlib.sha256(proof.encode()).hexdigest()
                matched = secrets.compare_digest(got, str(challenge["token_hash"]))
                if matched: break
        if not matched:
            self._record_imported_failure(name, challenge)
            raise VerificationError("DNS proof not found")
        with self.repo.transaction():
            # Re-check association inside the commit boundary to prevent a
            # competing transfer/verification racing the DNS lookup.
            domain = self.repo.find_domain(name)
            if domain and domain.account_id not in (None, account_id):
                raise DomainConflict("domain conflict requires administrator transfer")
            now = self.clock.now()
            if domain is None:
                domain = Domain(str(uuid.uuid4()), name, account_id, False, True, now, now,
                                "customer_associated")
            else:
                domain = replace(domain, account_id=account_id, verified=True,
                                 domain_kind="customer_associated", updated_at=now)
            self.repo.save_domain(domain)
            self.repo.set_state("challenge:" + name, {**challenge, "used": True,
                "state": "completed", "token_hash": ""})
        return domain

    def _record_imported_failure(self, name, challenge):
        limit = challenge.get("attempt_limit")
        if type(limit) is not int or limit < 1:
            return
        key = "challenge:" + name
        with self.repo.transaction():
            current = self.repo.get_state(key)
            if (not current or current.get("used")
                    or current.get("token_hash") != challenge.get("token_hash")):
                return
            failures = int(current.get("verification_failures", 0)) + 1
            updated = {**current, "verification_failures": failures}
            if failures >= limit:
                updated.update(used=True, state="expired", token_hash="")
            self.repo.set_state(key, updated)

    def _expire_imported_challenge(self, name, challenge):
        if type(challenge.get("attempt_limit")) is not int:
            return
        key = "challenge:" + name
        with self.repo.transaction():
            current = self.repo.get_state(key)
            if (current and not current.get("used")
                    and current.get("token_hash") == challenge.get("token_hash")):
                self.repo.set_state(key, {**current, "used": True, "state": "expired",
                                          "token_hash": ""})

    def list_for(self, account_id=None, *, superadmin=False):
        if superadmin: return tuple(self.repo.list_domains())
        if not account_id: return ()
        return tuple(d for d in self.repo.list_domains(account_id) if d.account_id == account_id)

    @_ownership_write
    def associate(self, domain_id, account_id, *, superadmin=False):
        if not superadmin: raise PermissionError("administrator required")
        with self.repo.transaction():
            domain = self.repo.get_domain(domain_id)
            if not domain: raise ValueError("domain not found")
            now = self.clock.now()
            if domain.account_id != account_id:
                history = list((self.repo.get_state("associations:" + domain_id) or {}).get("history", []))
                history.append({"from": domain.account_id, "to": account_id, "at": now.isoformat()})
                self.repo.set_state("associations:" + domain_id, {"history": history})
            kind = "customer_associated" if account_id else "legacy_unclassified"
            updated = replace(domain, account_id=account_id, domain_kind=kind, updated_at=now)
            self.repo.save_domain(updated)
        return updated

    def disassociate(self, domain_id, *, superadmin=False):
        if not superadmin: raise PermissionError("administrator required")
        return self.associate(domain_id, None, superadmin=True)

    @_ownership_write
    def rename(self, domain_id, name, *, superadmin=False):
        if not superadmin: raise PermissionError("administrator required")
        name = canonical_domain(name)
        with self.repo.transaction():
            domain = self.repo.get_domain(domain_id)
            if not domain or domain.archived:
                raise ValueError("domain not found")
            existing = self.repo.find_domain(name)
            if existing and existing.id != domain_id:
                raise DomainConflict("domain already exists")
            if domain.name == name:
                return domain
            now = self.clock.now()
            challenge = self.repo.get_state("challenge:" + domain.name)
            if challenge:
                self.repo.set_state("challenge:" + domain.name,
                                    {"used": True, "token_hash": ""})
            updated = replace(domain, name=name, verified=False, updated_at=now)
            self.repo.save_domain(updated)
        return updated

    @_ownership_write
    def archive(self, domain_id, *, account_id=None, superadmin=False):
        domain = self.repo.get_domain(domain_id)
        if not domain or (not superadmin and domain.account_id != account_id):
            raise PermissionError("domain unavailable")
        with self.repo.transaction():
            self.repo.save_domain(replace(domain, archived=True, updated_at=self.clock.now()))
