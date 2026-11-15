"""Domain inventory and TXT ownership challenge lifecycle."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import hashlib
import secrets
import uuid

from .contracts import Domain
from .dns_resolver import DNSResolutionError
from .security import canonical_domain


class DomainConflict(ValueError): pass
class VerificationError(ValueError): pass


class DomainService:
    def __init__(self, repository, dns, clock, *, token_ttl=timedelta(hours=1)):
        self.repo, self.dns, self.clock, self.token_ttl = repository, dns, clock, token_ttl

    def add_admin(self, name, account_id=None):
        name = canonical_domain(name)
        with self.repo.transaction():
            if self.repo.find_domain(name): raise DomainConflict("domain already exists")
            now = self.clock.now()
            domain = Domain(str(uuid.uuid4()), name, account_id, False, False, now, now)
            self.repo.save_domain(domain)
        return domain

    def begin_verification(self, name, account_id):
        if not account_id: raise VerificationError("account context required")
        name = canonical_domain(name)
        token = secrets.token_urlsafe(32)
        challenge = {"token_hash": hashlib.sha256(token.encode()).hexdigest(),
                     "account_id": account_id,
                     "expires_at": (self.clock.now() + self.token_ttl).isoformat(),
                     "used": False}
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

    def confirm_verification(self, name, account_id):
        name = canonical_domain(name)
        challenge = self.repo.get_state("challenge:" + name)
        if not challenge or challenge.get("used") or challenge.get("account_id") != account_id:
            raise VerificationError("challenge unavailable")
        if self.clock.now().isoformat() >= str(challenge.get("expires_at")):
            raise VerificationError("challenge expired")
        # Compare hashes of complete TXT values; malformed TXT entries are ignored.
        try:
            records = self.dns.txt_records("_47flare-verification." + name)
        except DNSResolutionError as exc:
            raise VerificationError("DNS proof is not currently resolvable") from exc
        matched = False
        for record in records:
            prefix = "47flare-verification="
            if isinstance(record, str) and record.startswith(prefix):
                got = hashlib.sha256(record[len(prefix):].encode()).hexdigest()
                matched = secrets.compare_digest(got, str(challenge["token_hash"]))
                if matched: break
        if not matched: raise VerificationError("DNS proof not found")
        with self.repo.transaction():
            # Re-check association inside the commit boundary to prevent a
            # competing transfer/verification racing the DNS lookup.
            domain = self.repo.find_domain(name)
            if domain and domain.account_id not in (None, account_id):
                raise DomainConflict("domain conflict requires administrator transfer")
            now = self.clock.now()
            if domain is None:
                domain = Domain(str(uuid.uuid4()), name, account_id, False, True, now, now)
            else:
                domain = replace(domain, account_id=account_id, verified=True, updated_at=now)
            self.repo.save_domain(domain)
            self.repo.set_state("challenge:" + name, {**challenge, "used": True, "token_hash": ""})
        return domain

    def list_for(self, account_id=None, *, superadmin=False):
        if superadmin: return tuple(self.repo.list_domains())
        if not account_id: return ()
        return tuple(d for d in self.repo.list_domains(account_id) if d.account_id == account_id)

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
            updated = replace(domain, account_id=account_id, updated_at=now)
            self.repo.save_domain(updated)
        return updated

    def disassociate(self, domain_id, *, superadmin=False):
        if not superadmin: raise PermissionError("administrator required")
        return self.associate(domain_id, None, superadmin=True)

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

    def archive(self, domain_id, *, account_id=None, superadmin=False):
        domain = self.repo.get_domain(domain_id)
        if not domain or (not superadmin and domain.account_id != account_id):
            raise PermissionError("domain unavailable")
        with self.repo.transaction():
            self.repo.save_domain(replace(domain, archived=True, updated_at=self.clock.now()))
