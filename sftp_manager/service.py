"""Application service for the SFTP Manager; side effects go through host ports."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import ipaddress
import re
import uuid

from .contracts import AgentResult, SftpAccess, SftpHosting
from .keys import validate_ed25519_public_key


class SftpManagerUnavailable(RuntimeError):
    pass


class SftpHostingUnavailable(RuntimeError):
    pass


class SftpOperationUncertain(RuntimeError):
    """Remote outcome needs reconciliation; the caller must not repeat blindly."""


class SftpManager:
    REQUIRED_CAPABILITIES = frozenset({"sftp", "public_key_auth", "restricted_account"})

    def __init__(self, repository, agent, clock):
        self.repository, self.agent, self.clock = repository, agent, clock
        self.audit = None

    def list_accesses(self, hosting: SftpHosting):
        if not isinstance(hosting, SftpHosting) or not hosting.hosting_id or not hosting.client_id:
            raise SftpHostingUnavailable("Hosting is unavailable.")
        return tuple(self.repository.list_accesses(hosting.client_id, hosting.hosting_id, limit=100))

    def create_access(self, hosting: SftpHosting, label: str, public_key: str,
                      idempotency_key: str) -> SftpAccess:
        self._require_hosting(hosting)
        self._verify_agent(hosting, "create_access")
        label = self._validate_label(label)
        if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                            idempotency_key or ""):
            raise ValueError("A valid unique operation ID is required.")
        normalized, fingerprint = validate_ed25519_public_key(public_key)
        record = SftpAccess(
            access_id=uuid.uuid4().hex,
            client_id=hosting.client_id,
            hosting_id=hosting.hosting_id,
            label=label,
            username="",
            public_key=normalized,
            fingerprint=fingerprint,
            status="pending",
            created_at=self.clock.now().isoformat(),
            operation_id=idempotency_key,
        )
        record = self.repository.begin_create(record, idempotency_key)
        if record.status == "active":
            return record
        self._audit("sftp_access_create_requested", hosting, record,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        try:
            result = self.agent.create_access(
                hosting.server_id, hosting.administrative_ref,
                idempotency_key, normalized,
            )
        except Exception as exc:
            self._audit("sftp_create_outcome_unknown", hosting, record,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("Creation outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key) or not result.username:
            self._audit("sftp_create_outcome_unknown", hosting, record,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm creation; reconcile before retrying.")
        active = self.repository.finish_create(record.access_id, result)
        self._audit("sftp_access_created", hosting, active,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        return active

    def revoke_access(self, hosting: SftpHosting, access: SftpAccess,
                      idempotency_key: str) -> SftpAccess:
        self._require_access(hosting, access)
        self._require_operation_id(idempotency_key)
        if access.status == "revoked":
            return access
        self._verify_agent(hosting, "revoke_access")
        pending = self.repository.begin_revoke(access.access_id, idempotency_key)
        if pending.status == "revoked":
            return pending
        self._audit("sftp_access_revoke_requested", hosting, pending,
                    {"operation_id": idempotency_key})
        try:
            result = self.agent.revoke_access(hosting.server_id, access.access_id,
                                              idempotency_key)
        except Exception as exc:
            self._audit("sftp_revoke_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("Revocation outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key):
            self._audit("sftp_revoke_outcome_unknown", hosting, pending,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm revocation; reconcile before retrying.")
        revoked = self.repository.finish_revoke(access.access_id, result)
        self._audit("sftp_access_revoked", hosting, revoked,
                    {"operation_id": idempotency_key})
        return revoked

    def replace_key(self, hosting: SftpHosting, access: SftpAccess,
                    public_key: str, idempotency_key: str) -> SftpAccess:
        self._require_access(hosting, access)
        self._require_operation_id(idempotency_key)
        if access.status != "active":
            raise SftpHostingUnavailable("Only an active access can have its key replaced.")
        self._verify_agent(hosting, "replace_key")
        normalized, fingerprint = validate_ed25519_public_key(public_key)
        pending = self.repository.begin_replace(access.access_id, normalized, fingerprint, idempotency_key)
        if pending.status == "active" and pending.fingerprint == fingerprint:
            return pending
        self._audit("sftp_access_key_replace_requested", hosting, pending,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        try:
            result = self.agent.replace_key(hosting.server_id, access.access_id,
                                            idempotency_key, normalized)
        except Exception as exc:
            self._audit("sftp_key_replace_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("Replacement outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key):
            self._audit("sftp_key_replace_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm replacement; reconcile before retrying.")
        updated = self.repository.finish_replace(access.access_id, normalized,
                                                 fingerprint, result)
        self._audit("sftp_access_key_replaced", hosting, updated,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        return updated

    def _audit(self, event, hosting, access, fields):
        if self.audit is not None:
            safe = {"client_id": hosting.client_id, "hosting_id": hosting.hosting_id,
                    "server_id": hosting.server_id, "access_id": access.access_id,
                    **fields}
            self.audit.emit(event, safe)

    def _require_hosting(self, hosting):
        if not isinstance(hosting, SftpHosting) or hosting.state != "ACTIVE":
            raise SftpHostingUnavailable("Hosting is not available for SFTP management.")
        if hosting.management_state != "ready" or not self.REQUIRED_CAPABILITIES.issubset(hosting.capabilities):
            raise SftpHostingUnavailable("SFTP management is unavailable for this server.")
        if not self._valid_endpoint(hosting.endpoint) or not isinstance(hosting.port, int) or not 1 <= hosting.port <= 65535:
            raise SftpHostingUnavailable("SFTP endpoint is not configured correctly.")
        if not isinstance(hosting.host_key_fingerprint, str) or not re.fullmatch(
                r"SHA256:[A-Za-z0-9+/]{43}", hosting.host_key_fingerprint):
            raise SftpHostingUnavailable("SSH server host key is not pinned in the authorized inventory.")
        if not isinstance(hosting.administrative_ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", hosting.administrative_ref):
            raise SftpHostingUnavailable("Administrative hosting reference is not valid.")

    def _require_access(self, hosting, access):
        self._require_hosting(hosting)
        if (not isinstance(access, SftpAccess) or access.hosting_id != hosting.hosting_id
                or access.client_id != hosting.client_id):
            raise SftpHostingUnavailable("Access does not belong to this hosting.")

    def _verify_agent(self, hosting, operation):
        try:
            capabilities = self.agent.capabilities(hosting.server_id)
        except Exception as exc:
            raise SftpHostingUnavailable("SFTP agent capabilities could not be confirmed.") from exc
        required = {"public_key_auth_only": True, "restricted_sftp": True,
                    "internal_sftp": True, "chroot": True, "force_command": True,
                    "shell": False, "password_auth": False,
                    "port_forwarding": False}
        if (not isinstance(capabilities, Mapping)
                or any(capabilities.get(key) is not value for key, value in required.items())
                or not isinstance(capabilities.get("operations"), (tuple, list, set, frozenset))
                or operation not in capabilities["operations"]):
            raise SftpHostingUnavailable("Server does not confirm the required SFTP-only policy.")

    @staticmethod
    def _valid_endpoint(value):
        if not isinstance(value, str) or len(value) > 253 or any(c in value for c in "/@?#"):
            return False
        try:
            return ipaddress.ip_address(value.strip("[]")).is_global
        except ValueError:
            labels = value.rstrip(".").lower().split(".")
            return (len(labels) >= 2 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                               for label in labels))

    @staticmethod
    def _validate_label(value):
        if not isinstance(value, str):
            raise ValueError("Description is required.")
        value = " ".join(value.split())
        if not value or len(value) > 80 or any(ord(char) < 32 for char in value):
            raise ValueError("Description must contain between 1 and 80 printable characters.")
        return value

    @staticmethod
    def _require_operation_id(value):
        if not isinstance(value, str) or not re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", value):
            raise ValueError("A valid unique operation ID is required.")

    @staticmethod
    def _applied(result, operation_id):
        return (isinstance(result, AgentResult) and result.operation_id == operation_id
                and result.status == "applied"
                and (result.username is None or bool(
                    re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", result.username))))
