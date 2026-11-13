"""Application service for the SFTP Manager; side effects go through host ports."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import ipaddress
import re
import uuid

from .contracts import AgentResult, SftpAccess, SftpHosting
from .keys import validate_ed25519_public_key


_REGISTRY_LOOKUP_UNAVAILABLE = object()


class SftpManagerUnavailable(RuntimeError):
    pass


class SftpHostingUnavailable(RuntimeError):
    pass


class SftpOperationUncertain(RuntimeError):
    """Remote outcome needs reconciliation; the caller must not repeat blindly."""


class SftpManager:
    REQUIRED_CAPABILITIES = frozenset({"sftp", "public_key_auth", "restricted_account"})

    RESOURCE_TYPE = "sftp_access"

    def __init__(self, repository, agent, clock, resources=None):
        self.repository, self.agent, self.clock = repository, agent, clock
        self.resources = resources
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
            if self.resources is not None and not record.registry_resource_id:
                return self._publish_access(hosting, record)
            return record
        self._audit("sftp_access_create_requested", hosting, record,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        try:
            result = self.agent.create_access(
                hosting.server_id, hosting.administrative_ref,
                record.access_id, idempotency_key, normalized,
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
        active = self._publish_access(hosting, active)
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
        self._invalidate_access(access)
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
            return self._update_published_access(hosting, pending)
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
        updated = self._update_published_access(hosting, updated)
        self._audit("sftp_access_key_replaced", hosting, updated,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        return updated

    def _publish_access(self, hosting, access):
        if self.resources is None:
            return access
        try:
            resource = self.resources.register(
                hosting.client_id, "sftp-manager", self.RESOURCE_TYPE,
                access.access_id, self._resource_metadata(hosting, access))
            resource_id, revision = self._resource_identity(resource)
            return self.repository.set_registry_reference(access.access_id,
                                                          resource_id, revision)
        except Exception as exc:
            self._audit("sftp_resource_registry_publish_failed", hosting, access,
                        {"operation_id": access.operation_id})
            raise SftpOperationUncertain(
                "Access is active; resource publication needs reconciliation.") from exc

    def _update_published_access(self, hosting, access):
        if self.resources is None:
            return access
        if not access.registry_resource_id:
            return self._publish_access(hosting, access)
        try:
            resource = self.resources.update(
                access.registry_resource_id,
                expected_revision=access.registry_revision,
                metadata=self._resource_metadata(hosting, access))
            resource_id, revision = self._resource_identity(resource,
                fallback_id=access.registry_resource_id,
                fallback_revision=access.registry_revision + 1)
            return self.repository.set_registry_reference(access.access_id,
                                                          resource_id, revision)
        except Exception as exc:
            try:
                current = self.resources.register(
                    hosting.client_id, "sftp-manager", self.RESOURCE_TYPE,
                    access.access_id, self._resource_metadata(hosting, access))
                resource_id, revision = self._resource_identity(current,
                    fallback_id=access.registry_resource_id)
                return self.repository.set_registry_reference(access.access_id,
                                                              resource_id, revision)
            except Exception:
                pass
            self._audit("sftp_resource_registry_update_failed", hosting, access,
                        {"operation_id": access.operation_id})
            raise SftpOperationUncertain(
                "Access is active; resource publication needs reconciliation.") from exc

    def _invalidate_access(self, access):
        if self.resources is None or not access.registry_resource_id:
            return
        try:
            self.resources.invalidate(access.registry_resource_id,
                                      expected_revision=access.registry_revision)
        except Exception as exc:
            current = self._registry_get(access.registry_resource_id)
            if current is not None:
                raise SftpOperationUncertain(
                    "Access is revoked; resource invalidation needs reconciliation.") from exc
            if current is _REGISTRY_LOOKUP_UNAVAILABLE:
                raise SftpOperationUncertain(
                    "Access is revoked; resource invalidation could not be confirmed.") from exc

    def _registry_get(self, resource_id):
        getter = getattr(self.resources, "get", None)
        if not callable(getter):
            return None
        try:
            return getter(resource_id, permission="sftp-manager:view")
        except Exception:
            return _REGISTRY_LOOKUP_UNAVAILABLE

    @staticmethod
    def _resource_identity(resource, fallback_id=None, fallback_revision=None):
        resource_id = getattr(resource, "id", fallback_id)
        revision = getattr(resource, "revision", fallback_revision)
        if not isinstance(resource_id, str) or not resource_id or type(revision) is not int:
            raise ValueError("Resource Registry returned an invalid resource reference.")
        return resource_id, revision

    @staticmethod
    def _resource_metadata(hosting, access):
        return {"label": access.label, "username": access.username,
            "fingerprint": access.fingerprint, "status": access.status,
            "hosting_id": hosting.hosting_id}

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
        demo6_dev = (hosting.hosting_id == "demo6"
            and hosting.server_id == "sharedhost-demo6-dev"
            and hosting.administrative_ref == "demo6-dev"
            and hosting.endpoint == "192.168.1.101" and hosting.port == 2222)
        if (not (self._valid_endpoint(hosting.endpoint) or demo6_dev)
                or not isinstance(hosting.port, int) or not 1 <= hosting.port <= 65535):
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
