"""Application service for the SFTP Manager; side effects go through host ports."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import ipaddress
import re
import uuid

from .contracts import AgentResult, SftpAccess, SftpHosting
from .keys import validate_ed25519_public_key


_REGISTRY_LOOKUP_UNAVAILABLE = object()


class SftpManagerUnavailable(RuntimeError):
    def __init__(self, message, *, code="none"):
        super().__init__(message)
        self.code = code


class SftpHostingUnavailable(RuntimeError):
    def __init__(self, message, *, code="sftp_hosting_unavailable"):
        super().__init__(message)
        self.code = code


class SftpOperationUncertain(RuntimeError):
    """Remote outcome needs reconciliation; the caller must not repeat blindly."""


class SftpManager:
    REQUIRED_CAPABILITIES = frozenset({"sftp", "public_key_auth", "restricted_account"})

    RESOURCE_TYPE = "sftp_access"

    def __init__(self, repository, agent, clock, resources=None,
                 service_id_resolver=None):
        self.repository, self.agent, self.clock = repository, agent, clock
        self.resources = resources
        self.service_id_resolver = service_id_resolver
        self.audit = None

    def list_accesses(self, hosting: SftpHosting, principal_id=None):
        if not isinstance(hosting, SftpHosting) or not hosting.hosting_id or not hosting.client_id:
            raise SftpHostingUnavailable("Hosting is unavailable.")
        accesses = tuple(self.repository.list_accesses(hosting.client_id,
            hosting.hosting_id, limit=100, principal_id=principal_id))
        if self.resources is not None:
            accesses = tuple(self._ensure_hosting_relation(hosting, access)
                if access.status == "active" and access.registry_resource_id
                and not access.registry_relation_id else access
                for access in accesses)
        return accesses

    def create_access(self, hosting: SftpHosting, label: str, public_key: str,
                      idempotency_key: str, *, principal_id="",
                      max_active_accesses=None, diagnostic=None,
                      before_effect=None) -> SftpAccess:
        def report(stage, error):
            if callable(diagnostic) and not isinstance(error, ValueError):
                try:
                    diagnostic(stage, error)
                except Exception:
                    pass

        try:
            self._require_hosting(hosting)
        except Exception as exc:
            report("hosting_validation", exc)
            raise
        try:
            self._verify_agent(hosting, "create_access")
        except Exception as exc:
            report("agent_capabilities", exc)
            raise
        try:
            service_id = self._service_id(hosting, "sftp-manager:create")
        except Exception as exc:
            report("service_binding", exc)
            raise
        try:
            label = self._validate_label(label)
            if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                                idempotency_key or ""):
                raise ValueError("A valid unique operation ID is required.")
            normalized, fingerprint = validate_ed25519_public_key(public_key)
        except Exception as exc:
            report("input_validation", exc)
            raise
        try:
            pending = self._find_pending_create(
                hosting.client_id, hosting.hosting_id, principal_id, label, normalized)
        except Exception as exc:
            report("pending_recovery_lookup", exc)
            raise
        if pending is not None:
            # Resume only the same owner's exact pending request. The agent sees
            # the original operation ID and can safely deduplicate a lost reply.
            record = pending
            idempotency_key = pending.operation_id
        else:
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
                principal_id=principal_id,
                operation_id=idempotency_key,
            )
        try:
            record = self.repository.begin_create(record, idempotency_key,
                max_active_accesses=max_active_accesses)
        except Exception as exc:
            report("repository_reserve", exc)
            raise
        if record.status == "active":
            if self.resources is not None and not record.registry_resource_id:
                self._authorize_before_effect(before_effect, "registry_publish")
                return self._publish_access(hosting, record, service_id)
            return record
        try:
            self._audit("sftp_access_create_requested", hosting, record,
                        {"fingerprint": fingerprint, "operation_id": idempotency_key})
        except Exception as exc:
            report("audit_create_requested", exc)
            raise
        self._authorize_before_effect(before_effect, "agent_create")
        try:
            result = self.agent.create_access(
                hosting.server_id, hosting.administrative_ref,
                record.access_id, idempotency_key, normalized,
            )
        except Exception as exc:
            # The mTLS agent keeps an operation ledger. A read-only query under
            # the same live Core lease can recover a lost HTTP acknowledgement
            # without issuing the external mutation a second time.
            recovered = None
            query = getattr(self.agent, "get_operation", None)
            if callable(query):
                try:
                    self._authorize_before_effect(before_effect,
                                                  "agent_create_receipt_query")
                    recovered = query(hosting.server_id, idempotency_key,
                                      "create", record.access_id)
                except Exception:
                    recovered = None
            if self._applied(recovered, idempotency_key) and recovered.username:
                result = recovered
            else:
                self._mark_unknown(record.access_id, idempotency_key, "create")
                report("agent_create", exc)
                self._audit("sftp_create_outcome_unknown", hosting, record,
                            {"operation_id": idempotency_key})
                raise SftpOperationUncertain(
                    "Creation outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key) or not result.username:
            self._mark_unknown(record.access_id, idempotency_key, "create")
            report("agent_result", SftpOperationUncertain("agent_result_not_applied"))
            self._audit("sftp_create_outcome_unknown", hosting, record,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm creation; reconcile before retrying.")
        try:
            active = self.repository.finish_create(record.access_id, result)
        except Exception as exc:
            self._mark_unknown(record.access_id, idempotency_key, "create")
            report("repository_complete", exc)
            raise
        try:
            self._authorize_before_effect(before_effect, "registry_publish")
            active = self._publish_access(hosting, active, service_id)
        except Exception as exc:
            self._mark_unknown(record.access_id, idempotency_key, "create")
            report("registry_publish", exc)
            if isinstance(exc, SftpOperationUncertain):
                raise
            raise SftpOperationUncertain(
                "Agent creation applied; Registry publication needs reconciliation.") from exc
        try:
            self._audit("sftp_access_created", hosting, active,
                        {"fingerprint": fingerprint, "operation_id": idempotency_key})
        except Exception as exc:
            report("audit_create_completed", exc)
            raise
        return active

    def _find_pending_create(self, client_id, hosting_id, principal_id, label,
                             public_key):
        # The host-owned repository port predates this optimized lookup. Keep
        # compatibility with its published list_accesses contract; never query
        # Core storage directly or widen the account/hosting/principal scope.
        finder = getattr(self.repository, "find_pending_create", None)
        if callable(finder):
            return finder(client_id, hosting_id, principal_id, label, public_key)
        accesses = self.repository.list_accesses(
            client_id, hosting_id, limit=100, principal_id=principal_id)
        matches = tuple(access for access in accesses
            if isinstance(access, SftpAccess)
            and access.status == "pending"
            and access.client_id == client_id
            and access.hosting_id == hosting_id
            and access.principal_id == principal_id
            and access.label == label
            and access.public_key == public_key)
        if len(matches) > 1:
            raise RuntimeError("More than one matching pending SFTP creation exists.")
        return matches[0] if matches else None

    def revoke_access(self, hosting: SftpHosting, access: SftpAccess,
                      idempotency_key: str, *, before_effect=None) -> SftpAccess:
        self._require_access(hosting, access)
        self._require_operation_id(idempotency_key)
        if access.status == "revoked":
            self._authorize_before_effect(before_effect, "registry_revoke_cleanup")
            self._unlink_access(access)
            self._invalidate_access(access)
            return access
        self._verify_agent(hosting, "revoke_access")
        pending = self.repository.begin_revoke(access.access_id, idempotency_key)
        if pending.status == "revoked":
            return pending
        self._audit("sftp_access_revoke_requested", hosting, pending,
                    {"operation_id": idempotency_key})
        self._authorize_before_effect(before_effect, "agent_revoke")
        try:
            result = self.agent.revoke_access(hosting.server_id, access.access_id,
                                              idempotency_key)
        except Exception as exc:
            self._mark_unknown(access.access_id, idempotency_key, "revoke")
            self._audit("sftp_revoke_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("Revocation outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key):
            self._mark_unknown(access.access_id, idempotency_key, "revoke")
            self._audit("sftp_revoke_outcome_unknown", hosting, pending,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm revocation; reconcile before retrying.")
        revoked = self.repository.finish_revoke(access.access_id, result)
        # The remote revocation is authoritative. Persist it before registry
        # cleanup so a transient Registry outage cannot leave a live-looking
        # access locally; retries can safely finish these idempotent cleanups.
        try:
            self._authorize_before_effect(before_effect, "registry_revoke_cleanup")
            self._unlink_access(access)
            self._invalidate_access(access)
        except Exception as exc:
            self._mark_unknown(access.access_id, idempotency_key, "revoke")
            if isinstance(exc, SftpOperationUncertain):
                raise
            raise SftpOperationUncertain(
                "Agent revocation applied; Registry cleanup needs reconciliation.") from exc
        self._audit("sftp_access_revoked", hosting, revoked,
                    {"operation_id": idempotency_key})
        return revoked

    def replace_key(self, hosting: SftpHosting, access: SftpAccess,
                    public_key: str, idempotency_key: str, *, before_effect=None) -> SftpAccess:
        self._require_access(hosting, access)
        self._require_operation_id(idempotency_key)
        if access.status not in {"active", "replacing", "unknown"}:
            raise SftpHostingUnavailable("Only an active access can have its key replaced.")
        self._verify_agent(hosting, "replace_key")
        normalized, fingerprint = validate_ed25519_public_key(public_key)
        pending = self.repository.begin_replace(access.access_id, normalized, fingerprint, idempotency_key)
        if pending.status == "active" and pending.fingerprint == fingerprint:
            self._authorize_before_effect(before_effect, "registry_key_publish")
            return self._update_published_access(hosting, pending)
        self._audit("sftp_access_key_replace_requested", hosting, pending,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        self._authorize_before_effect(before_effect, "agent_replace")
        try:
            result = self.agent.replace_key(hosting.server_id, access.access_id,
                                            idempotency_key, normalized)
        except Exception as exc:
            self._mark_unknown(access.access_id, idempotency_key, "replace")
            self._audit("sftp_key_replace_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("Replacement outcome is unknown; reconcile before retrying.") from exc
        if not self._applied(result, idempotency_key):
            self._mark_unknown(access.access_id, idempotency_key, "replace")
            self._audit("sftp_key_replace_outcome_unknown", hosting, access,
                        {"operation_id": idempotency_key})
            raise SftpOperationUncertain("The agent did not confirm replacement; reconcile before retrying.")
        updated = self.repository.finish_replace(access.access_id, normalized,
                                                 fingerprint, result)
        try:
            self._authorize_before_effect(before_effect, "registry_key_publish")
            updated = self._update_published_access(hosting, updated)
        except Exception as exc:
            self._mark_unknown(access.access_id, idempotency_key, "replace")
            if isinstance(exc, SftpOperationUncertain):
                raise
            raise SftpOperationUncertain(
                "Agent key replacement applied; Registry update needs reconciliation.") from exc
        self._audit("sftp_access_key_replaced", hosting, updated,
                    {"fingerprint": fingerprint, "operation_id": idempotency_key})
        return updated

    def _publish_access(self, hosting, access, service_id=None):
        if self.resources is None:
            return access
        try:
            resource = self.resources.register(
                hosting.client_id, service_id, self.RESOURCE_TYPE,
                access.access_id, self._resource_metadata(hosting, access))
            resource_id, revision = self._resource_identity(resource)
            return self._attach_resource(hosting, access, resource_id, revision)
        except Exception as exc:
            self._audit("sftp_resource_registry_publish_failed", hosting, access,
                        {"operation_id": access.operation_id})
            raise SftpOperationUncertain(
                "Access is active; resource publication needs reconciliation.") from exc

    def _update_published_access(self, hosting, access):
        if self.resources is None:
            return access
        if not access.registry_resource_id:
            return self._publish_access(hosting, access,
                self._service_id(hosting, "sftp-manager:replace-key"))
        try:
            resource = self.resources.update(
                access.registry_resource_id,
                expected_revision=access.registry_revision,
                metadata=self._resource_metadata(hosting, access))
            resource_id, revision = self._resource_identity(resource,
                fallback_id=access.registry_resource_id,
                fallback_revision=access.registry_revision + 1)
            return self._attach_resource(hosting, access, resource_id, revision)
        except Exception as exc:
            try:
                current = self.resources.register(
                    hosting.client_id,
                    self._service_id(hosting, "sftp-manager:replace-key"),
                    self.RESOURCE_TYPE,
                    access.access_id, self._resource_metadata(hosting, access))
                resource_id, revision = self._resource_identity(current,
                    fallback_id=access.registry_resource_id)
                return self._attach_resource(hosting, access, resource_id, revision)
            except Exception:
                pass
            self._audit("sftp_resource_registry_update_failed", hosting, access,
                        {"operation_id": access.operation_id})
            raise SftpOperationUncertain(
                "Access is active; resource publication needs reconciliation.") from exc

    def _attach_resource(self, hosting, access, resource_id, revision):
        if access.registry_resource_id != resource_id and access.registry_relation_id:
            self._unlink_access(access)
        access = self.repository.set_registry_reference(access.access_id,
                                                        resource_id, revision)
        if not access.registry_relation_id:
            relation = self.resources.relate(resource_id,
                "sftp-manager.access.on_hosting", hosting.hosting_id)
            relation_id = getattr(relation, "id", None)
            if not isinstance(relation_id, str) or not relation_id:
                raise ValueError("Resource Registry returned an invalid relation reference.")
            access = self.repository.set_registry_relation(access.access_id,
                                                           relation_id)
        return access

    def _ensure_hosting_relation(self, hosting, access):
        try:
            relation = self.resources.relate(access.registry_resource_id,
                "sftp-manager.access.on_hosting", hosting.hosting_id)
            relation_id = getattr(relation, "id", None)
            if not isinstance(relation_id, str) or not relation_id:
                raise ValueError("Resource Registry returned an invalid relation reference.")
            return self.repository.set_registry_relation(access.access_id, relation_id)
        except Exception as exc:
            self._audit("sftp_resource_registry_relation_reconcile_failed",
                        hosting, access, {"operation_id": access.operation_id})
            raise SftpOperationUncertain(
                "Access is active; hosting relation needs reconciliation.") from exc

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

    def _unlink_access(self, access):
        if (self.resources is None or not access.registry_relation_id
                or not callable(getattr(self.resources, "unrelate", None))):
            return
        try:
            self.resources.unrelate(access.registry_relation_id)
        except Exception as exc:
            if (type(exc).__name__ == "ResourceRegistryDenied"
                    and str(exc) == "relation_not_owned"):
                return
            raise SftpOperationUncertain(
                "Access is revoked; resource relation removal needs reconciliation.") from exc

    def _service_id(self, hosting, permission):
        if self.resources is None:
            return None
        if not callable(self.service_id_resolver):
            raise SftpHostingUnavailable("SFTP service association is unavailable.")
        service_id = self.service_id_resolver(hosting.client_id, permission)
        if not isinstance(service_id, str) or not service_id:
            raise SftpHostingUnavailable("SFTP service is not active for this account.")
        return service_id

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
            if event.endswith("_requested"):
                result, severity = "pending", "info"
            elif "outcome_unknown" in event:
                result, severity = "uncertain", "warning"
            elif event.endswith("_created"):
                result, severity = "created", "info"
            elif event.endswith("_revoked"):
                result, severity = "revoked", "info"
            elif event.endswith("_replaced"):
                result, severity = "updated", "info"
            elif event.endswith("_failed"):
                result, severity = "failed", "error"
            else:
                result, severity = "recorded", "info"
            operation = ("sftp.create" if "create" in event else
                         "sftp.revoke" if "revoke" in event else
                         "sftp.replace_key" if "replace" in event else
                         "sftp.registry" if "registry" in event else "sftp.manage")
            metadata = {
                "resource_type": "sftp_access",
                "resource_hash": hashlib.sha256(
                    access.access_id.encode("utf-8", "replace")).hexdigest()[:24],
                "operation": operation,
                "service": "sftp-manager.access",
                "state": access.status,
            }
            category = "registry" if "registry" in event else "operations"
            event_code = event[5:] if event.startswith("sftp_") else event
            self.audit.emit(event_code, {
                "category": category,
                "result": result,
                "severity": severity,
                "metadata": metadata,
            })

    def _require_hosting(self, hosting):
        if not isinstance(hosting, SftpHosting) or hosting.state != "ACTIVE":
            raise SftpHostingUnavailable("Hosting is not available for SFTP management.")
        if hosting.management_state != "ready" or not self.REQUIRED_CAPABILITIES.issubset(hosting.capabilities):
            raise SftpHostingUnavailable("SFTP management is unavailable for this server.")
        if (not self._valid_endpoint(hosting.endpoint)
                or type(hosting.port) is not int or not 1 <= hosting.port <= 65535):
            raise SftpHostingUnavailable("SFTP endpoint is not configured correctly.")
        if not isinstance(hosting.host_key_fingerprint, str) or not re.fullmatch(
                r"SHA256:[A-Za-z0-9+/]{43}", hosting.host_key_fingerprint):
            raise SftpHostingUnavailable("SSH server host key is not pinned in the authorized inventory.")
        if not isinstance(hosting.administrative_ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", hosting.administrative_ref):
            raise SftpHostingUnavailable("Administrative hosting reference is not valid.")
        if not isinstance(hosting.server_id, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", hosting.server_id):
            raise SftpHostingUnavailable("Server agent reference is not valid.")
        if hosting.server_resource_id is not None and not re.fullmatch(
                r"[A-Za-z0-9_-]{1,128}", hosting.server_resource_id):
            raise SftpHostingUnavailable("Server inventory reference is not valid.")

    def _require_access(self, hosting, access):
        self._require_hosting(hosting)
        if (not isinstance(access, SftpAccess) or access.hosting_id != hosting.hosting_id
                or access.client_id != hosting.client_id):
            raise SftpHostingUnavailable("Access does not belong to this hosting.")

    def _verify_agent(self, hosting, operation):
        try:
            capabilities = self.agent.capabilities(hosting.server_id)
        except Exception as exc:
            raise SftpHostingUnavailable(
                "SFTP agent capabilities could not be confirmed.",
                code="agent_capabilities_unavailable") from exc
        required = {"public_key_auth_only": True, "restricted_sftp": True,
                    "internal_sftp": True, "chroot": True, "force_command": True,
                    "shell": False, "password_auth": False,
                    "port_forwarding": False}
        if not isinstance(capabilities, Mapping):
            raise SftpHostingUnavailable("SFTP agent capabilities response is invalid.",
                                         code="agent_capabilities_invalid")
        if any(capabilities.get(key) is not value for key, value in required.items()):
            raise SftpHostingUnavailable("Server does not confirm the required SFTP-only policy.",
                                         code="agent_policy_not_ready")
        operations = capabilities.get("operations")
        if (not isinstance(operations, (tuple, list, set, frozenset))
                or operation not in operations):
            raise SftpHostingUnavailable("Server does not expose the required SFTP operation.",
                                         code="agent_operation_unsupported")

    @staticmethod
    def _valid_endpoint(value):
        if not isinstance(value, str) or len(value) > 253 or any(c in value for c in "/@?#"):
            return False
        try:
            ipaddress.ip_address(value.strip("[]"))
            return True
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

    @staticmethod
    def _authorize_before_effect(callback, stage):
        if callback is not None and (not callable(callback)
                or callback(stage) is not True):
            raise SftpHostingUnavailable(
                "Core authorization changed before the SFTP operation.",
                code="permission_denied")

    def _mark_unknown(self, access_id, operation_id, action):
        marker = getattr(self.repository, "mark_operation_unknown", None)
        if callable(marker):
            try:
                marker(access_id, operation_id, action)
            except Exception:
                # The durable intent remains pending; caller receives an
                # uncertain result and must keep the same operation ID.
                pass
