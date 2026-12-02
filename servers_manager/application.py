"""Shared application operations for HTTP routes and host action handlers.

This module contains plugin-owned inventory workflows only. Identity, selected
account context, authorization callbacks, Registry and audit adapters remain
host-owned and are supplied at composition time.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields, is_dataclass
import re

from .store import ACCOUNT_EDGE_ACTION_BINDINGS, InventoryValidationError


_LIST_METHODS = {
    "server": "list_servers_for_account", "virtual_machine": "list_instances_for_account",
    "container": "list_instances_for_account", "hosting": "list_hostings_for_account",
    "site": "list_sites_for_account", "directory": "list_directories_for_account",
    "database_service": "list_database_services_for_account", "database": "list_databases_for_account",
}
_ADMIN_LIST_METHODS = {
    "server": "list_servers", "virtual_machine": "list_instances",
    "container": "list_instances", "hosting": "list_hostings", "site": "list_sites",
    "directory": "list_directories", "database_service": "list_database_services",
    "database": "list_databases",
}


class InventoryApplication:
    """Use the same account checks, store operations and after-commit work everywhere."""

    def __init__(self, *, store, resources, account_directory, account_resolver,
                 audit_sink, action_context_provider, failure_reporter=None):
        self.store = store
        self.resources = resources
        self.account_directory = account_directory
        self.account_resolver = account_resolver
        self.audit_sink = audit_sink
        self.action_context_provider = action_context_provider
        self.failure_reporter = failure_reporter

    def _report_failure(self, effect, error):
        if callable(self.failure_reporter):
            try:
                self.failure_reporter(effect, error)
            except Exception:
                pass

    @staticmethod
    def require_superadmin(identity):
        if (identity is None or getattr(identity, "authenticated", False) is not True
                or getattr(identity, "role", None) != "superadmin"):
            raise InventoryValidationError("admin_authorization_denied")

    def action_context(self, *, action_id, principal, client, capability):
        """Require the live host context; this is never reconstructed from arguments."""
        context = self.action_context_provider()
        if (context is None or getattr(context, "plugin_id", None) != "servers-manager"
                or getattr(context, "action_id", None) != action_id
                or getattr(context, "capability", None) != capability
                or getattr(context, "identity", None) != getattr(principal, "identity", None)
                or getattr(context, "client", None) != client
                or getattr(getattr(context, "identity", None), "role", None) != "superadmin"
                or client is None):
            raise InventoryValidationError("authorized_action_context_required")
        service_key = getattr(context, "service_key", None)
        # The Core context already carries the canonical account service
        # association resolved by its host-owned action resolver. Never derive
        # an association ID from a plugin argument or a declarative service key.
        service_id = getattr(context, "service_id", None)
        if not isinstance(service_key, str) or not service_key:
            raise InventoryValidationError("action_service_unavailable")
        try:
            allowed = context.authorize_permission(capability, service_id)
        except Exception:
            allowed = False
        if not isinstance(service_id, str) or not service_id or allowed is not True:
            raise InventoryValidationError("action_authorization_denied")
        return context

    def associate_registry_account_edge(self, *, action_id, principal, client,
                                        resource_id, command_id, binding_digest,
                                        authorized_targets):
        """Apply an additive Registry account edge through the host-only command.

        The Core has already bound the source/destination targets, command ID,
        and authorization claim to the active action context. This method does
        not accept a destination account and never mutates plugin inventory.
        """
        if (not isinstance(action_id, str)
                or not action_id.startswith("servers-manager.")
                or not isinstance(resource_id, str) or not resource_id
                or not isinstance(command_id, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id) is None
                or not isinstance(binding_digest, str)
                or re.fullmatch(r"[a-f0-9]{64}", binding_digest) is None
                or authorized_targets is None):
            raise InventoryValidationError("authorized_resource_edge_context_required")
        action_context = self.action_context(
            action_id=action_id, principal=principal, client=client,
            capability="servers-manager:inventory.associate")
        command = getattr(action_context, "resource_account_edge_command", None)
        apply = getattr(command, "apply", None)
        if not callable(apply):
            raise InventoryValidationError("resource_account_edge_command_unavailable")
        try:
            receipt = apply()
        except Exception:
            # The Core receipt resolver is authoritative after an uncertain
            # result; never fall back to a local mutation or another dispatch.
            raise InventoryValidationError("resource_account_edge_command_uncertain") from None

        receipt_values = self._edge_receipt_values(receipt)
        if (receipt_values.get("command_id") != command_id
                or receipt_values.get("binding_digest") != binding_digest
                or receipt_values.get("action_id") != action_id
                or receipt_values.get("action_version") != "1.0.0"
                or receipt_values.get("status") != "completed"
                or receipt_values.get("resource_id") != resource_id):
            raise InventoryValidationError("resource_account_edge_receipt_mismatch")
        edge_id = receipt_values.get("edge_id")
        edge_revision = receipt_values.get("edge_revision")
        reason_code = receipt_values.get("reason_code")
        replayed = receipt_values.get("replayed")
        if (not isinstance(edge_id, str) or not edge_id or len(edge_id) > 128
                or type(edge_revision) is not int or edge_revision < 1
                or reason_code not in {"attached", "already_associated"}
                or type(replayed) is not bool):
            raise InventoryValidationError("resource_account_edge_receipt_invalid")
        # This projection intentionally omits Core command, binding, actor and
        # policy references. It also omits the transport-specific replay flag:
        # a fresh apply returns false while a later receipt lookup returns true.
        # Core's action receipt resolver projects these stable fields.
        return {"resource_id": resource_id, "edge_id": edge_id,
                "edge_revision": edge_revision, "reason_code": reason_code}

    @staticmethod
    def _edge_receipt_values(receipt):
        if isinstance(receipt, Mapping):
            return dict(receipt)
        params = getattr(type(receipt), "__dataclass_params__", None)
        if (not is_dataclass(receipt) or params is None or params.frozen is not True):
            raise InventoryValidationError("resource_account_edge_receipt_invalid")
        names = {item.name for item in fields(receipt)}
        required = {"command_id", "binding_digest", "action_id", "action_version",
                    "status", "resource_id", "edge_id", "edge_revision",
                    "reason_code", "replayed"}
        if not required.issubset(names):
            raise InventoryValidationError("resource_account_edge_receipt_invalid")
        return {name: getattr(receipt, name) for name in names}

    def validate_accounts(self, account_ids, *, action_context=None):
        accounts = self.store._accounts(account_ids)
        if action_context is not None:
            client = action_context.client
            if (len(accounts) != 1 or accounts[0] != client.access_account_id
                    or not callable(self.account_resolver)):
                raise InventoryValidationError("action_account_context_mismatch")
            resolved = self.account_resolver(accounts[0])
            if resolved != client:
                raise InventoryValidationError("action_account_context_unavailable")
            return accounts

        if accounts:
            if self.account_directory is None or not callable(self.account_resolver):
                raise InventoryValidationError("account_context_unavailable")
            directory = (self.account_directory.for_plugin("servers-manager")
                         if callable(getattr(self.account_directory, "for_plugin", None))
                         else self.account_directory)
            active_ids = {str(item["id"]) for item in directory.list_active()}
            for account_id in accounts:
                if account_id not in active_ids or self.account_resolver(account_id) is None:
                    raise InventoryValidationError("account_unavailable")
        return accounts

    def list_resources(self, kind, *, account_id=None):
        scoped_method = _LIST_METHODS.get(kind)
        if scoped_method is None:
            raise InventoryValidationError("resource_type_invalid")
        if account_id is None:
            # Existing Dashboard callers are already behind the Superadmin
            # route guard and retain their administrative inventory view.
            rows = getattr(self.store, _ADMIN_LIST_METHODS[kind])()
            return ([row for row in rows if row.get("kind") == kind]
                    if kind in {"virtual_machine", "container"} else rows)
        if not isinstance(account_id, str) or not account_id:
            raise InventoryValidationError("account_context_required")
        if kind in {"virtual_machine", "container"}:
            return getattr(self.store, scoped_method)(account_id, kind=kind)
        return getattr(self.store, scoped_method)(account_id)

    def inventory_for_account(self, account_id, *, action_context=None):
        """Return the complete inventory projection only for a revalidated scope."""
        accounts = self.validate_accounts(account_id, action_context=action_context)
        if len(accounts) != 1:
            raise InventoryValidationError("single_account_context_required")
        return {kind: self.list_resources(kind, account_id=accounts[0])
                for kind in _LIST_METHODS}

    @staticmethod
    def _immutable_target(target, expected_slot):
        params = getattr(type(target), "__dataclass_params__", None)
        if not is_dataclass(target) or params is None or params.frozen is not True:
            raise InventoryValidationError("authorized_targets_invalid")
        names = {item.name for item in fields(target)}
        required = {"slot", "kind", "resource_type", "resource_id", "account_id",
                    "service_id", "resource_revision", "service_revision",
                    "edge_id", "edge_revision"}
        if names != required or getattr(target, "slot", None) != expected_slot:
            raise InventoryValidationError("authorized_targets_invalid")
        value = {}
        for name in required:
            item = getattr(target, name, None)
            if name in {"resource_revision", "edge_revision"}:
                if item is not None and type(item) is not int:
                    raise InventoryValidationError("authorized_targets_invalid")
            elif name == "edge_id":
                if item is not None and (not isinstance(item, str) or not item or len(item) > 256):
                    raise InventoryValidationError("authorized_targets_invalid")
            elif not isinstance(item, str) or not item or len(item) > 256:
                raise InventoryValidationError("authorized_targets_invalid")
            value[name] = item
        if (value["resource_revision"] is not None and value["resource_revision"] < 1
                or value["edge_revision"] is None or value["edge_revision"] < 0):
            raise InventoryValidationError("authorized_targets_invalid")
        if (expected_slot == "source"
                and (value["resource_revision"] is None or value["resource_revision"] < 1
                     or value["edge_id"] is None or value["edge_revision"] < 1)):
            raise InventoryValidationError("authorized_targets_invalid")
        return {name: value[name] for name in sorted(required)}

    @classmethod
    def _account_edge_targets_payload(cls, authorized_targets, action_id):
        params = getattr(type(authorized_targets), "__dataclass_params__", None)
        if (not is_dataclass(authorized_targets) or params is None or params.frozen is not True
                or {item.name for item in fields(authorized_targets)} != {"source", "destination"}):
            raise InventoryValidationError("authorized_targets_invalid")
        source = cls._immutable_target(authorized_targets.source, "source")
        destination = cls._immutable_target(authorized_targets.destination, "destination")
        action_binding = ACCOUNT_EDGE_ACTION_BINDINGS.get(action_id)
        if (action_binding is None
                or source["resource_type"] != action_binding["resource_type"]
                or source["kind"] != "resource" or destination["kind"] != "account"
                or destination["resource_type"] != "account"
                or destination["resource_id"] != destination["account_id"]
                or destination["resource_revision"] is not None
                or source["account_id"] == destination["account_id"]):
            raise InventoryValidationError("authorized_targets_invalid")
        return {"source": source, "destination": destination}

    def execute_account_edge_command(self, *, command_id, binding_digest,
                                     targets, action_id, action_version):
        """Persist a Core-minted edge intent; never mutate local inventory.

        The handler is intentionally not registered in the current plugin
        manifest. The host must provide immutable, already-authorized targets.
        This facade records a pending outbox command only; a separate Core
        receipt coordinator is required before any completion or dispatch.
        """
        action_binding = ACCOUNT_EDGE_ACTION_BINDINGS.get(action_id)
        if action_binding is None or action_binding["action_version"] != action_version:
            raise InventoryValidationError("account_edge_action_invalid")
        payload = self._account_edge_targets_payload(targets, action_id)
        receipt = self.store.execute_account_edge_command(
            command_id=command_id, binding_digest=binding_digest,
            action_id=action_id, action_version=action_version, targets=payload)
        if not isinstance(receipt, Mapping):
            raise InventoryValidationError("account_edge_receipt_unavailable")
        status = receipt.get("status")
        expected_keys = {"status", "binding_digest", "result"} if status == "completed" else {
            "status", "binding_digest"}
        if (status not in {"pending", "uncertain", "conflict", "failed", "completed"}
                or set(receipt) != expected_keys or receipt.get("binding_digest") != binding_digest):
            raise InventoryValidationError("account_edge_receipt_invalid")
        return dict(receipt)

    def get_command_receipt(self, command_id, binding_digest, action_id, action_version):
        """Host resolver lookup; command IDs never enter schemas or responses."""
        return self.store.get_account_edge_command_receipt(
            command_id, binding_digest, action_id, action_version)

    def mark_account_edge_command_uncertain(self, *, command_id, binding_digest,
                                            action_id, action_version):
        """Mark only the action/version-bound command uncertain; never redispatch."""
        if (action_id not in ACCOUNT_EDGE_ACTION_BINDINGS
                or ACCOUNT_EDGE_ACTION_BINDINGS[action_id]["action_version"] != action_version):
            raise InventoryValidationError("account_edge_action_invalid")
        return self.store.mark_account_edge_command_uncertain(
            command_id=command_id, binding_digest=binding_digest,
            action_id=action_id, action_version=action_version)

    @staticmethod
    def filter_account(rows, account_id):
        """Apply the same explicit account association filter to web lists."""
        if not isinstance(account_id, str) or not account_id:
            raise InventoryValidationError("account_context_required")
        return [row for row in rows
                if account_id in tuple(str(value) for value in row.get("accounts", ()))]

    def _after_commit_logical(self, kind, ident):
        audit_state = "synced"
        try:
            self.store.flush_audit(self.audit_sink, self.account_resolver)
        except Exception as exc:
            audit_state = "pending"
            self._report_failure("audit", exc)
        registry_state = "pending"
        try:
            if self.resources is None:
                raise RuntimeError("registry_unavailable")
            self.store.sync_logical(kind, ident, self.resources, self.account_resolver)
            row = self.store._logical_get(kind, ident)
            registry_state = (row or {}).get("registry_sync", "uncertain")
        except Exception as exc:
            row = self.store._logical_get(kind, ident)
            registry_state = ((row or {}).get("registry_sync")
                              if row is not None else None) or "uncertain"
            self._report_failure("registry", exc)
        if registry_state not in {"synced", "pending"}:
            registry_state = "uncertain"
        return {"audit": audit_state, "registry": registry_state}

    def _update_logical(self, *, kind, ident, identity, form, account_ids,
                        host_kind=None, host_id=None, hosting_id=None):
        """Shared Dashboard workflow for logical fields and account edges.

        Assistant Actions intentionally do not call this yet: a single selected
        account context cannot authorize the complete before/after account set
        of a shared Registry resource.
        """
        self.require_superadmin(identity)
        current = self.store._logical_get(kind, ident)
        if current is None:
            raise KeyError(ident)
        accounts = self.validate_accounts(account_ids)
        if kind == "hosting":
            self.store.update_hosting(ident, form, host_kind, host_id,
                                      "\n".join(accounts))
        elif kind == "site":
            self.store.update_site(ident, form, hosting_id, "\n".join(accounts))
        else:
            raise InventoryValidationError("resource_type_invalid")
        effects = self._after_commit_logical(kind, ident)
        return {"resource": {"local_id": ident, "resource_type": kind},
                "effects": effects, "operation_state": "completed"}

    def update_hosting(self, *, identity, hosting_id, form, account_ids,
                       host_kind, host_id):
        return self._update_logical(kind="hosting", ident=hosting_id,
            identity=identity, form=form, account_ids=account_ids,
            host_kind=host_kind, host_id=host_id)

    def update_site(self, *, identity, site_id, form, account_ids, hosting_id):
        return self._update_logical(kind="site", ident=site_id,
            identity=identity, form=form, account_ids=account_ids,
            hosting_id=hosting_id)

    def _after_commit_server(self, server_id):
        audit_state = "synced"
        try:
            self.store.flush_audit(self.audit_sink, self.account_resolver)
        except Exception as exc:
            audit_state = "pending"
            self._report_failure("audit", exc)
        registry_state = "pending"
        try:
            if self.resources is None:
                raise RuntimeError("registry_unavailable")
            self.store.sync_server(server_id, self.resources, self.account_resolver)
            row = self._server_row(server_id)
            registry_state = (row or {}).get("registry_sync", "uncertain")
        except Exception as exc:
            row = self._server_row(server_id)
            registry_state = ((row or {}).get("registry_sync")
                              if row is not None else None) or "uncertain"
            self._report_failure("registry", exc)
        if registry_state not in {"synced", "pending"}:
            registry_state = "uncertain"
        return {"audit": audit_state, "registry": registry_state}

    def _server_row(self, server_id):
        return next((row for row in self.store.list_servers()
                     if row.get("id") == server_id), None)

    def create_server(self, *, identity, account_ids, form, principal=None, client=None,
                      idempotency_key=None, action_context=None):
        """Create inventory metadata, persist an optional receipt, then flush effects."""
        self.require_superadmin(identity)
        if action_context is not None:
            accounts = self.validate_accounts(account_ids, action_context=action_context)
        else:
            accounts = self.validate_accounts(account_ids)

        def create_local():
            row = self.store.create(form, "\n".join(accounts))
            return {"local_id": row["id"]}

        replayed = False
        if idempotency_key is not None:
            actor_id = getattr(identity, "subject_id", None)
            if (not isinstance(actor_id, str) or len(accounts) != 1
                    or principal is None or client is None or action_context is None):
                raise InventoryValidationError("idempotent_action_context_invalid")
            result, replayed = self.store.execute_idempotent_action(
                actor_id=actor_id, account_id=accounts[0], action_id="server.create",
                idempotency_key=idempotency_key,
                parameters={"fields": dict(form)}, operation=create_local)
            local_id = result["local_id"]
        else:
            result = create_local()
            local_id = result["local_id"]

        effects = self._after_commit_server(local_id)
        resource = self._server_projection(self._server_row(local_id),
                                           accounts[0] if accounts else None)
        return {"resource": resource, "effects": effects, "replayed": replayed,
                "operation_state": "completed"}

    def _server_projection(self, row, account_id):
        if row is None:
            raise InventoryValidationError("resource_not_available")
        registry_id = None
        if account_id:
            registry_id = self.store.registry_ref_for_local("server", row["id"], account_id)
        return {
            "local_id": row["id"], "resource_type": "server", "name": row["name"],
            "status": row["status"], "environment": row["environment"],
            "category": row.get("server_type", ""),
            "local_outbox_state": row.get("registry_sync", "unknown"),
            **({"registry_resource_id": registry_id} if registry_id else {}),
        }

    def create_database_service(self, *, identity, account_ids, form, host_kind=None,
                                host_id=None, principal=None, client=None,
                                idempotency_key=None, action_context=None):
        """Create inventory metadata for a DB service, never a real SQL service."""
        self.require_superadmin(identity)
        accounts = self.validate_accounts(account_ids, action_context=action_context)

        def create_local():
            row = self.store.create_database_service(
                form, host_kind, host_id, "\n".join(accounts))
            return {"local_id": row["id"]}

        replayed = False
        if idempotency_key is not None:
            actor_id = getattr(identity, "subject_id", None)
            if (not isinstance(actor_id, str) or len(accounts) != 1
                    or principal is None or client is None or action_context is None):
                raise InventoryValidationError("idempotent_action_context_invalid")
            result, replayed = self.store.execute_idempotent_action(
                actor_id=actor_id, account_id=accounts[0],
                action_id="database_service.create", idempotency_key=idempotency_key,
                parameters={"fields": dict(form), "host_kind": host_kind,
                            "host_id": host_id}, operation=create_local)
            local_id = result["local_id"]
        else:
            result = create_local()
            local_id = result["local_id"]

        audit_state = "synced"
        try:
            self.store.flush_audit(self.audit_sink, self.account_resolver)
        except Exception as exc:
            audit_state = "pending"
            self._report_failure("audit", exc)
        registry_state = "pending"
        try:
            if self.resources is None:
                raise RuntimeError("registry_unavailable")
            self.store.sync_database_resource(
                "database_service", local_id, self.resources, self.account_resolver)
            current = self.store.get_database_service(local_id)
            registry_state = (current or {}).get("registry_sync", "uncertain")
        except Exception as exc:
            current = self.store.get_database_service(local_id)
            registry_state = ((current or {}).get("registry_sync")
                              if current is not None else None) or "uncertain"
            self._report_failure("registry", exc)
        if registry_state not in {"synced", "pending"}:
            registry_state = "uncertain"

        current = self.store.get_database_service(local_id)
        if current is None or not accounts:
            raise InventoryValidationError("resource_not_available")
        registry_id = self.store.registry_ref_for_local(
            "database_service", local_id, accounts[0])
        resource = {
            "local_id": local_id, "resource_type": "database_service",
            "name": current["name"], "status": current["status"],
            "environment": current["environment"], "category": current["engine"],
            "local_outbox_state": current.get("registry_sync", "unknown"),
            **({"registry_resource_id": registry_id} if registry_id else {}),
        }
        return {"resource": resource,
                "effects": {"audit": audit_state, "registry": registry_state},
                "replayed": replayed, "operation_state": "completed"}
