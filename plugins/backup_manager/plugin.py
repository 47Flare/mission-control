"""Autonomous Backup Manager SDK plugin (Core Contract v1 / API 1.1.0)."""
from __future__ import annotations

from datetime import datetime, timezone
from importlib.resources import files
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tempfile
import threading
import time
import zipfile

from flask import Blueprint, abort, current_app, jsonify, redirect, render_template, request, send_file

from .artifact_store import ArtifactStoreError, PrivateArtifactStore
from .transport import BackupExecutorClient, ExecutorTransportError

_ID = re.compile(r"[A-Za-z0-9_-]{1,96}\Z")
_ARTIFACT_ID = re.compile(r"[A-Za-z0-9_-]{32,64}\Z")
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_TTL = 24 * 60 * 60
_MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
_MAX_REGISTRY_RESOURCES = 2048
_SERVER_HOSTING_RELATION = "servers-manager.server.hosts_hosting"
_HOSTING_SITE_RELATION = "servers-manager.hosting.contains_site"
_SITE_DATABASE_RELATION = "servers-manager.site.uses_database"
_MAX_BUNDLE_SITES = 50


def _identity_scope(context):
    """Account and actor are derived only from the current Core request."""
    services = context.services
    try:
        identity = services.identity.current_identity()
        client = services.client_context()
        if (identity is None or identity.authenticated is not True or identity.role != "client"
                or not isinstance(identity.subject_id, str) or not identity.subject_id
                or client is None or not isinstance(client.owner_account_id, str)
                or not isinstance(client.access_account_id, str)
                or type(client.delegated) is not bool):
            return None
        return identity, client
    except Exception:
        return None


def _metadata(resource):
    value = getattr(resource, "metadata", None)
    return value if isinstance(value, dict) or hasattr(value, "get") else {}


class BackupManagerPlugin:
    """Builds and serves account-bound backups using its private executor."""
    def __init__(self, *, store=None, executor_factory=BackupExecutorClient, now=None):
        self._store = store
        self._executor_factory = executor_factory
        self._now = now or (lambda: int(time.time()))
        self._slots = threading.BoundedSemaphore(2)
        self._context = None
        self._settings = None
        self._executor_map = {}
        self._assistant_action_contracts = {}
        self._config = {"artifact_ttl_seconds": 3600,
                        "max_archive_bytes": 1024 * 1024 * 1024,
                        "max_account_bytes": 2 * 1024 * 1024 * 1024,
                        "max_service_bytes": 2 * 1024 * 1024 * 1024,
                        "max_global_bytes": 8 * 1024 * 1024 * 1024,
                        "max_artifacts": 8}
        self._audit = None

    def register(self, context):
        self._context = context
        self._settings = context.settings
        self._audit = context.services.audit
        self._config = self._read_config(context)
        self._slots = threading.BoundedSemaphore(self._config["max_concurrent_jobs"])
        self._store = self._store or PrivateArtifactStore()
        self._executor_map = self._read_executor_map(context)
        if not callable(getattr(context.services.identity, "current_identity", None)):
            raise RuntimeError("backup_core_identity_unavailable")
        add_permission = getattr(context, "add_permission", None)
        if not callable(add_permission):
            raise RuntimeError("backup_create_permission_registration_unavailable")
        add_permission("backup:create")
        bp = Blueprint("backup_manager", __name__, template_folder="templates",
                       root_path=str(files(__package__)))

        @bp.get("/dashboard/client/backups")
        def client_home():
            scope = _identity_scope(context)
            if scope is None:
                self._audit_refusal("backup.list_denied", "authentication_required", "backup:list")
                return self._user_error(403,
                    "Inicia sessão numa conta de cliente autorizada para consultar os backups.",
                    "Sign in with an authorized client account to view backups.")
            try:
                sites = self._eligible_sites(context)
                # Expire and revoke Core Registry resources before the store
                # removes the corresponding protected files.
                self._cleanup_task(measure_pending=False)
                history = []
                for record in self._store.list_metadata(account_id=scope[1].access_account_id):
                    try:
                        summary = self._authorized_archive_summary(
                            context, record, scope[1].access_account_id)
                        history.append({
                            "label": summary["label"],
                            "site_labels": summary["site_labels"],
                            "backup_type": summary["type"],
                            "state": summary["state"],
                            "site_count": summary["site_count"],
                            "database_count": summary["database_count"],
                            "size_bytes": summary["size_bytes"],
                            "created_at": summary["created_at"],
                            "expires_at": summary["expires_at"],
                            "download_url": f"/dashboard/client/backups/download/{record['id']}",
                        })
                    except Exception as exc:
                        # A removed grant/resource hides the artifact; download rechecks again.
                        self._audit_refusal("backup.history_entry_denied",
                                            self._reason_for_exception(exc), "backup:list",
                                            resource_type="archive", resource_id=record.get("id"))
                        continue
                return render_template("backup_manager/client.html", sites=sites,
                                       unavailable=False, expires_minutes=self._config["artifact_ttl_seconds"] // 60,
                                       all_executor_ready=bool(sites) and all(item["executor_ready"] for item in sites),
                                       history=history)
            except Exception as exc:
                reason_code = self._reason_for_exception(exc)
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, (PermissionError, LookupError)) or (
                        isinstance(exc, HTTPException) and exc.code in (403, 404)):
                    self._audit_refusal("backup.list_denied", reason_code, "backup:list")
                else:
                    self._audit_event("backup.list_failed", result="failed", severity="error",
                                      reason_code=reason_code, operation="backup:list")
                current_app.logger.warning("backup_site_listing_failed reason=%s", reason_code)
                return self._user_error(503,
                    "Não foi possível carregar os sites e backups agora. Tenta novamente dentro de momentos.",
                    "Sites and backups could not be loaded right now. Please try again shortly.")

        @bp.post("/dashboard/client/backups/<site_id>")
        def request_backup(site_id):
            scope = _identity_scope(context)
            if scope is None:
                self._audit_refusal("backup.request_denied", "authentication_required", "backup:create",
                                    resource_type="site", resource_id=site_id)
                return self._user_error(403,
                    "A sessão ou a conta atual não tem autorização para pedir este backup.",
                    "The current session or account is not authorized to request this backup.")
            if not _ID.fullmatch(site_id):
                self._audit_refusal("backup.request_denied", "resource_not_found", "backup:create",
                                    resource_type="site", resource_id=site_id)
                abort(404)
            if not self._slots.acquire(blocking=False):
                self._audit_event("backup.request_throttled", result="blocked", severity="warning",
                                  operation="backup:create", resource_type="site",
                                  resource_id=site_id)
                return self._user_error(429,
                    "Já há backups a ser preparados. Aguarda que terminem e tenta novamente.",
                    "Other backups are being prepared. Wait for them to finish and try again.")
            try:
                record = self._create_single_archive(context, site_id, scope)
                artifact_id, expires = record["id"], record["expires_at"]
                if request.accept_mimetypes.accept_html and not request.is_json:
                    return redirect(f"/dashboard/client/backups/download/{artifact_id}", code=303)
                return jsonify({"id": artifact_id,
                    "download": f"/dashboard/client/backups/download/{artifact_id}",
                    "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat()}), 201
            except Exception as exc:
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, (PermissionError, LookupError)) or (
                        isinstance(exc, HTTPException) and exc.code in (403, 404)):
                    self._audit_refusal("backup.request_denied", self._reason_for_exception(exc),
                                        "backup:create", resource_type="site", resource_id=site_id)
                else:
                    self._audit_event("backup.failed", result="failed", severity="error",
                                      reason_code=self._reason_for_exception(exc),
                                      operation="backup:create", resource_type="site",
                                      resource_id=site_id)
                if isinstance(exc, HTTPException):
                    if exc.code == 403:
                        return self._user_error(403,
                            "A conta atual não está autorizada para gerar este backup.",
                            "The current account is not authorized to generate this backup.")
                    if exc.code == 503:
                        return self._user_error(503,
                            "O executor de backup não está disponível agora. Tenta novamente dentro de momentos.",
                            "The backup executor is unavailable right now. Please try again shortly.")
                    raise
                if isinstance(exc, (PermissionError, LookupError)):
                    return self._user_error(404,
                        "O site não está disponível para backup nesta conta ou a autorização foi retirada.",
                        "This site is unavailable for backup in this account, or its authorization was removed.")
                if isinstance(exc, ArtifactStoreError) and "quota" in str(exc):
                    return self._user_error(429, "A quota de backups foi atingida. Aguarda a expiração ou contacta o suporte.",
                                            "Backup quota reached. Wait for an existing archive to expire or contact support.")
                if isinstance(exc, ArtifactStoreError) and "size_limit" in str(exc):
                    return self._user_error(413, "Este backup excede o limite contratado.",
                                            "This backup exceeds the contracted size limit.")
                if isinstance(exc, (ArtifactStoreError, ExecutorTransportError, ValueError)):
                    abort(503)
                abort(503)
            finally:
                self._slots.release()

        @bp.post("/dashboard/client/backups/all")
        def request_all_backups():
            scope = _identity_scope(context)
            if scope is None:
                self._audit_refusal("backup.bundle_request_denied", "authentication_required",
                                    "backup:create")
                return self._user_error(403,
                    "A sessão ou a conta atual não tem autorização para pedir backups.",
                    "The current session or account is not authorized to request backups.")
            if not self._slots.acquire(blocking=False):
                self._audit_event("backup.request_throttled", result="blocked", severity="warning",
                                  operation="backup:create", resource_type="site")
                return self._user_error(429,
                    "Já há backups a ser preparados. Aguarda que terminem e tenta novamente.",
                    "Other backups are being prepared. Wait for them to finish and try again.")
            site_ids = []
            try:
                record = self._create_bundle_archive(context, scope)
                site_ids = [item["site_id"] for item in json.loads(record["bundle_json"])]
                artifact_id = record["id"]
                return redirect(f"/dashboard/client/backups/download/{artifact_id}", code=303)
            except Exception as exc:
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, (PermissionError, LookupError)) or (
                        isinstance(exc, HTTPException) and exc.code in (403, 404)):
                    self._audit_refusal("backup.bundle_request_denied", self._reason_for_exception(exc),
                                        "backup:create")
                else:
                    self._audit_event("backup.bundle_failed", result="failed", severity="error",
                                      reason_code=self._reason_for_exception(exc),
                                      operation="backup:create", resource_type="site",
                                      count=len(site_ids))
                if isinstance(exc, HTTPException):
                    if exc.code == 400:
                        return self._user_error(400,
                            "Não há sites autorizados para incluir no backup completo.",
                            "There are no authorized sites to include in the complete backup.")
                    if exc.code == 403:
                        return self._user_error(403,
                            "A conta atual não está autorizada para incluir todos estes sites.",
                            "The current account is not authorized to include all these sites.")
                    if exc.code in (413, 503):
                        return self._user_error(exc.code,
                            "O backup completo excede um limite disponível ou o executor não está pronto.",
                            "The complete backup exceeds an available limit or the executor is not ready.")
                    raise
                if isinstance(exc, (PermissionError, LookupError)):
                    return self._user_error(404,
                        "Um ou mais sites já não estão disponíveis para esta conta. Nenhum ZIP foi publicado.",
                        "One or more sites are no longer available to this account. No ZIP was published.")
                if isinstance(exc, ArtifactStoreError) and "quota" in str(exc):
                    return self._user_error(429, "A quota de backups foi atingida. Aguarda a expiração ou contacta o suporte.",
                                            "Backup quota reached. Wait for an existing archive to expire or contact support.")
                if isinstance(exc, ArtifactStoreError) and "size_limit" in str(exc):
                    return self._user_error(413, "O backup completo excede o limite contratado.",
                                            "The complete backup exceeds the contracted size limit.")
                abort(503)
            finally:
                self._slots.release()

        @bp.get("/dashboard/client/backups/download/<artifact_id>")
        def download(artifact_id):
            scope = _identity_scope(context)
            if scope is None:
                self._audit_refusal("backup.download_denied", "authentication_required",
                                    "backup:download", resource_type="archive",
                                    resource_id=artifact_id)
                return self._user_error(403,
                    "A sessão ou a conta atual não está autorizada a descarregar este backup.",
                    "The current session or account is not authorized to download this backup.")
            if not _ARTIFACT_ID.fullmatch(artifact_id):
                self._audit_refusal("backup.download_denied", "resource_not_found",
                                    "backup:download", resource_type="archive",
                                    resource_id=artifact_id)
                return self._user_error(404,
                    "Este backup não está disponível para esta conta.",
                    "This backup is unavailable to this account.")
            stream = None
            prior_state = None
            try:
                self._cleanup_task(measure_pending=False)
                lookup = getattr(self._store, "lookup_state", None)
                prior_state = lookup(artifact_id, account_id=scope[1].access_account_id) if callable(lookup) else None
                metadata = self._store.metadata(artifact_id, account_id=scope[1].access_account_id)
                if metadata is None:
                    abort(404)
                if metadata.get("bundle_json"):
                    bundle = json.loads(metadata["bundle_json"])
                    if not isinstance(bundle, list) or not bundle or len(bundle) > _MAX_BUNDLE_SITES:
                        abort(404)
                    seen = set()
                    for record in bundle:
                        if (not isinstance(record, dict) or record.get("site_id") in seen
                                or not isinstance(record.get("database_ids"), list)):
                            abort(404)
                        seen.add(record["site_id"])
                        site, _dbs, _server = self._resolve_site(
                            context, record["site_id"],
                            expected_database_ids=set(record["database_ids"]),
                            expected_server_id=record["server_id"])
                        if site.service_id != record["service_id"]:
                            abort(404)
                    if len({r["service_id"] for r in bundle}) != 1 or bundle[0]["service_id"] != metadata["service_id"]:
                        abort(404)
                    sites_for_audit = [r["site_id"] for r in bundle]
                else:
                    site, _databases, _server = self._resolve_site(
                        context, metadata["site_id"],
                        expected_database_ids=set(json.loads(metadata["database_ids"])))
                    if site.service_id != metadata["service_id"]:
                        abort(404)
                    sites_for_audit = [site.id]
                stream = self._store.open_read(artifact_id, account_id=scope[1].access_account_id)
                if stream is None:
                    abort(404)
                self._audit_event("backup.downloaded", result="success", operation="backup:download",
                                  resource_type="archive", resource_id=artifact_id,
                                  count=len(sites_for_audit))
            except Exception as exc:
                if stream is not None:
                    stream.close()
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, (PermissionError, LookupError)) or (
                        isinstance(exc, HTTPException) and exc.code in (403, 404)):
                    event = "backup.download_expired" if prior_state == "expired" else "backup.download_denied"
                    self._audit_refusal(event, self._reason_for_exception(exc), "backup:download",
                                        resource_type="archive", resource_id=artifact_id)
                    if prior_state == "expired":
                        return self._user_error(410,
                            "Este backup expirou e já não pode ser descarregado.",
                            "This backup has expired and is no longer available for download.")
                    return self._user_error(404,
                        "Este backup não está disponível para esta conta. Pode ter expirado, sido revogado ou a autorização ter sido retirada.",
                        "This backup is unavailable to this account. It may have expired, been revoked, or its authorization may have been removed.")
                else:
                    self._audit_event("backup.download_failed", result="failed", severity="error",
                                      reason_code=self._reason_for_exception(exc),
                                      operation="backup:download", resource_type="archive",
                                      resource_id=artifact_id)
                    return self._user_error(503,
                        "Não foi possível disponibilizar este backup agora. Tenta novamente dentro de momentos.",
                        "This backup could not be made available right now. Please try again shortly.")
            response = send_file(stream, mimetype="application/zip", as_attachment=True,
                                 download_name=(f"backup-completo-{datetime.fromtimestamp(metadata['created_at'], timezone.utc):%Y-%m-%d}.zip"
                                                if metadata.get("bundle_json") else "47flare-backup.zip"), max_age=0,
                                 conditional=False)
            response.call_on_close(stream.close)
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Content-Length"] = str(metadata["size_bytes"])
            return response

        @bp.post("/dashboard/admin/backups/artifacts/<artifact_id>/revoke")
        def revoke(artifact_id):
            identity = self._require_admin(context, "backup:manage")
            if not _ARTIFACT_ID.fullmatch(artifact_id):
                abort(404)
            self._cleanup_task(measure_pending=False)
            metadata = self._store.metadata_for_admin(artifact_id)
            if metadata is None:
                self._audit_refusal("backup.revoke_denied", "resource_not_found", "backup:revoke",
                                    permission="backup:manage", resource_type="archive",
                                    resource_id=artifact_id)
                abort(404)
            self._revoke_storage_resource(metadata)
            if not self._store.revoke(artifact_id, actor_id=identity.subject_id,
                                      reason="admin_revocation"):
                self._audit_refusal("backup.revoke_denied", "resource_not_found", "backup:revoke",
                                    permission="backup:manage", resource_type="archive",
                                    resource_id=artifact_id)
                abort(404)
            self._audit_event("backup.revoked", category="administration", result="revoked",
                              operation="backup:revoke", resource_type="archive",
                              resource_id=artifact_id)
            return ("", 204)

        self._register_assistant_actions(context)

        context.add_blueprint(bp, policies={
            "client_home": {"GET": "backup:view"},
            "request_backup": {"POST": "backup:view"},
            "request_all_backups": {"POST": "backup:view"},
            "download": {"GET": "backup:view"},
            "revoke": {"POST": "backup:manage"},
        })
        context.add_menu_item({"key": "backup.client",
            "label": {"pt": "Backups", "en": "Backups"},
            "endpoint": "backup_manager.client_home", "permission": "backup:view",
            "roles": ["client"]})
        task = getattr(context, "register_periodic_task", None)
        if callable(task):
            task("backup.cleanup", self._cleanup_task)

    def _register_assistant_actions(self, context):
        register = getattr(context, "register_assistant_action", None)
        if not callable(register):
            return
        self._load_assistant_action_contracts()

        def bind(method):
            # The Core opts handlers into the leased action-context API by
            # inspecting this explicit parameter; do not hide it in **kwargs.
            def handler(*, assistant_action_context=None, **call):
                return method(context,
                              assistant_action_context=assistant_action_context,
                              **call)
            return handler

        handlers = {
            "sites.list": bind(self._action_list_sites),
            "archives.list": bind(self._action_list_archives),
            "archives.create": bind(self._action_create_site),
        }
        for action_id, handler in handlers.items():
            if action_id == "archives.create":
                try:
                    signature = inspect.signature(register)
                    supports_receipts = (
                        "receipt_resolver" in signature.parameters
                        or any(parameter.kind == inspect.Parameter.VAR_KEYWORD
                               for parameter in signature.parameters.values()))
                except (TypeError, ValueError):
                    supports_receipts = False
                if supports_receipts:
                    register(action_id, handler,
                             receipt_resolver=self._resolve_assistant_action_receipt)
                else:
                    # Older SDK loaders can still register the experimental
                    # handler, but cannot reconcile an uncertain durable write.
                    register(action_id, handler)
                continue
            register(action_id, handler)

    def _load_assistant_action_contracts(self):
        if self._assistant_action_contracts:
            return
        try:
            raw = json.loads(files(__package__).joinpath("manifest.json").read_text(
                encoding="utf-8"))
            actions = raw["assistant_actions"]
            contracts = {}
            for action in actions:
                action_id = "backup-manager." + action["id"]
                contracts[action_id] = {
                    "version": action["version"],
                    "capability": action["capability"],
                    "scope": action["scope"],
                    "resource_type": action.get("resource_type"),
                    "service": action.get("service"),
                }
            if set(contracts) != {
                    "backup-manager.sites.list", "backup-manager.archives.list",
                    "backup-manager.archives.create"}:
                raise ValueError
        except Exception:
            raise RuntimeError("backup_assistant_action_contract_unavailable") from None
        self._assistant_action_contracts = contracts

    def _require_current_action_context(self, action_context, *, action_id,
                                        permission, client, resource_id=None,
                                        resource_type=None):
        require_current = getattr(action_context, "require_current", None)
        if not callable(require_current):
            raise PermissionError("assistant_action_context_unavailable")
        try:
            if require_current() is not True:
                raise PermissionError("assistant_action_context_unavailable")
            self._load_assistant_action_contracts()
            expected = self._assistant_action_contracts[action_id]
            valid = (
                action_context.plugin_id == "backup-manager"
                and action_context.action_id == action_id
                and action_context.action_version == expected["version"]
                and action_context.capability == expected["capability"] == permission
                and action_context.scope == expected["scope"]
                and action_context.service_key == expected["service"]
                and action_context.client == client
                and action_context.resource_type == resource_type
                and action_context.resource_id == resource_id)
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("assistant_action_context_unavailable") from None
        if not valid:
            raise PermissionError("backup_action_context_mismatch")
        return require_current

    def _resolve_assistant_action_receipt(self, *, command_id, binding_digest):
        resolver = getattr(self._store, "assistant_action_receipt", None)
        if not callable(resolver):
            raise RuntimeError("backup_action_receipt_unavailable")
        return resolver(command_id=command_id, binding_digest=binding_digest)

    @staticmethod
    def _action_parameters(parameters, resource_id, *, expected_keys, resource_required=False):
        if (not isinstance(parameters, dict) or set(parameters) != set(expected_keys)
                or (resource_required and not resource_id)
                or (not resource_required and resource_id is not None)):
            raise ValueError("backup_action_arguments_invalid")

    def _action_scope(self, context, principal, *, client=None, resource_id=None,
                      resource_type=None, required_service_key=None,
                      required_action_id=None, required_permission=None,
                      assistant_action_context=None):
        candidate_client = client
        scope = _identity_scope(context)
        if scope is None:
            raise PermissionError("authentication_required")
        identity, client = scope
        supplied_identity = getattr(principal, "identity", None)
        supplied_client = getattr(principal, "client", None)
        oauth_scopes = getattr(principal, "oauth_scopes", None)
        if oauth_scopes is not None:
            # OAuth identity is deliberately not bound to one account. Core
            # supplies the currently selected account separately after checking
            # it against the live family's consented account set.
            principal_accounts = getattr(principal, "account_ids", ())
            if (not isinstance(principal_accounts, (tuple, list))
                    or client.access_account_id not in principal_accounts
                    or supplied_client not in (None, candidate_client)
                    or getattr(supplied_identity, "account_id", None)
                        not in (None, *principal_accounts)):
                raise PermissionError("backup_action_context_changed")
        elif candidate_client is not None and supplied_client != candidate_client:
            raise PermissionError("backup_action_context_changed")
        if (supplied_identity is None
                or (oauth_scopes is None and supplied_client is None)
                or getattr(supplied_identity, "authenticated", False) is not True
                or getattr(supplied_identity, "subject_id", None) != identity.subject_id
                or (oauth_scopes is None
                    and getattr(supplied_identity, "account_id", None) != identity.account_id)
                or getattr(supplied_identity, "role", None) != "client"
                or (supplied_client is not None and (
                    getattr(supplied_client, "access_account_id", None) != client.access_account_id
                    or getattr(supplied_client, "owner_account_id", None) != client.owner_account_id
                    or getattr(supplied_client, "delegated", None) != client.delegated))):
            raise PermissionError("backup_action_context_changed")
        self._authorize(context, identity, client, "backup:view", resource_id, resource_type)
        if required_permission is not None and required_permission != "backup:view":
            self._authorize(context, identity, client, required_permission,
                            resource_id, resource_type)
        if required_action_id is not None:
            if (required_permission is None
                    or required_service_key != self._assistant_action_contracts.get(
                        required_action_id, {}).get("service")):
                raise PermissionError("backup_action_context_mismatch")
            self._require_current_action_context(
                assistant_action_context, action_id=required_action_id,
                permission=required_permission, client=client,
                resource_id=resource_id, resource_type=resource_type)
        elif assistant_action_context is not None:
            raise PermissionError("backup_action_context_mismatch")
        if _identity_scope(context) != scope:
            raise PermissionError("backup_action_context_changed")
        return scope

    def _action_list_sites(self, context, *, parameters, principal, resource_id,
                           idempotency_key, assistant_action_context=None,
                           client=None, correlation_id=None):
        del idempotency_key, correlation_id
        self._action_parameters(parameters, resource_id, expected_keys={"limit", "offset"})
        try:
            scope = self._action_scope(
                context, principal, client=client,
                required_action_id="backup-manager.sites.list",
                required_permission="backup:view",
                assistant_action_context=assistant_action_context)
            limit = parameters["limit"]
            offset = parameters["offset"]
            if (type(limit) is not int or not 1 <= limit <= 100
                    or type(offset) is not int or not 0 <= offset < _MAX_REGISTRY_RESOURCES):
                raise ValueError("backup_action_limit_invalid")
            rows = self._eligible_sites(context)[offset:offset + limit]
            self._require_current_action_context(
                assistant_action_context, action_id="backup-manager.sites.list",
                permission="backup:view", client=scope[1])
            return {"sites": [{"id": row["id"],
                                "label": self._safe_label(row["domain"], row["id"]),
                                "database_count": row["database_count"],
                                "backup_ready": row["executor_ready"]}
                               for row in rows]}
        except Exception as exc:
            self._audit_action_failure("backup.list_failed", "backup:list", exc)
            raise

    def _action_list_archives(self, context, *, parameters, principal, resource_id,
                              idempotency_key, assistant_action_context=None,
                              client=None, correlation_id=None):
        del idempotency_key, correlation_id
        self._action_parameters(parameters, resource_id, expected_keys={"limit"})
        try:
            scope = self._action_scope(
                context, principal, client=client,
                required_action_id="backup-manager.archives.list",
                required_permission="backup:view",
                assistant_action_context=assistant_action_context)
            limit = parameters["limit"]
            if type(limit) is not int or not 1 <= limit <= 32:
                raise ValueError("backup_action_limit_invalid")
            archives = []
            for record in self._store.list_metadata(account_id=scope[1].access_account_id,
                                                    limit=limit, cleanup=False):
                try:
                    summary = self._authorized_archive_summary(
                        context, record, scope[1].access_account_id,
                        record_measurement=False)
                    summary["created_at"] = summary["created_at"].isoformat()
                    summary["expires_at"] = summary["expires_at"].isoformat()
                    archives.append(summary)
                except Exception as exc:
                    self._audit_refusal("backup.history_entry_denied",
                                        self._reason_for_exception(exc), "backup:list",
                                        resource_type="archive", resource_id=record.get("id"))
            self._require_current_action_context(
                assistant_action_context, action_id="backup-manager.archives.list",
                permission="backup:view", client=scope[1])
            return {"archives": archives}
        except Exception as exc:
            self._audit_action_failure("backup.list_failed", "backup:list", exc)
            raise

    def _action_create_site(self, context, *, parameters, principal, resource_id,
                            idempotency_key, client=None, correlation_id=None,
                            command_id=None, binding_digest=None,
                            assistant_action_context=None):
        del correlation_id
        self._action_parameters(parameters, resource_id,
                                expected_keys={"archive_contents"}, resource_required=True)
        if (not isinstance(idempotency_key, str)
                or not 16 <= len(idempotency_key) <= 128
                or not re.fullmatch(r"[A-Za-z0-9_-]+", idempotency_key)):
            raise ValueError("backup_action_idempotency_invalid")
        if parameters["archive_contents"] != "site_files_and_associated_sql":
            raise ValueError("backup_action_contents_invalid")
        if ((command_id is None) != (binding_digest is None)
                or (command_id is not None and (
                    not isinstance(command_id, str) or not 1 <= len(command_id) <= 256
                    or not isinstance(binding_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", binding_digest)))):
            raise ValueError("backup_action_receipt_binding_invalid")
        acquired = False
        try:
            scope = self._action_scope(context, principal, client=client,
                                       resource_id=resource_id,
                                       resource_type="site",
                                       required_service_key="backup-manager.archives",
                                       required_action_id="backup-manager.archives.create",
                                       required_permission="backup:create",
                                       assistant_action_context=assistant_action_context)
            if not isinstance(resource_id, str) or not _ID.fullmatch(resource_id):
                raise LookupError("site_not_found")
            acquired = self._slots.acquire(blocking=False)
            if not acquired:
                self._audit_event("backup.request_throttled", result="blocked", severity="warning",
                                  operation="backup:create", resource_type="site",
                                  resource_id=resource_id)
                raise ArtifactStoreError("artifact_concurrency_limit")
            record = self._create_single_archive(context, resource_id, scope,
                                                 idempotency_key=idempotency_key,
                                                 command_id=command_id,
                                                 binding_digest=binding_digest,
                                                 assistant_action_context=assistant_action_context)
            return self._action_archive_result(record, backup_type="individual")
        except Exception as exc:
            self._audit_action_failure("backup.failed", "backup:create", exc,
                                       resource_type="site", resource_id=resource_id)
            raise
        finally:
            if acquired:
                self._slots.release()

    def _create_single_archive(self, context, site_id, scope, *, idempotency_key=None,
                               command_id=None, binding_digest=None,
                               assistant_action_context=None):
        chunks = None
        try:
            self._cleanup_task(measure_pending=False)
            site, databases, server = self._resolve_site(context, site_id)
            if not databases or len(databases) > 32:
                abort(403)
            executor_config = self._executor_map.get(server.id)
            if executor_config is None:
                abort(503)
            database_ids = [record.id for record in databases]
            chunks = self._executor_factory(executor_config).stream_backup(site.id, database_ids)
            expires = self._now() + self._config["artifact_ttl_seconds"]
            self._audit_event("backup.requested", result="accepted", operation="backup:create",
                              resource_type="site", resource_id=site.id)

            def before_publish():
                if assistant_action_context is not None:
                    self._require_current_action_context(
                        assistant_action_context,
                        action_id="backup-manager.archives.create",
                        permission="backup:create", client=scope[1],
                        resource_id=site_id, resource_type="site")
                self._resolve_site(context, site_id, expected_database_ids=set(database_ids),
                                   expected_server_id=server.id)
                if _identity_scope(context) != scope:
                    raise PermissionError("backup_scope_changed")

            artifact_id = self._store.create(
                account_id=scope[1].access_account_id, service_id=site.service_id,
                site_id=site.id, database_ids=database_ids, expires_at=expires,
                chunks=chunks, max_archive_bytes=self._config["max_archive_bytes"],
                max_account_bytes=self._config["max_account_bytes"],
                max_service_bytes=self._config["max_service_bytes"],
                max_global_bytes=self._config["max_global_bytes"],
                max_artifacts=self._config["max_artifacts"], before_publish=before_publish,
                idempotency_key=idempotency_key,
                idempotency_binding=({
                    "action": "backup-manager.archives.create",
                    "actor_id": scope[0].subject_id,
                    "account_id": scope[1].access_account_id,
                    "service_id": site.service_id,
                    "site_id": site.id,
                    "database_ids": sorted(database_ids),
                } if idempotency_key is not None else None),
                action_command_id=command_id,
                action_binding_digest=binding_digest,
                receipt_result_factory=(
                    (lambda fields: self._action_archive_result(
                        fields, backup_type="individual"))
                    if command_id is not None else None))
            # A replay can reuse an existing ready artefact. Re-check the live Registry
            # graph after either path so the replay never revives stale authorization.
            self._resolve_site(context, site_id, expected_database_ids=set(database_ids),
                               expected_server_id=server.id)
            if assistant_action_context is not None:
                self._require_current_action_context(
                    assistant_action_context,
                    action_id="backup-manager.archives.create",
                    permission="backup:create", client=scope[1],
                    resource_id=site_id, resource_type="site")
            if _identity_scope(context) != scope:
                raise PermissionError("backup_scope_changed")
            record = self._store.metadata(artifact_id, account_id=scope[1].access_account_id)
            self._record_storage_measurement(context, record, scope[1].access_account_id)
            self._audit_event("backup.created", result="created", operation="backup:create",
                              resource_type="archive", resource_id=artifact_id,
                              count=len(database_ids))
            return record
        finally:
            close_chunks = getattr(chunks, "close", None)
            if callable(close_chunks):
                close_chunks()

    def _create_bundle_archive(self, context, scope):
        chunks = None
        try:
            self._cleanup_task(measure_pending=False)
            listed = self._eligible_sites(context)
            site_ids = sorted({item["id"] for item in listed})
            if not site_ids or len(site_ids) > _MAX_BUNDLE_SITES:
                abort(400 if not site_ids else 413)
            bundle = []
            for site_id in site_ids:
                site, databases, server = self._resolve_site(context, site_id)
                if not databases or len(databases) > 32:
                    abort(403)
                if self._executor_map.get(server.id) is None:
                    abort(503)
                bundle.append({"site_id": site.id, "service_id": site.service_id,
                               "server_id": server.id,
                               "database_ids": [item.id for item in databases],
                               "domain": self._safe_label(_metadata(site).get("name"), site.id),
                               "database_names": [self._safe_label(_metadata(db).get("name"), db.id)
                                                  for db in databases]})
            if len({item["service_id"] for item in bundle}) != 1:
                abort(403)
            self._make_bundle_names_unique(bundle)
            service_id = bundle[0]["service_id"]
            chunks = self._bundle_chunks(bundle)
            expires = self._now() + self._config["artifact_ttl_seconds"]
            self._audit_event("backup.bundle_requested", result="accepted",
                              operation="backup:create", resource_type="site",
                              count=len(bundle))

            def before_publish():
                if _identity_scope(context) != scope:
                    raise PermissionError("backup_scope_changed")
                for item in bundle:
                    site, _dbs, server = self._resolve_site(
                        context, item["site_id"],
                        expected_database_ids=set(item["database_ids"]),
                        expected_server_id=item["server_id"])
                    if site.service_id != item["service_id"]:
                        raise LookupError("backup_service_changed")

            artifact_id = self._store.create(
                account_id=scope[1].access_account_id, service_id=service_id,
                site_id="bundle", database_ids=[db for item in bundle for db in item["database_ids"]],
                expires_at=expires, chunks=chunks,
                max_archive_bytes=self._config["max_archive_bytes"],
                max_account_bytes=self._config["max_account_bytes"],
                max_service_bytes=self._config["max_service_bytes"],
                max_global_bytes=self._config["max_global_bytes"],
                max_artifacts=self._config["max_artifacts"], before_publish=before_publish,
                bundle=bundle, expected_layout=self._bundle_layout(bundle))
            record = self._store.metadata(artifact_id, account_id=scope[1].access_account_id)
            self._record_storage_measurement(context, record, scope[1].access_account_id)
            self._audit_event("backup.bundle_created", result="created",
                              operation="backup:create", resource_type="archive",
                              resource_id=artifact_id, count=len(bundle))
            return record
        finally:
            close_chunks = getattr(chunks, "close", None)
            if callable(close_chunks):
                close_chunks()

    def _authorized_archive_summary(self, context, record, account_id, *,
                                    record_measurement=True):
        bundle_json = record.get("bundle_json")
        if bundle_json:
            bundle = json.loads(bundle_json)
            if not isinstance(bundle, list) or not bundle or len(bundle) > _MAX_BUNDLE_SITES:
                raise LookupError("archive_association_invalid")
            labels = []
            for item in bundle:
                if not isinstance(item, dict) or not isinstance(item.get("database_ids"), list):
                    raise LookupError("archive_association_invalid")
                site, _dbs, _server = self._resolve_site(
                    context, item["site_id"],
                    expected_database_ids=set(item["database_ids"]),
                    expected_server_id=item["server_id"])
                if site.service_id != item["service_id"]:
                    raise LookupError("archive_service_changed")
                labels.append(item["domain"])
            site_label = f"{len(labels)} sites"
            backup_type = "bundle"
            site_count = len(labels)
            site_labels = labels
            database_count = sum(len(item["database_ids"]) for item in bundle)
        else:
            site, databases, _server = self._resolve_site(
                context, record["site_id"],
                expected_database_ids=set(json.loads(record["database_ids"])))
            if site.service_id != record["service_id"]:
                raise LookupError("archive_service_changed")
            site_label = self._safe_label(_metadata(site).get("name"), site.id)
            backup_type = "individual"
            site_count = 1
            site_labels = [site_label]
            database_count = len(json.loads(record["database_ids"]))
        measured_bytes = self._store.file_usage_bytes(record)
        # A missing ZIP is never presented as a zero-byte measured archive.
        if measured_bytes is None or measured_bytes != record.get("size_bytes"):
            raise LookupError("archive_file_unavailable")
        if record_measurement:
            self._record_storage_measurement(context, record, account_id)
        return {"id": record["id"], "label": site_label, "site_labels": site_labels,
                "type": backup_type, "site_count": site_count,
                "database_count": database_count, "size_bytes": measured_bytes,
                "created_at": datetime.fromtimestamp(record["created_at"], timezone.utc),
                "expires_at": datetime.fromtimestamp(record["expires_at"], timezone.utc),
                "state": "available"}

    @staticmethod
    def _action_archive_result(record, *, backup_type):
        if not isinstance(record, dict):
            raise LookupError("archive_unavailable")
        return {"id": record["id"], "type": backup_type, "state": "created",
                "size_bytes": record["size_bytes"],
                "created_at": datetime.fromtimestamp(record["created_at"], timezone.utc).isoformat(),
                "expires_at": datetime.fromtimestamp(record["expires_at"], timezone.utc).isoformat(),
                "download_requires_dashboard_authorization": True}

    def _audit_action_failure(self, event, operation, exc, *, resource_type=None,
                              resource_id=None):
        if isinstance(exc, (PermissionError, LookupError)):
            refusal_event = {
                "backup.list_failed": "backup.list_denied",
                "backup.failed": "backup.request_denied",
                "backup.bundle_failed": "backup.bundle_request_denied",
            }.get(event, event)
            self._audit_refusal(refusal_event, self._reason_for_exception(exc), operation,
                                resource_type=resource_type, resource_id=resource_id)
        else:
            self._audit_event(event, result="failed", severity="error",
                              reason_code=self._reason_for_exception(exc), operation=operation,
                              resource_type=resource_type, resource_id=resource_id)

    def _read_config(self, context):
        values = {"artifact_ttl_seconds": 3600, "max_archive_bytes": 1024**3,
                  "max_account_bytes": 2 * 1024**3, "max_service_bytes": 2 * 1024**3,
                  "max_global_bytes": 8 * 1024**3,
                  "max_artifacts": 8, "max_concurrent_jobs": 2}
        settings = context.settings
        if settings is not None:
            for key in values:
                value = settings.get("backup-manager." + key)
                if value is not None:
                    values[key] = value
        limits = {"artifact_ttl_seconds": (60, _MAX_TTL),
                  "max_archive_bytes": (1024**2, _MAX_ARCHIVE_BYTES),
                  "max_account_bytes": (1024**2, 4 * _MAX_ARCHIVE_BYTES),
                  "max_service_bytes": (1024**2, 4 * _MAX_ARCHIVE_BYTES),
                  "max_global_bytes": (1024**2, 16 * _MAX_ARCHIVE_BYTES),
                  "max_artifacts": (1, 32), "max_concurrent_jobs": (1, 8)}
        for key, (low, high) in limits.items():
            if type(values[key]) is not int or not low <= values[key] <= high:
                raise RuntimeError("backup_configuration_invalid")
        if (values["max_account_bytes"] < values["max_archive_bytes"]
                or values["max_service_bytes"] < values["max_archive_bytes"]
                or values["max_global_bytes"] < values["max_archive_bytes"]):
            raise RuntimeError("backup_configuration_invalid")
        return values

    @staticmethod
    def _read_executor_map(context):
        settings = context.settings
        raw = settings.get_secret("backup-manager.executor_map") if settings is not None else None
        if not isinstance(raw, str) or not raw or len(raw.encode("utf-8")) > _MAX_CONFIG_BYTES:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise RuntimeError("backup_executor_configuration_invalid")
        if not isinstance(data, dict) or len(data) > 1000:
            raise RuntimeError("backup_executor_configuration_invalid")
        for server_id, value in data.items():
            if (not isinstance(server_id, str) or not _ID.fullmatch(server_id)
                    or not isinstance(value, dict) or set(value) != {"url", "ca_pem", "hmac_key"}):
                raise RuntimeError("backup_executor_configuration_invalid")
            # Validate pinned endpoint and key before a request can select it.
            BackupExecutorClient(value)
        return data

    @staticmethod
    def _safe_label(value, fallback):
        label = str(value or fallback).strip().lower()
        label = re.sub(r"[^a-z0-9._-]+", "-", label).strip(".-_")[:100]
        return label or str(fallback)

    @staticmethod
    def _make_bundle_names_unique(bundle):
        used = set()
        for record in bundle:
            label = record["domain"]
            if label in used:
                label = (label[:88] + "-" + record["site_id"][:10]).strip(".-_")
            if label in used:
                raise ValueError("backup_site_name_collision")
            used.add(label)
            record["domain"] = label
            names = set()
            for index, db_name in enumerate(record["database_names"]):
                if len(record["database_ids"]) == 1:
                    safe = "database"
                else:
                    safe = db_name
                    if safe in names:
                        safe = (safe[:85] + "-" + record["database_ids"][index][:10]).strip(".-_")
                    if safe in names:
                        raise ValueError("backup_database_name_collision")
                    names.add(safe)
                record["database_names"][index] = safe

    @staticmethod
    def _bundle_layout(bundle):
        roots = [record["domain"] for record in bundle]
        site_sql = {}
        sql_paths = []
        for record in bundle:
            paths = [record["domain"] + "/" + name + ".sql"
                     for name in record["database_names"]]
            site_sql[record["domain"]] = paths
            sql_paths.extend(paths)
        return {"roots": roots, "site_sql": site_sql, "sql_paths": sql_paths}

    def _bundle_chunks(self, bundle):
        """Stream per-site executor ZIPs into one private, disk-backed customer ZIP."""
        root = self._store.root
        with tempfile.TemporaryDirectory(prefix=".bundle-", dir=root) as temporary:
            temp_root = Path(temporary)
            if os.name != "nt":
                os.chmod(temp_root, 0o700)
            combined = temp_root / "complete.zip"
            seen_members = set()
            total_uncompressed = 0
            with zipfile.ZipFile(combined, "w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=6, allowZip64=True) as target:
                for record in bundle:
                    executor_config = self._executor_map.get(record["server_id"])
                    if executor_config is None:
                        raise LookupError("backup_executor_unavailable")
                    inner = temp_root / (secrets.token_hex(16) + ".zip")
                    written = 0
                    with inner.open("xb") as raw:
                        if os.name != "nt":
                            os.chmod(inner, 0o600)
                        for chunk in self._executor_factory(executor_config).stream_backup(
                                record["site_id"], record["database_ids"]):
                            written += len(chunk)
                            if written > self._config["max_archive_bytes"]:
                                raise ArtifactStoreError("artifact_size_limit")
                            raw.write(chunk)
                    with zipfile.ZipFile(inner, "r") as source:
                        infos = source.infolist()
                        names = [item.filename for item in infos]
                        if (len(names) > 5000 or len(set(names)) != len(names)
                                or source.testzip() is not None):
                            raise ArtifactStoreError("artifact_zip_invalid")
                        expected_sql = {"database/" + db_id + ".sql"
                                        for db_id in record["database_ids"]}
                        if not expected_sql.issubset(names) or not any(
                                name.startswith("site/") for name in names):
                            raise ArtifactStoreError("artifact_zip_incomplete")
                        if any(not (name.startswith("site/") or name in expected_sql)
                               or name.startswith(("/", "\\")) or "\\" in name
                               or ":" in name or "\x00" in name
                               or any(part in ("", ".", "..") for part in name.split("/"))
                               for name in names):
                            raise ArtifactStoreError("artifact_zip_member_invalid")
                        for info in infos:
                            mode = info.external_attr >> 16
                            file_type = stat.S_IFMT(mode)
                            if (stat.S_ISLNK(mode) or file_type not in
                                    (0, stat.S_IFREG, stat.S_IFDIR)
                                    or info.file_size > 512 * 1024 * 1024):
                                raise ArtifactStoreError("artifact_zip_member_invalid")
                            total_uncompressed += info.file_size
                            if total_uncompressed > 2 * 1024**3:
                                raise ArtifactStoreError("artifact_size_limit")
                            if info.is_dir():
                                continue
                            if info.filename.startswith("site/"):
                                relative = info.filename[5:]
                                if not relative:
                                    continue
                                destination = record["domain"] + "/files/" + relative
                            else:
                                db_id = info.filename[len("database/"):-4]
                                db_index = record["database_ids"].index(db_id)
                                destination = record["domain"] + "/" + record["database_names"][db_index] + ".sql"
                            if destination in seen_members:
                                raise ArtifactStoreError("artifact_zip_duplicate_member")
                            seen_members.add(destination)
                            with source.open(info, "r") as src, target.open(destination, "w") as dst:
                                shutil.copyfileobj(src, dst, length=64 * 1024)
                    inner.unlink(missing_ok=True)
            size = combined.stat().st_size
            if size > self._config["max_archive_bytes"]:
                raise ArtifactStoreError("artifact_size_limit")
            with combined.open("rb") as stream:
                while chunk := stream.read(64 * 1024):
                    yield chunk

    def _eligible_sites(self, context):
        resources = context.resources
        if resources is None:
            raise RuntimeError("backup_resource_registry_unavailable")
        identity, client = _identity_scope(context)
        self._authorize(context, identity, client, "backup:view")
        try:
            hostings = resources.discover("hosting", permission="backup:view")
        except Exception as exc:
            raise RuntimeError("backup_resource_scope_unavailable") from exc
        if not isinstance(hostings, (list, tuple)):
            raise RuntimeError("backup_resource_registry_invalid")
        if len(hostings) > _MAX_REGISTRY_RESOURCES:
            raise RuntimeError("backup_resource_limit")
        servers = self._discover_servers(resources)
        sites = []
        for hosting in hostings:
            for site, related, server in self._resolve_hosting_sites(
                    resources, hosting, servers):
                meta = _metadata(site)
                sites.append({"id": site.id,
                              "domain": str(meta.get("name", site.id))[:253],
                              "database_count": len(related),
                              "executor_ready": server.id in self._executor_map})
        if _identity_scope(context) != (identity, client):
            raise PermissionError("backup_scope_changed")
        unique = {}
        for item in sites:
            unique.setdefault(item["id"], item)
        return list(unique.values())

    def _resolve_site(self, context, site_id, expected_database_ids=None, expected_server_id=None):
        resources = context.resources
        if resources is None:
            raise LookupError("resource_registry_unavailable")
        identity, client = _identity_scope(context)
        if identity is None:
            raise PermissionError("authentication_required")
        self._authorize(context, identity, client, "backup:view", site_id, "site")
        site = resources.get(site_id, permission="backup:view")
        if (site is None or site.type != "site" or site.status != "active"
                or site.account_id != client.access_account_id):
            raise LookupError("site_not_found")
        try:
            hostings = resources.discover("hosting", permission="backup:view")
        except Exception as exc:
            raise LookupError("hosting_registry_unavailable") from exc
        if (not isinstance(hostings, (list, tuple))
                or len(hostings) > _MAX_REGISTRY_RESOURCES):
            raise LookupError("hosting_registry_invalid")
        servers = self._discover_servers(resources)
        matches = []
        for hosting in hostings:
            for candidate, databases, server in self._resolve_hosting_sites(
                    resources, hosting, servers):
                if candidate.id == site_id:
                    matches.append((candidate, databases, server))
        if len(matches) != 1:
            raise LookupError("site_associations_unavailable")
        site, related, server = matches[0]
        if expected_database_ids is not None and {item.id for item in related} != set(expected_database_ids):
            raise LookupError("database_association_changed")
        if expected_server_id is not None and server.id != expected_server_id:
            raise LookupError("server_association_changed")
        # Resource Registry get() rechecks resource, account, provider and grant.
        checked_server = resources.get(server.id, permission="backup:view")
        if checked_server is None or checked_server.type != "server":
            raise LookupError("server_not_found")
        related_checked = []
        for database in related:
            checked = resources.get(database.id, permission="backup:view")
            if checked is None or checked.type != "database" or checked.account_id != site.account_id:
                raise LookupError("database_not_found")
            related_checked.append(checked)
        if _identity_scope(context) != (identity, client):
            raise PermissionError("backup_scope_changed")
        return site, related_checked, checked_server

    @staticmethod
    def _discover_servers(resources):
        try:
            servers = resources.discover("server", permission="backup:view")
        except Exception as exc:
            raise RuntimeError("backup_server_scope_unavailable") from exc
        if (not isinstance(servers, (list, tuple))
                or len(servers) > _MAX_REGISTRY_RESOURCES):
            raise RuntimeError("backup_server_registry_invalid")
        return servers

    @staticmethod
    def _resolve_hosting_sites(resources, hosting, servers):
        """Resolve site/database/server only through authorized Registry edges."""
        if (getattr(hosting, "type", None) != "hosting"
                or getattr(hosting, "status", None) != "active"):
            return ()
        checked_hosting = resources.get(hosting.id, permission="backup:view")
        if (checked_hosting is None or checked_hosting.type != "hosting"
                or checked_hosting.account_id != hosting.account_id):
            return ()
        sites = resources.related(checked_hosting.id, _HOSTING_SITE_RELATION,
                                  permission="backup:view")
        if not isinstance(sites, (list, tuple)) or len(sites) > _MAX_REGISTRY_RESOURCES:
            raise RuntimeError("backup_site_registry_invalid")
        server_matches = []
        for server in servers:
            if (getattr(server, "type", None) != "server"
                    or getattr(server, "status", None) != "active"
                    or getattr(server, "account_id", None) != checked_hosting.account_id):
                continue
            hosted = resources.related(server.id, _SERVER_HOSTING_RELATION,
                                       permission="backup:view")
            if any(item.id == checked_hosting.id for item in hosted):
                checked_server = resources.get(server.id, permission="backup:view")
                if (checked_server is not None and checked_server.type == "server"
                        and checked_server.account_id == checked_hosting.account_id):
                    server_matches.append(checked_server)
        if len(server_matches) != 1:
            return ()
        server = server_matches[0]
        resolved = []
        for site in sites:
            if (getattr(site, "type", None) != "site"
                    or getattr(site, "status", None) != "active"
                    or getattr(site, "account_id", None) != checked_hosting.account_id):
                continue
            checked_site = resources.get(site.id, permission="backup:view")
            if (checked_site is None or checked_site.type != "site"
                    or checked_site.account_id != checked_hosting.account_id):
                continue
            databases = resources.related(checked_site.id, _SITE_DATABASE_RELATION,
                                          permission="backup:view")
            if not isinstance(databases, (list, tuple)) or len(databases) > 32:
                raise RuntimeError("backup_database_registry_invalid")
            checked_databases = []
            for database in databases:
                if (getattr(database, "type", None) != "database"
                        or getattr(database, "status", None) != "active"
                        or getattr(database, "account_id", None) != checked_site.account_id):
                    continue
                checked = resources.get(database.id, permission="backup:view")
                if (checked is not None and checked.type == "database"
                        and checked.account_id == checked_site.account_id):
                    checked_databases.append(checked)
            if checked_databases:
                resolved.append((checked_site, tuple(checked_databases), server))
        return tuple(resolved)

    @staticmethod
    def _authorize(context, identity, client, permission, resource_id=None, resource_type=None):
        from core.contracts import AuthorizationRequest
        decision = context.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission, client=client,
            resource_id=resource_id, resource_type=resource_type))
        if getattr(decision, "allowed", False) is not True:
            raise PermissionError("backup_permission_denied")

    def _require_admin(self, context, permission):
        identity = context.services.identity.current_identity()
        if identity is None or identity.authenticated is not True or identity.role != "superadmin":
            self._audit_refusal("backup.admin_denied", "authentication_required", "backup:revoke",
                                permission=permission, resource_type="archive")
            abort(403)
        self._authorize(context, identity, None, permission)
        return identity

    def _audit_event(self, event, fields=None, **kwargs):
        sink = self._audit
        emit = getattr(sink, "emit", None) if sink is not None else None
        if not callable(emit):
            raise RuntimeError("backup_audit_unavailable")
        fields = {**(fields or {}), **kwargs}
        category = fields.pop("category", "operations")
        result = fields.pop("result", "recorded")
        severity = fields.pop("severity", "info")
        reason_code = fields.pop("reason_code", None)
        metadata = {}
        for key in ("operation", "resource_type", "permission", "service", "state", "feature"):
            value = fields.pop(key, None)
            if value is not None:
                metadata[key] = value
        resource_id = fields.pop("resource_id", None)
        if isinstance(resource_id, str) and resource_id:
            metadata["resource_hash"] = "sha256/" + hashlib.sha256(
                resource_id.encode("utf-8", "replace")).hexdigest()[:24]
        for key in ("count", "bytes", "duration_ms", "status_code"):
            value = fields.pop(key, None)
            if value is not None:
                metadata[key] = value
        if fields:
            raise ValueError("backup_audit_fields_invalid")
        payload = {"category": category, "result": result, "severity": severity,
                   "metadata": metadata}
        if reason_code is not None:
            payload["reason_code"] = reason_code
        emit(event, payload)

    def _audit_refusal(self, event, reason_code, operation, *, permission="backup:view",
                       resource_type=None, resource_id=None):
        self._audit_event(event, category="authorization", result="denied",
                          severity="warning", reason_code=reason_code,
                          operation=operation, permission=permission,
                          resource_type=resource_type, resource_id=resource_id)

    @staticmethod
    def _reason_for_exception(exc):
        from werkzeug.exceptions import HTTPException
        if isinstance(exc, PermissionError):
            return "authorization_revalidation_denied"
        if isinstance(exc, LookupError):
            return "resource_not_found"
        if isinstance(exc, HTTPException):
            if exc.code in (401, 403):
                return "authentication_required" if exc.code == 401 else "authorization_revalidation_denied"
            if exc.code == 404:
                return "resource_not_found"
        if isinstance(exc, ExecutorTransportError):
            return "upstream_unavailable"
        if isinstance(exc, ArtifactStoreError):
            return "provider_unavailable"
        return "provider_unavailable"

    @staticmethod
    def _user_error(status, portuguese, english):
        response = current_app.make_response(render_template(
            "backup_manager/error.html", status=status,
            message_pt=portuguese, message_en=english))
        response.status_code = status
        return response

    def _cleanup_task(self, *, measure_pending=True):
        now = self._now()
        count_expired = getattr(self._store, "count_expired", None)
        expired_count = count_expired(now=now) if callable(count_expired) else 0
        resources = getattr(self._context, "resources", None) if self._context else None
        pending_reader = getattr(self._store, "pending_storage_metadata", None)
        if resources is not None and measure_pending and callable(pending_reader):
            for record in pending_reader(now=now):
                self._record_storage_measurement(
                    self._context, record, record.get("account_id"))
        expired_reader = getattr(self._store, "expired_metadata", None)
        cleanup = getattr(self._store, "cleanup_expired", None)
        revocation_failures = 0
        while True:
            expired = (expired_reader(now=now, limit=256)
                       if callable(expired_reader) else [])
            if resources is not None:
                for record in expired:
                    resource_id = record.get("storage_resource_id")
                    revision = record.get("storage_revision")
                    if isinstance(resource_id, str) and type(revision) is int:
                        try:
                            resources.update(resource_id, expected_revision=revision,
                                             status="revoked")
                        except Exception:
                            port_map = getattr(getattr(self._context, "services", None),
                                               "plugin_ports", None)
                            port = port_map.get("core.customer_storage") if hasattr(port_map, "get") else None
                            if port is not None:
                                try:
                                    port.record(resource_id=resource_id, usage_bytes=None,
                                                assigned_bytes=None, state="unavailable",
                                                measured_at=datetime.now(timezone.utc).isoformat(
                                                    timespec="seconds"))
                                except Exception:
                                    pass
                            revocation_failures += 1
            if not callable(cleanup):
                break
            try:
                removed = cleanup(now=now, limit=256)
            except TypeError:
                # Compatibility for existing test stores and older adapters.
                cleanup(now=now)
                break
            if removed < 256:
                break
        if expired_count:
            self._audit_event("backup.artifact_expired", result="expired",
                              operation="backup:expire", resource_type="archive",
                              count=expired_count)
        if revocation_failures:
            try:
                self._audit_event("backup.storage_revocation_failed", result="failed",
                                  severity="warning", reason_code="provider_unavailable",
                                  operation="backup:expire", resource_type="backup_archive",
                                  count=revocation_failures)
            except Exception:
                logging.getLogger("backup_manager").warning(
                    "backup_storage_revocation_failed reason=provider_unavailable count=%d",
                    revocation_failures)

    def _record_storage_measurement(self, context, record, account_id):
        """Publish one measured ZIP against its canonical Core Registry resource."""
        if (not isinstance(record, dict) or record.get("storage_resource_id")
                or not isinstance(account_id, str) or record.get("account_id") != account_id):
            return
        services = getattr(getattr(context, "services", None), "plugin_ports", None)
        port = services.get("core.customer_storage") if hasattr(services, "get") else None
        resources = getattr(context, "resources", None)
        if port is None or resources is None:
            return
        try:
            service_id = record.get("storage_service_id")
            if not service_id:
                service_id = resources.resolve_service_id(
                    "backup-manager.archives", permission="backup:view")
            if not isinstance(service_id, str) or not service_id:
                return
            self._store.set_storage_service_id(record["id"], service_id)
            resource = resources.register(
                account_id, service_id, "backup_archive",
                "sha256/" + hashlib.sha256(record["id"].encode("utf-8")).hexdigest(), {})
            if not isinstance(getattr(resource, "id", None), str):
                return
            usage_bytes = self._store.file_usage_bytes(record)
            measured_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            port.record(resource_id=resource.id, usage_bytes=usage_bytes,
                        assigned_bytes=None,
                        state="unavailable" if usage_bytes is None else "measured",
                        measured_at=measured_at)
            self._store.bind_storage_resource(record["id"], resource.id,
                                              resource.revision, service_id)
        except Exception:
            try:
                self._audit_event("backup.storage_measurement_failed", result="failed",
                                  severity="warning", reason_code="provider_unavailable",
                                  operation="backup:measure", resource_type="backup_archive")
            except Exception:
                logging.getLogger("backup_manager").warning(
                    "backup_storage_measurement_failed reason=provider_unavailable")

    def _revoke_storage_resource(self, record):
        """Revoke the Registry resource before deleting the corresponding ZIP."""
        if not isinstance(record, dict):
            return
        resource_id, revision = (record.get("storage_resource_id"),
                                 record.get("storage_revision"))
        resources = getattr(self._context, "resources", None) if self._context else None
        if (resources is not None and isinstance(resource_id, str)
                and type(revision) is int):
            resources.update(resource_id, expected_revision=revision,
                             status="revoked")

    def initialize(self, _context):
        self._cleanup_task()

    def shutdown(self, _context):
        # The archive store intentionally survives process restarts until TTL.
        return None


def create_plugin():
    return BackupManagerPlugin()
