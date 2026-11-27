"""Autonomous Backup Manager SDK plugin (Core Contract v1 / API 1.1.0)."""
from __future__ import annotations

from datetime import datetime, timezone
from importlib.resources import files
import json
import re
import secrets
import threading
import time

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
        bp = Blueprint("backup_manager", __name__, template_folder="templates",
                       root_path=str(files(__package__)))

        @bp.get("/dashboard/client/backups")
        def client_home():
            scope = _identity_scope(context)
            if scope is None:
                abort(403)
            try:
                sites = self._eligible_sites(context)
                return render_template("backup_manager/client.html", sites=sites,
                                       unavailable=False, expires_minutes=self._config["artifact_ttl_seconds"] // 60)
            except Exception as exc:
                current_app.logger.warning("backup_site_listing_failed reason=%s",
                                           type(exc).__name__)
                abort(503)

        @bp.post("/dashboard/client/backups/<site_id>")
        def request_backup(site_id):
            scope = _identity_scope(context)
            if scope is None:
                abort(403)
            if not _ID.fullmatch(site_id):
                abort(404)
            if not self._slots.acquire(blocking=False):
                abort(429)
            chunks = None
            try:
                site, databases, server = self._resolve_site(context, site_id)
                if not databases or len(databases) > 32:
                    abort(403)
                executor_config = self._executor_map.get(server.id)
                if executor_config is None:
                    abort(503)
                database_ids = [record.id for record in databases]
                transport = self._executor_factory(executor_config)
                chunks = transport.stream_backup(site.id, database_ids)
                service_id = site.service_id
                expires = self._now() + self._config["artifact_ttl_seconds"]
                self._audit_event("backup.requested", {
                    "account_id": scope[1].access_account_id,
                    "site_id": site.id, "service_id": service_id})

                def before_publish():
                    self._resolve_site(context, site_id, expected_database_ids=set(database_ids),
                                       expected_server_id=server.id)
                    if _identity_scope(context) != scope:
                        raise PermissionError("backup_scope_changed")

                artifact_id = self._store.create(
                    account_id=scope[1].access_account_id, service_id=service_id,
                    site_id=site.id, database_ids=database_ids, expires_at=expires,
                    chunks=chunks, max_archive_bytes=self._config["max_archive_bytes"],
                    max_account_bytes=self._config["max_account_bytes"],
                    max_service_bytes=self._config["max_service_bytes"],
                    max_global_bytes=self._config["max_global_bytes"],
                    max_artifacts=self._config["max_artifacts"], before_publish=before_publish)
                self._audit_event("backup.created", {
                    "account_id": scope[1].access_account_id, "site_id": site.id,
                    "service_id": service_id, "artifact_id": artifact_id,
                    "database_count": len(database_ids),
                    "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat()})
                if request.accept_mimetypes.accept_html and not request.is_json:
                    return redirect(f"/dashboard/client/backups/download/{artifact_id}", code=303)
                return jsonify({"id": artifact_id,
                    "download": f"/dashboard/client/backups/download/{artifact_id}",
                    "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat()}), 201
            except Exception as exc:
                self._audit_event("backup.failed", {"account_id": scope[1].access_account_id,
                                  "site_id": site_id, "reason": type(exc).__name__})
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, HTTPException):
                    raise
                if isinstance(exc, (PermissionError, LookupError)):
                    abort(404)
                if isinstance(exc, ArtifactStoreError) and "quota" in str(exc):
                    abort(429)
                if isinstance(exc, (ArtifactStoreError, ExecutorTransportError, ValueError)):
                    abort(503)
                abort(503)
            finally:
                close_chunks = getattr(chunks, "close", None)
                if callable(close_chunks):
                    close_chunks()
                self._slots.release()

        @bp.get("/dashboard/client/backups/download/<artifact_id>")
        def download(artifact_id):
            scope = _identity_scope(context)
            if scope is None:
                abort(403)
            if not _ARTIFACT_ID.fullmatch(artifact_id):
                abort(404)
            stream = None
            try:
                metadata = self._store.metadata(artifact_id, account_id=scope[1].access_account_id)
                if metadata is None:
                    abort(404)
                site, databases, _server = self._resolve_site(
                    context, metadata["site_id"],
                    expected_database_ids=set(json.loads(metadata["database_ids"])))
                if site.service_id != metadata["service_id"]:
                    abort(404)
                stream = self._store.open_read(artifact_id, account_id=scope[1].access_account_id)
                if stream is None:
                    abort(404)
                self._audit_event("backup.downloaded", {
                    "account_id": scope[1].access_account_id,
                    "site_id": site.id, "artifact_id": artifact_id})
            except Exception:
                if stream is not None:
                    stream.close()
                abort(404)
            response = send_file(stream, mimetype="application/zip", as_attachment=True,
                                 download_name="47flare-backup.zip", max_age=0,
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
            metadata = self._store.metadata_for_admin(artifact_id)
            if metadata is None:
                abort(404)
            if not self._store.revoke(artifact_id, actor_id=identity.subject_id,
                                      reason="admin_revocation"):
                abort(404)
            self._audit_event("backup.revoked", {
                "actor_role": identity.role, "account_id": metadata["account_id"],
                "site_id": metadata["site_id"], "artifact_id": artifact_id})
            return ("", 204)

        context.add_blueprint(bp, policies={
            "client_home": {"GET": "backup:view"},
            "request_backup": {"POST": "backup:view"},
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
        return sites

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
            abort(403)
        self._authorize(context, identity, None, permission)
        return identity

    def _audit_event(self, event, fields):
        sink = self._audit
        emit = getattr(sink, "emit", None) if sink is not None else None
        if not callable(emit):
            raise RuntimeError("backup_audit_unavailable")
        emit(event, dict(fields))

    def _cleanup_task(self):
        self._store.cleanup_expired(now=self._now())

    def initialize(self, _context):
        self._store.cleanup_expired(now=self._now())

    def shutdown(self, _context):
        # The archive store intentionally survives process restarts until TTL.
        return None


def create_plugin():
    return BackupManagerPlugin()
