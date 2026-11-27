"""47Flare Backup Manager, adapted to the modular Core Plugin SDK v1.

The Core host owns identity, authorization, route policies, CSRF, configuration
and capability injection. Hosting and SQL export are intentionally unavailable
until the corresponding host-owned ports are approved and supplied.
"""
from __future__ import annotations

from datetime import datetime, timezone
from importlib.resources import files
import re
import secrets
import threading
import time
import zipfile

from flask import Blueprint, abort, jsonify, render_template, request, send_file

from .contracts import BackupScope

_ID = re.compile(r"[A-Za-z0-9_-]{1,96}\Z")
_ARTIFACT_ID = re.compile(r"[A-Za-z0-9_-]{32,64}\Z")
_MAX_FILE = 16 * 1024 * 1024
_MAX_FILES = 2000
_MAX_TOTAL = 1024 * 1024 * 1024


def _scope(context, site_id=None):
    """Derive account scope from Core and reauthorize the operation."""
    services = context.services
    try:
        identity = services.identity.current_identity()
        client = services.client_context()
        if (identity is None or identity.authenticated is not True or identity.role != "client"
                or not identity.subject_id or client is None or not client.owner_account_id
                or not client.access_account_id or type(client.delegated) is not bool):
            return None
        scope = BackupScope(identity.subject_id, client.owner_account_id,
                            client.access_account_id, client.delegated)
        hosting = None
        if site_id is not None:
            hosting = services.hosting_context(site_id)
            if (hosting is None or hosting.hosting_id != site_id
                    or hosting.owner_account_id != scope.owner_account_id):
                return None
        from core.contracts import AuthorizationRequest
        decision = services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission="backup:view", client=client,
            hosting=hosting, resource_id=site_id))
        return scope if decision.allowed is True else None
    except Exception:
        return None


def _safe_relative_path(value):
    if not isinstance(value, str) or not value or len(value) > 512 or "\\" in value or "\x00" in value:
        return False
    parts = value.split("/")
    return not value.startswith("/") and all(part not in ("", ".", "..") for part in parts)


def _valid_site(record, owner):
    if not isinstance(record, dict) and not hasattr(record, "get"):
        return False
    return (isinstance(record.get("id"), str) and _ID.fullmatch(record["id"])
            and record.get("owner_account_id") == owner
            and isinstance(record.get("domain"), str) and 1 <= len(record["domain"]) <= 253
            and type(record.get("backup_files")) is bool
            and type(record.get("backup_database")) is bool
            and isinstance(record.get("service_id"), str)
            and _ID.fullmatch(record["service_id"]))


class _LimitedWriter:
    """Count compressed bytes while streaming ZIP output to protected storage."""
    def __init__(self, raw, limit):
        self.raw, self.limit, self.size = raw, limit, 0

    def write(self, data):
        start = self.raw.tell()
        end = start + len(data)
        if max(self.size, end) > self.limit:
            raise ValueError("backup_archive_limit")
        written = self.raw.write(data)
        self.size = max(self.size, start + written)
        return written

    def tell(self):
        return self.raw.tell()

    def seek(self, offset, whence=0):
        return self.raw.seek(offset, whence)

    def flush(self):
        return self.raw.flush()


class BackupManagerPlugin:
    def __init__(self):
        self._lock = threading.RLock()
        self._slots = threading.BoundedSemaphore(2)
        self._service = None
        self._admin = None
        self._storage = None
        self._audit = None
        self._context = None
        self._config = {}
        self._periodic_cleanup_registered = False

    def register(self, context):
        self._context = context
        ports = context.services.plugin_ports
        self._service = ports.get("backup")
        self._admin = ports.get("backup_admin")
        self._storage = ports.get("core.private_temp_storage")
        self._audit = context.services.audit
        for name, methods in {
            "backup": ("list_sites", "get_site", "iter_site_files", "database_dump"),
            "backup_admin": ("list_sites", "set_eligibility", "history"),
            "core.private_temp_storage": ("reserve", "publish", "open_read", "delete",
                                          "metadata", "metadata_for_admin", "revoke",
                                          "cleanup_expired", "count"),
        }.items():
            port = ports.get(name)
            if port is not None and any(not callable(getattr(port, item, None)) for item in methods):
                raise RuntimeError("backup_port_invalid")
        if not callable(getattr(context.services.identity, "current_identity", None)):
            raise RuntimeError("backup_scope_resolver_unavailable")
        self._config = self._read_config(context)
        self._slots = threading.BoundedSemaphore(self._config["max_concurrent_jobs"])

        bp = Blueprint("backup_manager", __name__, template_folder="templates",
                       root_path=str(files(__package__)))

        @bp.get("/dashboard/client/backups")
        def client_home():
            scope = _scope(context)
            if scope is None:
                abort(403)
            if self._service is None:
                return render_template("backup_manager/client.html", sites=[], unavailable=True)
            try:
                sites = self._service.list_sites(scope)
                if not isinstance(sites, (list, tuple)) or len(sites) > 200:
                    raise ValueError()
                safe = []
                for site in sites:
                    if not _valid_site(site, scope.owner_account_id):
                        raise ValueError()
                    if site["backup_files"] or site["backup_database"]:
                        safe.append({"id": site["id"], "domain": site["domain"],
                                     "backup_files": site["backup_files"],
                                     "backup_database": site["backup_database"]})
                if _scope(context) != scope:
                    abort(403)
                return render_template("backup_manager/client.html", sites=safe, unavailable=False)
            except Exception:
                abort(503)

        @bp.post("/dashboard/client/backups/<site_id>")
        def request_backup(site_id):
            scope = _scope(context, site_id)
            if scope is None:
                abort(404)
            if self._service is None or self._storage is None:
                abort(503)
            if not self._slots.acquire(blocking=False):
                abort(429)
            artifact_id = secrets.token_urlsafe(24)
            raw = None
            published = False
            try:
                site = self._service.get_site(scope, site_id)
                if not _valid_site(site, scope.owner_account_id) or site["id"] != site_id:
                    abort(404)
                if not (site["backup_files"] or site["backup_database"]):
                    abort(403)
                if self._storage.count(owner_account_id=scope.owner_account_id) >= self._config["max_stored_artifacts"]:
                    abort(429)
                expires = time.time() + self._config["artifact_ttl_seconds"]
                raw = self._storage.reserve(
                    artifact_id=artifact_id, owner_account_id=scope.owner_account_id,
                    service_id=site["service_id"], site_id=site_id,
                    max_bytes=self._config["max_archive_bytes"], expires_at=expires)
                writer = _LimitedWriter(raw, self._config["max_archive_bytes"])
                total = 0
                with zipfile.ZipFile(writer, "w", compression=zipfile.ZIP_DEFLATED,
                                     compresslevel=6, allowZip64=True) as archive:
                    if site["backup_files"]:
                        count = 0
                        for name, chunks in self._service.iter_site_files(scope, site_id):
                            count += 1
                            if count > _MAX_FILES or not _safe_relative_path(name):
                                raise ValueError("invalid_backup_file")
                            with archive.open("site/" + name, "w") as output:
                                for chunk in chunks:
                                    if not isinstance(chunk, bytes):
                                        raise ValueError("invalid_backup_chunk")
                                    total += len(chunk)
                                    if len(chunk) > _MAX_FILE or total > _MAX_TOTAL:
                                        raise ValueError("backup_size_limit")
                                    output.write(chunk)
                    if site["backup_database"]:
                        dump = self._service.database_dump(scope, site_id)
                        if not isinstance(dump, tuple) or len(dump) != 2:
                            raise ValueError("invalid_database_dump")
                        database_id, chunks = dump
                        if not isinstance(database_id, str) or not _ID.fullmatch(database_id):
                            raise ValueError("invalid_database_dump")
                        with archive.open("database/" + database_id + ".sql", "w") as output:
                            for chunk in chunks:
                                if not isinstance(chunk, bytes):
                                    raise ValueError("invalid_database_chunk")
                                total += len(chunk)
                                if len(chunk) > _MAX_FILE or total > _MAX_TOTAL:
                                    raise ValueError("backup_size_limit")
                                output.write(chunk)
                if _scope(context, site_id) != scope:
                    abort(403)
                writer.flush()
                self._storage.publish(artifact_id, size_bytes=writer.size)
                self._audit_event("backup.created", {"account_id": scope.owner_account_id,
                                   "service_id": site["service_id"], "site_id": site_id,
                                   "artifact_id": artifact_id, "size_bytes": writer.size})
                published = True
                return jsonify({"id": artifact_id,
                                "download": f"/dashboard/client/backups/download/{artifact_id}",
                                "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat()}), 201
            except Exception as exc:
                self._audit_event("backup.failed", {"account_id": scope.owner_account_id,
                                   "site_id": site_id, "reason": type(exc).__name__})
                from werkzeug.exceptions import HTTPException
                if isinstance(exc, HTTPException):
                    raise
                abort(400 if isinstance(exc, ValueError) else 503)
            finally:
                if raw is not None:
                    try:
                        raw.close()
                    except Exception:
                        pass
                if not published:
                    try:
                        self._storage.delete(artifact_id)
                    except Exception:
                        pass
                self._slots.release()

        @bp.get("/dashboard/client/backups/download/<artifact_id>")
        def download(artifact_id):
            if not _ARTIFACT_ID.fullmatch(artifact_id):
                abort(404)
            scope = _scope(context)
            if scope is None:
                abort(403)
            if self._storage is None:
                abort(503)
            metadata = self._storage.metadata(artifact_id, owner_account_id=scope.owner_account_id)
            if not isinstance(metadata, dict) or metadata.get("owner_account_id") != scope.owner_account_id:
                abort(404)
            stream = self._storage.open_read(artifact_id, owner_account_id=scope.owner_account_id)
            if stream is None:
                abort(404)
            try:
                site = self._service.get_site(scope, metadata.get("site_id"))
                if not _valid_site(site, scope.owner_account_id):
                    stream.close()
                    abort(404)
                if _scope(context, site["id"]) != scope:
                    stream.close()
                    abort(403)
                self._audit_event("backup.downloaded", {"account_id": scope.owner_account_id,
                                   "site_id": site["id"], "artifact_id": artifact_id})
            except Exception:
                stream.close()
                abort(404)
            response = send_file(stream, mimetype="application/zip", as_attachment=True,
                                 download_name="47flare-backup.zip", max_age=0)
            response.call_on_close(stream.close)
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response

        @bp.get("/dashboard/admin/backups")
        def admin_home():
            self._require_admin(context, "backup:manage")
            if self._admin is None:
                abort(503)
            raw_sites, raw_history = self._admin.list_sites(), self._admin.history(100)
            if not isinstance(raw_sites, (list, tuple)) or not isinstance(raw_history, (list, tuple)):
                abort(503)
            sites, history = [], []
            for row in raw_sites[:200]:
                if not isinstance(row, dict) and not hasattr(row, "get"):
                    abort(503)
                ident, account, service = row.get("id"), row.get("account_id"), row.get("service_id")
                if not all(isinstance(value, str) and _ID.fullmatch(value)
                           for value in (ident, account, service)):
                    abort(503)
                sites.append({"id": ident, "account_id": account, "service_id": service,
                    "domain": str(row.get("domain", ""))[:253],
                    "hosting": str(row.get("hosting_name", ""))[:100],
                    "database": str(row.get("database_label", ""))[:100],
                    "backup_files": row.get("backup_files") is True,
                    "backup_database": row.get("backup_database") is True})
            for row in raw_history[:100]:
                if not isinstance(row, dict) and not hasattr(row, "get"):
                    abort(503)
                history.append({key: str(row.get(key, ""))[:160] for key in
                                ("created_at", "account_id", "site_id", "status", "artifact_id")})
            return render_template("backup_manager/admin.html", sites=sites, history=history)

        @bp.post("/dashboard/admin/backups/<site_id>/eligibility")
        def admin_eligibility(site_id):
            identity = self._require_admin(context, "backup:manage")
            if self._admin is None or not _ID.fullmatch(site_id):
                abort(503)
            record = self._admin.set_eligibility(site_id,
                files=request.form.get("files") == "1",
                database=request.form.get("database") == "1")
            if not isinstance(record, dict) and not hasattr(record, "get"):
                abort(503)
            account_id, service_id = record.get("account_id"), record.get("service_id")
            if not all(isinstance(value, str) and _ID.fullmatch(value)
                       for value in (account_id, service_id)):
                abort(503)
            self._audit_event("backup.eligibility_changed", {"actor_role": identity.role,
                               "site_id": site_id, "account_id": account_id,
                               "service_id": service_id})
            return ("", 204)

        @bp.post("/dashboard/admin/backups/artifacts/<artifact_id>/revoke")
        def admin_revoke(artifact_id):
            identity = self._require_admin(context, "backup:manage")
            if self._storage is None or not _ARTIFACT_ID.fullmatch(artifact_id):
                abort(404)
            metadata = self._storage.metadata_for_admin(artifact_id)
            if not isinstance(metadata, dict) or not isinstance(metadata.get("owner_account_id"), str):
                abort(404)
            revoked = self._storage.revoke(artifact_id, actor_id=identity.subject_id,
                                           reason="admin_revocation")
            if revoked is not True:
                abort(404)
            self._audit_event("backup.revoked", {"actor_role": identity.role,
                               "account_id": metadata["owner_account_id"],
                               "site_id": metadata.get("site_id"), "artifact_id": artifact_id})
            return ("", 204)

        context.add_blueprint(bp, policies={
            "client_home": {"GET": "backup:view"},
            "request_backup": {"POST": "backup:view"},
            "download": {"GET": "backup:view"},
            "admin_home": {"GET": "backup:manage"},
            "admin_eligibility": {"POST": "backup:manage"},
            "admin_revoke": {"POST": "backup:manage"},
        })
        context.add_menu_item({"key": "backup.client", "label": {"pt": "Backups", "en": "Backups"},
                               "endpoint": "backup_manager.client_home", "permission": "backup:view",
                               "roles": ["client"]})
        context.add_menu_item({"key": "backup.admin", "label": {"pt": "Gestor de backups", "en": "Backup Manager"},
                               "endpoint": "backup_manager.admin_home", "permission": "backup:manage",
                               "roles": ["superadmin"]})
        register_task = getattr(context, "register_periodic_task", None)
        if callable(register_task):
            register_task("backup.cleanup", self._cleanup_task)

    @staticmethod
    def _read_config(context):
        values = getattr(context, "settings", None)
        get = getattr(values, "get", None)
        configured = {
            "max_archive_bytes": 64 * 1024 * 1024,
            "artifact_ttl_seconds": 900,
            "max_concurrent_jobs": 2,
            "max_stored_artifacts": 4,
        }
        if callable(get):
            for key, default in tuple(configured.items()):
                value = get("backup-manager." + key)
                if value is not None:
                    configured[key] = value
        bounds = {"max_archive_bytes": (1024 * 1024, _MAX_TOTAL),
                  "artifact_ttl_seconds": (60, 86400),
                  "max_concurrent_jobs": (1, 8),
                  "max_stored_artifacts": (1, 32)}
        for key, (minimum, maximum) in bounds.items():
            value = configured[key]
            if type(value) is not int or not minimum <= value <= maximum:
                configured[key] = {"max_archive_bytes": 64 * 1024 * 1024,
                    "artifact_ttl_seconds": 900, "max_concurrent_jobs": 2,
                    "max_stored_artifacts": 4}[key]
        return configured

    def initialize(self, context):
        storage = self._storage
        if storage is not None:
            storage.cleanup_expired(now=time.time())
        self._periodic_cleanup_registered = True

    def _cleanup_task(self):
        if self._storage is not None:
            self._storage.cleanup_expired(now=time.time())

    def shutdown(self, _context):
        # Durable archives retain their TTL across restarts; the host store owns
        # cleanup. The plugin holds no open archive streams between requests.
        return None

    def _require_admin(self, context, permission):
        identity = context.services.identity.current_identity()
        if identity is None or identity.authenticated is not True or identity.role != "superadmin":
            abort(403)
        from core.contracts import AuthorizationRequest
        decision = context.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission))
        if decision.allowed is not True:
            abort(403)
        return identity

    def _audit_event(self, event, fields):
        sink = self._audit
        if sink is None:
            raise RuntimeError("backup_audit_unavailable")
        emit = getattr(sink, "emit", None) or getattr(sink, "record", None)
        if not callable(emit):
            raise RuntimeError("backup_audit_unavailable")
        emit(event, dict(fields))


def create_plugin():
    return BackupManagerPlugin()
