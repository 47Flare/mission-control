"""Read-only, sanitised aggregation of Core-owned audit stores.

The module deliberately reads existing audit sinks; it is not a second writer
or a plugin-facing audit API. Each source has a fixed query and fixed output
projection so arbitrary payloads can never reach the Dashboard.
"""
from __future__ import annotations
from .user_preferences import current_request_language

import hashlib
import json
import logging
import re
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

from flask import abort, current_app, render_template, request
from werkzeug.exceptions import HTTPException

from .contracts import AuthorizationDecision, AuthorizationRequest


_EVENT = re.compile(r"^[a-z][a-z0-9_.-]{0,95}$")
_PLUGIN = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62}){0,3}$")
_CORRELATION = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")
_SAFE_RESULTS = frozenset({
    "success", "allowed", "denied", "revoked", "issued", "created",
    "updated", "deleted", "failed", "pending", "applied", "recorded",
    "accepted", "rejected", "expired", "unavailable", "rotated",
    "disabled", "enabled", "consumed", "sent", "uncertain", "blocked",
    "received", "validated", "built",
})
_STREAMS = frozenset({"audit", "log"})
_SEVERITIES = frozenset({"debug", "info", "warning", "error", "critical"})
_PLUGIN_METADATA_FIELDS = {
    "oauth_stage": re.compile(r"^(?:consent_post_received|client_validated|client_validation_denied|consent_validated|authorization_code_issued|http_response_built|token_exchange|refresh_exchange)$"),
    "redirect_target": re.compile(r"^(?:none|invalid|other|loopback_callback|external_https)$"),
    "redirect_path": re.compile(r"^(?:none|other|callback|oauth_callback)$"),
    "query_keys": re.compile(r"^(?:none|(?:code|error|iss|state)(?:,(?:code|error|iss|state))*)$"),
    "correlation_source": re.compile(r"^(?:request|state|authorization_code|refresh_token|access_token)$"),
    "state_present": re.compile(r"^(?:true|false)$"),
    "state_matches": re.compile(r"^(?:true|false)$"),
    "issuer_present": re.compile(r"^(?:true|false)$"),
    "issuer_matches": re.compile(r"^(?:true|false)$"),
    "code_present": re.compile(r"^(?:true|false)$"),
    "error_present": re.compile(r"^(?:true|false)$"),
    "resource_type": re.compile(r"^[a-z][a-z0-9_-]{0,63}$"),
    "resource_hash": re.compile(r"^(?:sha256/)?[a-f0-9]{24,64}$"),
    "operation": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
    "permission": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
    "target": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
    "service": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
    "state": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
    "feature": re.compile(r"^[a-z][a-z0-9:._-]{0,95}$"),
}
_PLUGIN_NUMERIC_FIELDS = {"status_code", "duration_ms", "count", "bytes"}
_PLUGIN_METADATA_LABELS = {
    "oauth_stage": "Etapa OAuth", "redirect_target": "Destino do redirect",
    "redirect_path": "Caminho do callback", "query_keys": "Parâmetros presentes",
    "correlation_source": "Origem da correlação", "state_present": "State presente",
    "state_matches": "State validado", "issuer_present": "Issuer presente",
    "issuer_matches": "Issuer validado", "code_present": "Code presente",
    "error_present": "Erro OAuth presente",
    "resource_type": "Tipo de recurso", "resource_hash": "Hash do recurso",
    "operation": "Operação", "permission": "Permissão", "target": "Target",
    "service": "Serviço", "state": "Estado", "feature": "Função",
    "status_code": "Código HTTP", "duration_ms": "Duração (ms)",
    "count": "Quantidade", "bytes": "Bytes",
}
_SAFE_REASONS = frozenset({
    "issued", "allowed", "authorization_revoked", "authorization_expired",
    "authorization_state_unavailable", "request_context_missing",
    "operation_not_approved", "identity_inactive", "superadmin_session_required",
    "authorization_reference_invalid", "authorization_reference_not_found",
    "authorization_not_found", "identity_mismatch", "session_binding_mismatch",
    "session_version_mismatch", "plugin_mismatch", "service_mismatch",
    "resource_type_mismatch", "operation_mismatch", "resource_mismatch",
    "permission_mismatch", "account_context_invalid", "account_inactive",
    "account_not_found", "plugin_unavailable", "permission_not_declared",
    "service_association_unavailable", "service_unavailable", "resource_unavailable",
    "admin_authorization_denied", "gateway_operation_not_approved",
    "authorization_capability_not_approved", "authorization_unavailable",
    "authentication_required", "authorization_revoke_denied",
    "permission_policy_mismatch", "plugin_inactive", "admin_authorization_revoked",
    "service_association_changed", "service_inactive", "resource_inactive_or_unowned",
    "revalidated", "explicit", "session_revoked", "policy_changed",
    "authorization_revalidation_denied",
    "resource_not_found", "resource_inactive", "provider_unavailable",
    "integration_not_configured", "upstream_unavailable",
    "authorization_request_invalid", "oauth_client_not_registered",
    "oauth_client_revoked", "oauth_client_expired", "oauth_client_id_invalid",
    "oauth_client_authentication_failed",
    # Fixed consent failure codes emitted by the Core OAuth handler. Keeping
    # these in the allowlist makes the reason visible without exposing form
    # values, CSRF material, client identifiers, or account identifiers.
    "csrf_missing", "csrf_mismatch", "account_selection_empty",
    "account_selection_unavailable",
})
_CATEGORIES = (
    "authentication", "invitations", "authorization", "registry",
    "plugin_lifecycle", "administration", "operations",
)
_CATEGORY_LABELS = {
    "authentication": ("Autenticação e sessões", "Authentication and sessions"),
    "invitations": ("Convites e recuperação", "Invitations and recovery"),
    "authorization": ("Autorizações", "Authorizations"),
    "registry": ("Resource Registry", "Resource Registry"),
    "plugin_lifecycle": ("Ciclo de vida de plugins", "Plugin lifecycle"),
    "administration": ("Administração", "Administration"),
    "operations": ("Operações", "Operations"),
}
_CORE_EVENT_PREFIXES = frozenset({
    "auth", "account", "client", "customer_storage", "dev_test_user", "gateway",
    "domain_ownership", "membership", "package", "permission", "plugin", "resource",
    "resource_authorization", "service", "user", "application_gateway",
    "host_lifecycle",
})
_PAGE_SIZE = 50
_MAX_PAGE = 20
_MAX_QUERY_DAYS = 90
_MAX_SCAN_PER_SOURCE = _PAGE_SIZE * _MAX_PAGE + _PAGE_SIZE + 1
_RETENTION_TABLES = {
    "core_admin_audit": "occurred_at",
    "resource_authorization_audit": "occurred_at",
    "core_resource_audit": "occurred_at",
    "gateway_auth_audit": "occurred_at",
    # This table also stores idempotency keys. Removing an old event does not
    # make an old request replayable: the desired-state revision has advanced.
    "plugin_state_events": "created_at",
}


class AuditFilterError(ValueError):
    pass


def _hash(value):
    if not isinstance(value, str) or not value:
        return None
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _valid_event(value):
    return value if isinstance(value, str) and _EVENT.fullmatch(value) else "event.unavailable"


def _safe_result(value):
    if value in _SAFE_RESULTS:
        return value
    if value in _SAFE_REASONS:
        return "denied"
    return "recorded"


def _category(event, entity_type=""):
    name = event.casefold()
    if name.startswith(("customer_storage.", "domain_ownership.")):
        return "administration"
    if any(part in name for part in ("activation", "invite", "invitation", "recovery")):
        return "invitations"
    if any(part in name for part in ("auth.", "login", "session", "password")):
        return "authentication"
    if "resource_authorization" in name or "gateway" in name or name.startswith("permission."):
        return "authorization"
    if "resource" in name or "provider." in name:
        return "registry"
    if entity_type == "plugin" or name.startswith("plugin."):
        return "plugin_lifecycle"
    if any(part in name for part in (
            "account", "user.", "membership", "permission", "package", "service.")):
        return "administration"
    return "operations"


def _event_source(event, plugin_ids):
    for plugin_id in plugin_ids:
        if event.startswith(plugin_id + "."):
            return "plugin", plugin_id
    prefix = event.partition(".")[0]
    if prefix not in _CORE_EVENT_PREFIXES and _PLUGIN.fullmatch(prefix):
        return "plugin", prefix
    return "Core", "core"


def _parse_date(value, fallback):
    if value in (None, ""):
        return fallback
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise AuditFilterError("date_invalid") from None


class CoreAuditCenter:
    """Aggregates fixed projections from the current standalone instance."""

    def __init__(self, *, instance_root, administration_store,
                 plugin_ids_provider, retention_days=365, log_retention_days=30, clock=None,
                 ensure_indexes=True):
        self.root = Path(instance_root).resolve(strict=True)
        self.store = administration_store
        self.plugin_ids_provider = plugin_ids_provider
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        if type(retention_days) is not int or not 30 <= retention_days <= 3650:
            raise ValueError("audit_retention_days_invalid")
        self.retention_days = retention_days
        if type(log_retention_days) is not int or not 1 <= log_retention_days <= retention_days:
            raise ValueError("log_retention_days_invalid")
        self.log_retention_days = log_retention_days
        self.paths = {
            "core": self.root / "standalone.sqlite3",
            "resource_authorization": self.root / "resource-authorizations.sqlite3",
            "resource_registry": self.root / "resource-registry.sqlite3",
            "gateway": self.root / "application-gateway.sqlite3",
            "plugin_state": self.root / "plugin-state.sqlite",
        }
        if ensure_indexes is True:
            self.ensure_indexes()

    def ensure_indexes(self):
        """Add small, source-local time indexes; never rewrite event rows."""
        definitions = {
            "core": (("core_admin_audit", "occurred_at", "id"),
                     ("standalone_auth_audit", "occurred_at", "audit_id")),
            "resource_authorization": (("resource_authorization_audit", "occurred_at", "audit_id"),),
            "resource_registry": (("core_resource_audit", "occurred_at", "id"),),
            "gateway": (("gateway_auth_audit", "occurred_at", "id"),),
            "plugin_state": (("plugin_state_events", "created_at", "event_id"),),
        }
        for source, tables in definitions.items():
            path = self.paths[source]
            if path.is_symlink() or not path.is_file():
                continue
            try:
                db = sqlite3.connect(path, timeout=0.25, isolation_level=None)
                try:
                    db.execute("PRAGMA busy_timeout=250")
                    for table, stamp, key in tables:
                        if not self._table_exists(db, table):
                            continue
                        columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                        if not {stamp, key}.issubset(columns):
                            continue
                        db.execute(
                            f"CREATE INDEX IF NOT EXISTS audit_center_{table}_time "
                            f"ON {table}({stamp} DESC,{key} DESC)")
                finally:
                    db.close()
            except (sqlite3.Error, OSError):
                # A source may be busy or absent during early startup; the
                # read path remains bounded and reports that source accurately.
                logging.getLogger("47flare.audit_center").warning(
                    "audit_index_source_unavailable source=%s", source)

    def _connect(self, source):
        path = self.paths[source]
        if path.is_symlink() or not path.is_file():
            raise sqlite3.OperationalError("audit_source_unavailable")
        resolved = path.resolve(strict=True)
        if self.root not in resolved.parents:
            raise sqlite3.OperationalError("audit_source_path_invalid")
        db = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True,
                             timeout=0.35, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA busy_timeout=350")
        deadline = time.monotonic() + 0.65
        db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
        return db

    @staticmethod
    def _table_exists(db, table):
        return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                          (table,)).fetchone() is not None

    def _account_maps(self):
        db = self.store._connect()
        try:
            rows = db.execute("SELECT id,name FROM core_accounts ORDER BY name COLLATE NOCASE").fetchall()
        finally:
            db.close()
        names = {row["id"]: row["name"] for row in rows}
        stored_hashes = {_hash(key)[:24]: key for key in names}
        return names, stored_hashes, stored_hashes

    def account_options(self):
        names, _full, _short = self._account_maps()
        return tuple({"id": key, "name": value} for key, value in names.items())

    def query(self, filters):
        now = self.clock().astimezone(timezone.utc)
        default_start = (now - timedelta(days=30)).date()
        default_end = now.date()
        start = _parse_date(filters.get("from"), default_start)
        end = _parse_date(filters.get("to"), default_end)
        if end < start or (end - start).days >= _MAX_QUERY_DAYS:
            raise AuditFilterError("period_invalid")
        start_iso = datetime.combine(start, datetime.min.time(), timezone.utc).isoformat()
        end_iso = datetime.combine(end + timedelta(days=1), datetime.min.time(), timezone.utc).isoformat()
        page_raw = filters.get("page", "1")
        if not str(page_raw).isdigit() or not 1 <= int(page_raw) <= _MAX_PAGE:
            raise AuditFilterError("page_invalid")
        page = int(page_raw)
        plugin = (filters.get("plugin") or "").strip()
        category = (filters.get("category") or "").strip()
        result = (filters.get("result") or "").strip()
        account_id = (filters.get("account") or "").strip()
        correlation = (filters.get("correlation") or "").strip()
        stream = (filters.get("stream") or "").strip()
        severity = (filters.get("severity") or "").strip()
        plugin_ids = set(self.plugin_ids_provider() or ())
        if plugin and plugin != "core" and not _PLUGIN.fullmatch(plugin):
            raise AuditFilterError("plugin_invalid")
        if category and category not in _CATEGORIES:
            raise AuditFilterError("category_invalid")
        if result and result not in (_SAFE_RESULTS | {"all"}):
            raise AuditFilterError("result_invalid")
        names, full_hashes, short_hashes = self._account_maps()
        if account_id and account_id not in names:
            raise AuditFilterError("account_invalid")
        if correlation and not _CORRELATION.fullmatch(correlation):
            raise AuditFilterError("correlation_invalid")
        if stream and stream not in (_STREAMS | {"all"}):
            raise AuditFilterError("stream_invalid")
        if severity and severity not in (_SEVERITIES | {"all"}):
            raise AuditFilterError("severity_invalid")
        wanted_hash = _hash(account_id) if account_id else None
        cap = min(_MAX_SCAN_PER_SOURCE, page * _PAGE_SIZE + _PAGE_SIZE + 1)
        end_rows = []
        source_status = {}
        available_plugins = set(plugin_ids)

        def add(event, occurred, source, category_value, plugin_value,
                result_value, account_key=None, correlation_id=None, details=(),
                stream_value="audit", severity_value="info"):
            if not isinstance(occurred, str) or not start_iso <= occurred < end_iso:
                return
            event = _valid_event(event)
            category_value = category_value if category_value in _CATEGORIES else "operations"
            if isinstance(plugin_value, str) and _PLUGIN.fullmatch(plugin_value):
                available_plugins.add(plugin_value)
            if plugin and plugin_value != plugin:
                return
            if category and category_value != category:
                return
            result_value = _safe_result(result_value)
            stream_value = stream_value if stream_value in _STREAMS else "audit"
            severity_value = severity_value if severity_value in _SEVERITIES else "info"
            if result and result != "all" and result_value != result:
                return
            if account_id and account_key != account_id:
                return
            if correlation and correlation_id != correlation:
                return
            if stream and stream != "all" and stream_value != stream:
                return
            if severity and severity != "all" and severity_value != severity:
                return
            account_label = names.get(account_key) if account_key else None
            account_ref = _hash(account_key)[:16] if account_key else None
            end_rows.append({
                "occurred_at": occurred, "source": source,
                "category": category_value, "category_label": _CATEGORY_LABELS[category_value],
                "event": event, "result": result_value,
                "stream": stream_value, "severity": severity_value,
                "plugin_id": plugin_value if plugin_value != "core" else None,
                "correlation_id": correlation_id,
                "account_label": account_label,
                "account_ref": account_ref,
                "details": tuple((str(k), str(v)) for k, v in details if v not in (None, "")),
            })

        specs = (
            ("core", "core_admin_audit", "admin"),
            ("core", "standalone_auth_audit", "auth"),
            ("resource_authorization", "resource_authorization_audit", "resource_authorization"),
            ("resource_registry", "core_resource_audit", "registry"),
            ("gateway", "gateway_auth_audit", "gateway"),
            ("plugin_state", "plugin_state_events", "plugin_state"),
        )
        for source, table, kind in specs:
            try:
                db = self._connect(source)
                try:
                    if not self._table_exists(db, table):
                        source_status[table] = "unavailable"
                        continue
                    source_status[table] = "available"
                    projections = {
                        "admin": "id,occurred_at,actor_id,event,entity_type,entity_id",
                        "auth": "audit_id,occurred_at,event,actor_ref,result",
                        "resource_authorization": ("audit_id,occurred_at,actor_hash,account_hash,"
                            "plugin_id,service_key,resource_type,resource_hash,operation,permission,result,reason"),
                        "registry": "id,occurred_at,actor_plugin,account_id,event,entity_id,permission,result_count",
                        "gateway": ("id,occurred_at,gateway_id,target_id,subject_hash,account_hash,"
                            "result,reason,method"),
                        "plugin_state": ("event_id,plugin_id,action,actor_id,request_id,created_at,"
                            "result,applied_enabled,error_code"),
                    }
                    if kind == "auth":
                        columns = {item[1] for item in db.execute(
                            "PRAGMA table_info(standalone_auth_audit)")}
                        optional = ("stream", "source_plugin", "category", "severity",
                                    "account_ref", "correlation_id", "reason_code", "metadata_json")
                        projections["auth"] += "," + ",".join(
                            name if name in columns else f"NULL AS {name}" for name in optional)
                    stamp = "created_at" if kind == "plugin_state" else "occurred_at"
                    order_key = "audit_id" if kind in {"auth", "resource_authorization"} else (
                        "event_id" if kind == "plugin_state" else "id")
                    rows = db.execute(
                        f"SELECT {projections[kind]} FROM {table} WHERE {stamp}>=? AND {stamp}<? "
                        f"ORDER BY {stamp} DESC,{order_key} DESC LIMIT ?",
                        (start_iso, end_iso, cap)).fetchall()
                finally:
                    db.close()
            except (sqlite3.Error, OSError, ValueError):
                source_status[table] = "unavailable"
                continue
            for row in rows:
                if kind == "admin":
                    event = _valid_event(row["event"])
                    entity_type = row["entity_type"] if row["entity_type"] in {
                        "account", "user", "membership", "permission", "service",
                        "package", "server", "configuration", "plugin", "account_service",
                    } else "record"
                    raw_entity = row["entity_id"]
                    account_key = raw_entity if entity_type == "account" and raw_entity in names else None
                    if account_key is None and isinstance(raw_entity, str):
                        account_key = next((part for part in raw_entity.split(":") if part in names), None)
                    plugin_value = "core"
                    src = "Core"
                    details = (("Entidade", entity_type),
                               ("Referência", "sha256:" + _hash(raw_entity)[:16]),
                               ("Ator", "sha256:" + _hash(row["actor_id"])[:16]))
                    result_value = "revoked" if "revok" in event or "disabled" in event else "failed" if any(x in event for x in ("failed", "denied", "uncertain")) else "success"
                    cat = _category(event, entity_type)
                    add(event, row["occurred_at"], src, cat, plugin_value, result_value,
                        account_key, None, details)
                elif kind == "auth":
                    event = _valid_event(row["event"])
                    result_value = row["result"] if row["result"] in _SAFE_RESULTS else "recorded"
                    declared_plugin = row["source_plugin"]
                    if not isinstance(declared_plugin, str) or not _PLUGIN.fullmatch(declared_plugin):
                        declared_plugin = None
                    if declared_plugin:
                        src, plugin_value = "plugin", declared_plugin
                    else:
                        src, plugin_value = _event_source(event, plugin_ids)
                    stream_value = row["stream"] if row["stream"] in _STREAMS else "audit"
                    category_value = row["category"] if row["category"] in _CATEGORIES else _category(event)
                    severity_value = row["severity"] if row["severity"] in _SEVERITIES else "info"
                    details = (("Ator", "sha256:" + row["actor_ref"][:16]),)
                    safe_reason = row["reason_code"] if row["reason_code"] in _SAFE_REASONS else None
                    if safe_reason:
                        details += (("Motivo", safe_reason),)
                    metadata = {}
                    try:
                        metadata_text = row["metadata_json"] or "{}"
                        raw_metadata = (json.loads(metadata_text)
                                        if isinstance(metadata_text, str)
                                        and len(metadata_text) <= 4096 else {})
                        if isinstance(raw_metadata, dict) and len(raw_metadata) <= 16:
                            for key, value in raw_metadata.items():
                                if key in _PLUGIN_METADATA_FIELDS and isinstance(value, str) \
                                        and _PLUGIN_METADATA_FIELDS[key].fullmatch(value):
                                    metadata[key] = value
                                elif key in _PLUGIN_NUMERIC_FIELDS and type(value) is int \
                                        and 0 <= value <= 2**40:
                                    metadata[key] = value
                    except (TypeError, ValueError):
                        metadata = {}
                    account_key = short_hashes.get(row["account_ref"])
                    corr = row["correlation_id"] if _CORRELATION.fullmatch(
                        row["correlation_id"] or "") else None
                    details += tuple((_PLUGIN_METADATA_LABELS[key], value)
                                     for key, value in sorted(metadata.items()))
                    add(event, row["occurred_at"], src, category_value, plugin_value,
                        result_value, account_key, corr, details, stream_value, severity_value)
                elif kind == "resource_authorization":
                    revalidation_reasons = {
                        "revalidated", "request_context_missing", "operation_not_approved",
                        "identity_inactive", "superadmin_session_required",
                        "authorization_reference_invalid", "authorization_not_found",
                        "identity_mismatch", "session_binding_mismatch",
                        "session_version_mismatch", "plugin_mismatch", "service_mismatch",
                        "resource_type_mismatch", "operation_mismatch", "resource_mismatch",
                        "permission_mismatch", "authorization_revoked", "authorization_expired",
                        "authorization_state_unavailable", "account_inactive",
                        "account_context_invalid", "plugin_inactive", "permission_not_declared",
                        "admin_authorization_revoked", "service_association_changed",
                        "service_inactive", "resource_inactive_or_unowned",
                        "permission_policy_mismatch",
                        "authorization_revalidation_denied",
                    }
                    action = "revalidate" if row["reason"] in revalidation_reasons else (
                        "revocation" if row["result"] == "revoked" or row["reason"] in {
                            "explicit", "session_revoked", "policy_changed"} else "authorize")
                    event = "resource_authorization." + action
                    plugin_value = row["plugin_id"] if _PLUGIN.fullmatch(row["plugin_id"] or "") else None
                    reason = row["reason"] if row["reason"] in _SAFE_REASONS else "reason_unavailable"
                    account_key = full_hashes.get(row["account_hash"])
                    details = (("Serviço", row["service_key"] if _SERVICE.fullmatch(row["service_key"] or "") else "indisponível"),
                               ("Tipo de recurso", row["resource_type"] if _PLUGIN.fullmatch((row["resource_type"] or "").replace("_", "-")) else "indisponível"),
                            ("Hash do recurso", "sha256/24:" + row["resource_hash"][:24]),
                               ("Operação", row["operation"] if re.fullmatch(r"[a-z][a-z0-9-]{0,63}", row["operation"] or "") else "indisponível"),
                               ("Permissão", row["permission"] if re.fullmatch(r"[a-z][a-z0-9:._-]{0,95}", row["permission"] or "") else "indisponível"),
                               ("Motivo", reason),
                               ("Ator", "sha256:" + row["actor_hash"][:16]))
                    add(event, row["occurred_at"], "Core", "authorization", plugin_value,
                        row["result"] if row["result"] in _SAFE_RESULTS else "recorded", account_key,
                        None, details)
                elif kind == "registry":
                    event = _valid_event(row["event"])
                    account_key = row["account_id"] if row["account_id"] in names else None
                    actor = row["actor_plugin"] if _PLUGIN.fullmatch(row["actor_plugin"] or "") else "core"
                    details = (("Agente", actor), ("Recurso", "sha256:" + _hash(row["entity_id"])[:16]),
                               ("Permissão", row["permission"] if re.fullmatch(r"[a-z][a-z0-9:._-]{0,95}", row["permission"] or "") else None),
                               ("Resultados", row["result_count"] if type(row["result_count"]) is int else None))
                    add(event, row["occurred_at"], "Core", _category(event),
                        actor if actor != "core" else None, "recorded", account_key, None, details)
                elif kind == "gateway":
                    event = "application_gateway.authorization"
                    account_key = short_hashes.get(row["account_hash"])
                    result_value = row["result"] if row["result"] in _SAFE_RESULTS else "recorded"
                    reason = row["reason"] if row["reason"] in _SAFE_REASONS else "reason_unavailable"
                    details = (("Gateway", row["gateway_id"] if _PLUGIN.fullmatch((row["gateway_id"] or "").replace("_", "-")) else "indisponível"),
                               ("Target", row["target_id"] if re.fullmatch(r"[a-z][a-z0-9._-]{0,95}", row["target_id"] or "") else "indisponível"),
                               ("Método", row["method"] if row["method"] in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "indisponível"),
                               ("Motivo", reason), ("Ator", "sha256:" + (row["subject_hash"] or "")[:16]))
                    add(event, row["occurred_at"], "Core", "authorization", None,
                        result_value, account_key, None, details)
                else:
                    event = "plugin.state." + row["action"]
                    plugin_value = row["plugin_id"] if _PLUGIN.fullmatch(row["plugin_id"] or "") else None
                    correlation_id = row["request_id"] if _CORRELATION.fullmatch(row["request_id"] or "") else None
                    result_value = row["result"] if row["result"] in _SAFE_RESULTS else "recorded"
                    details = (("Plugin", plugin_value), ("Estado aplicado", row["applied_enabled"]),
                               ("Erro", row["error_code"] if row["error_code"] in {"plugin_not_enabled", "plugin_still_enabled"} else None),
                               ("Ator", "sha256:" + _hash(row["actor_id"])[:16]))
                    add(event, row["created_at"], "Core", "plugin_lifecycle", plugin_value,
                        result_value, None, correlation_id, details)

        end_rows.sort(key=lambda item: item["occurred_at"], reverse=True)
        start_index = (page - 1) * _PAGE_SIZE
        selected = end_rows[start_index:start_index + _PAGE_SIZE]
        return {
            "events": tuple(selected), "page": page,
            "has_previous": page > 1,
            "has_next": page < _MAX_PAGE and len(end_rows) > start_index + _PAGE_SIZE,
            "source_status": source_status,
            "available_plugins": tuple(sorted(available_plugins)),
            "from": start.isoformat(), "to": end.isoformat(),
            "filters": {"plugin": plugin, "category": category, "result": result,
                        "account": account_id, "correlation": correlation,
                        "stream": stream, "severity": severity},
            "max_query_days": _MAX_QUERY_DAYS,
            "retention_days": self.retention_days,
            "log_retention_days": self.log_retention_days,
        }

    def prune_expired(self, *, batch_size=1000):
        """Bounded retention pass, called by the existing worker only."""
        if type(batch_size) is not int or not 1 <= batch_size <= 5000:
            raise ValueError("audit_retention_batch_invalid")
        cutoff = (self.clock().astimezone(timezone.utc) -
                  timedelta(days=self.retention_days)).isoformat()
        log_cutoff = (self.clock().astimezone(timezone.utc) -
                      timedelta(days=self.log_retention_days)).isoformat()
        removed = 0
        for source, tables in {
                "core": ("core_admin_audit", "standalone_auth_audit"),
                "resource_authorization": ("resource_authorization_audit",),
                "resource_registry": ("core_resource_audit",),
                "gateway": ("gateway_auth_audit",),
            "plugin_state": ("plugin_state_events",),
        }.items():
            try:
                path = self.paths[source]
                if path.is_symlink() or not path.is_file():
                    continue
                db = sqlite3.connect(path, timeout=0.25, isolation_level=None)
                try:
                    db.execute("PRAGMA busy_timeout=250")
                    db.execute("BEGIN IMMEDIATE")
                    if source == "core" and self._table_exists(db, "standalone_auth_audit"):
                        columns = {row[1] for row in db.execute(
                            "PRAGMA table_info(standalone_auth_audit)")}
                        if "stream" in columns:
                            for stream_value, stream_cutoff in (("audit", cutoff), ("log", log_cutoff)):
                                db.execute(
                                    "DELETE FROM standalone_auth_audit WHERE rowid IN ("
                                    "SELECT rowid FROM standalone_auth_audit WHERE stream=? "
                                    "AND occurred_at<? ORDER BY occurred_at LIMIT ?)",
                                    (stream_value, stream_cutoff, batch_size))
                                removed += db.execute("SELECT changes()").fetchone()[0]
                        else:
                            db.execute(
                                "DELETE FROM standalone_auth_audit WHERE rowid IN ("
                                "SELECT rowid FROM standalone_auth_audit WHERE occurred_at<? "
                                "ORDER BY occurred_at LIMIT ?)", (cutoff, batch_size))
                            removed += db.execute("SELECT changes()").fetchone()[0]
                    for table, column in _RETENTION_TABLES.items():
                        if table not in tables or not self._table_exists(db, table):
                            continue
                        db.execute(
                            f"DELETE FROM {table} WHERE rowid IN ("
                            f"SELECT rowid FROM {table} WHERE {column}<? ORDER BY {column} LIMIT ?)",
                            (cutoff, batch_size))
                        removed += db.execute("SELECT changes()").fetchone()[0]
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()
            except (sqlite3.Error, OSError):
                logging.getLogger("47flare.audit_center").warning(
                    "audit_retention_source_unavailable source=%s", source)
        return removed


def register_audit_center_routes(app, center, store, *, csrf=None):
    if "47flare.standalone.root" not in app.extensions:
        raise ValueError("Core audit center requires standalone host")

    def require_admin():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        identity = manager.services.identity.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(401)
        if identity.role != "superadmin":
            abort(403)
        try:
            decision = manager.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission="admin:core"))
        except Exception:
            abort(403)
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            abort(403)
        return identity

    @app.get("/dashboard/admin/logs-audit")
    def core_logs_audit():
        require_admin()
        language = request.args.get("lang")
        if language not in {"pt", "en"}:
            language = current_request_language()
        error = None
        try:
            data = center.query(request.args)
        except AuditFilterError as exc:
            data = center.query({"page": "1"})
            error = str(exc) if str(exc) in {
                "date_invalid", "period_invalid", "page_invalid", "plugin_invalid",
                "category_invalid", "result_invalid", "account_invalid", "correlation_invalid",
                "stream_invalid", "severity_invalid",
            } else "filter_invalid"
        def page_url(page):
            values = {key: value for key, value in data["filters"].items() if value}
            values.update({"from": data["from"], "to": data["to"], "page": page})
            if request.args.get("lang") in {"pt", "en"}:
                values["lang"] = request.args["lang"]
            return request.path + "?" + urlencode(values)
        response = current_app.make_response(render_template(
            "core_audit_center.html", data=data, accounts=center.account_options(),
            plugins=data["available_plugins"],
            category_labels=_CATEGORY_LABELS,
            results=tuple(sorted(_SAFE_RESULTS)),
            streams=("audit", "log"), severities=tuple(sorted(_SEVERITIES)),
            previous_url=page_url(max(1, data["page"] - 1)),
            next_url=page_url(data["page"] + 1),
            language=language, error=error,
            csrf=csrf.token() if csrf is not None else "",
            has_mission_control_navigation=csrf is not None))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self'; script-src 'self'; "
            "connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        return response
