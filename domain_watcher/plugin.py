"""Official SDK v1 lifecycle adapter for Domain Watcher."""
from __future__ import annotations

from collections.abc import Mapping
from importlib.resources import files
from datetime import datetime, timezone
from functools import wraps
import uuid
from flask import (Blueprint, current_app, flash, jsonify, redirect, render_template,
                   request, url_for)

from .domains import DomainConflict, DomainService
from .monitoring import (ControlTargetsObservability, MonitorEngine,
                         SettingsControlTargetsObservability)
from .monitor_admin import MaintenanceService, MonitorService
from .preferences import NotificationPreferences
from .contracts import MonitorRepository, RESOURCE_TYPE_DOMAIN
from .domain_migration import build_local_plugin_snapshot, run_dry_run
from .domain_importer import DomainImportError, DomainImportManager
from .domain_ownership_reader import DomainOwnershipReadFacade
from .domain_migration_adapter import (AtlasDomainMigrationAdapter,
                                      DomainMigrationPortUnavailable,
                                      MIGRATION_PORT_KEY, SnapshotIntegrityError)
from .writer_gate import (DomainOwnershipFrozen, DomainOwnershipWriteGate,
                          DomainWriterConflict)
from .audit import DomainAudit
from .core_adapters import CoreAccountDirectoryAdapter
from .sqlite_store import SQLiteDomainWatcherStore
from .dns_resolver import DNSResolutionError, SystemDNSResolver
from .security import PinnedHTTPTransport


class DomainWatcherCompatibilityError(RuntimeError): pass


CORE_NOTIFICATION_EVENTS = frozenset({
    "domain_watcher.incident.opened", "domain_watcher.incident.recovered",
    "domain_watcher.monitor.unknown", "domain_watcher.monitor.restored",
})


class _SystemClock:
    def now(self):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc)


def _valid(port, methods):
    return all(callable(getattr(port, name, None)) for name in methods)


def _incident_summary(state, now):
    active_id = state.get("incident_id")
    last = state.get("last_incident") or {}
    opened_at = state.get("opened_at") or last.get("opened_at")
    recovered_at = None if active_id else (last.get("recovered_at") or state.get("recovered_at"))
    duration = last.get("duration_seconds")
    if opened_at:
        try:
            opened = datetime.fromisoformat(opened_at)
            if opened.tzinfo is None:
                opened = opened.replace(tzinfo=timezone.utc)
            if active_id:
                duration = max(0.0, (now - opened).total_seconds())
            elif duration is None and recovered_at:
                recovered = datetime.fromisoformat(recovered_at)
                if recovered.tzinfo is None:
                    recovered = recovered.replace(tzinfo=timezone.utc)
                duration = max(0.0, (recovered - opened).total_seconds())
        except (TypeError, ValueError):
            duration = None
    return {"status": "open" if active_id else "closed" if opened_at and recovered_at else "none",
            "incident_id": active_id or last.get("incident_id"), "opened_at": opened_at,
            "recovered_at": recovered_at, "duration_seconds": duration,
            "transitions": list(state.get("transitions", []))}


class DomainWatcherPlugin:
    def __init__(self):
        self._services = None
        self._engine = None
        self._scheduler = None
        self._resources = None
        self._resource_ids = {}
        self._resource_revisions = {}
        self._repositories_to_initialize = ()
        self._periodic_task_registered = False
        self._repository = None
        self._clock = None
        self._writer_gate = None
        self._migration_adapter = None
        self._import_manager = None
        self._ownership_read_facade = None

    def register(self, context):
        if context.name != "domain-watcher":
            raise DomainWatcherCompatibilityError("manifest/plugin id mismatch")
        ports = getattr(context.services, "plugin_ports", {})
        bundle = ports.get("domain-watcher", {}) if isinstance(ports, Mapping) else {}
        if not isinstance(bundle, Mapping):
            raise DomainWatcherCompatibilityError("incompatible domain-watcher host bundle")
        resources = getattr(context, "resources", None)
        repository = bundle.get("domain_repository")
        if repository is None: repository = bundle.get("repository")
        core_storage = ports.get("core.plugin_storage") if isinstance(ports, Mapping) else None
        if core_storage is not None:
            if repository is not None or bundle.get("monitor_repository") is not None:
                raise DomainWatcherCompatibilityError(
                    "configure Core plugin_storage or legacy repositories, not both")
            try:
                repository = SQLiteDomainWatcherStore(storage=core_storage, initialize=False)
            except (OSError, ValueError, RuntimeError) as exc:
                raise DomainWatcherCompatibilityError("Core plugin storage handle is incompatible") from exc
        if (repository is None and bundle.get("monitor_repository") is None
                and bundle.get("enable_dev_sqlite") is True):
            path = bundle.get("sqlite_path")
            if not isinstance(path, str) or not path:
                raise DomainWatcherCompatibilityError("explicit DEV SQLite requires sqlite_path")
            try:
                repository = SQLiteDomainWatcherStore(path)
            except (OSError, ValueError, RuntimeError) as exc:
                raise DomainWatcherCompatibilityError("configured DEV plugin storage unavailable") from exc
        if repository is None:
            raise DomainWatcherCompatibilityError("missing domain-watcher port: domain_repository")
        monitor_repository = bundle.get("monitor_repository")
        if monitor_repository is None: monitor_repository = repository
        account_directory = bundle.get("account_directory")
        if account_directory is None and isinstance(ports, Mapping):
            core_accounts = ports.get("core.account_directory")
            core_account_context = ports.get("core.account_context")
            if (core_accounts is not None and callable(core_account_context)
                    and resources is not None):
                account_directory = CoreAccountDirectoryAdapter(
                    identity=context.services.identity,
                    client_context=getattr(context.services, "client_context", None),
                    account_directory=core_accounts,
                    account_context=core_account_context,
                    resources=resources)
        dns = bundle.get("dns")
        if dns is None:
            try: dns = SystemDNSResolver()
            except (DNSResolutionError, ValueError): dns = None
        transport = bundle.get("transport") or PinnedHTTPTransport()
        observability = bundle.get("observability")
        # Core API's scoped PluginEventPublisher is exposed as context.events.
        # Without that approved capability, events remain in this plugin's
        # durable outbox for a later host integration.
        events = getattr(context, "events", None)
        if observability is None and dns is not None:
            targets = bundle.get("control_targets")
            if targets:
                try:
                    observability = ControlTargetsObservability(
                        dns, transport, targets,
                        timeout_seconds=bundle.get("control_timeout_seconds", 3))
                except (TypeError, ValueError):
                    observability = None
            elif getattr(context, "settings", None) is not None:
                observability = SettingsControlTargetsObservability(
                    dns, transport, context.settings,
                    timeout_seconds=context.settings.get(
                        "domain-watcher.control_timeout_seconds",
                        bundle.get("control_timeout_seconds", 3)))
        clock = bundle.get("clock") or _SystemClock()
        migration_port = ports.get(MIGRATION_PORT_KEY) if isinstance(ports, Mapping) else None
        migration_adapter = None
        if migration_port is not None:
            try:
                migration_adapter = AtlasDomainMigrationAdapter(migration_port, clock=clock)
            except (TypeError, ValueError, DomainMigrationPortUnavailable) as exc:
                raise DomainWatcherCompatibilityError(
                    "Core domain migration port is incompatible") from exc
        required = ((repository, ("get_domain", "find_domain", "save_domain", "list_domains",
                    "get_state", "set_state", "transaction")), (clock, ("now",)))
        if any(not _valid(obj, methods) for obj, methods in required):
            raise DomainWatcherCompatibilityError("incompatible Domain Registry adapter")
        if dns is not None and not _valid(dns, ("txt_records", "resolve")):
            raise DomainWatcherCompatibilityError("incompatible DNS adapter")
        if account_directory is not None and not _valid(account_directory, ("exists", "service_id")):
            raise DomainWatcherCompatibilityError("incompatible account directory adapter")
        if any(obj is not None and not _valid(obj, methods) for obj, methods in (
                (transport, ("request",)), (observability, ("check_controls",)),
                (events, ("emit",)))):
            raise DomainWatcherCompatibilityError("incompatible monitoring adapter")
        monitor_store_ready = _valid(monitor_repository, tuple(
            name for name in MonitorRepository.__dict__ if not name.startswith("_")
            and callable(getattr(MonitorRepository, name, None))))
        self._services = bundle
        self._resources = resources
        self._repository = repository
        self._clock = clock
        writer_gate = DomainOwnershipWriteGate(repository, clock)
        self._writer_gate = writer_gate
        self._migration_adapter = migration_adapter
        self._import_manager = DomainImportManager(repository, clock)
        self._ownership_read_facade = DomainOwnershipReadFacade(repository)
        self._repositories_to_initialize = tuple({id(repo): repo for repo in
            (repository, monitor_repository) if repo is not None and
            callable(getattr(repo, "initialize_schema", None))}.values())
        domain_service = DomainService(repository, dns, clock, write_gate=writer_gate)
        monitor_service = MonitorService(monitor_repository) if monitor_store_ready else None
        maintenance = MaintenanceService(monitor_repository) if monitor_store_ready else None
        preferences = NotificationPreferences(monitor_repository) if monitor_store_ready else None
        monitoring_ready = monitor_store_ready and all((dns, transport, observability))
        service_lookup = getattr(account_directory, "service_id", None)
        service_id_for_account = (lambda account_id: service_lookup(account_id, "domain-watcher")
                                  if callable(service_lookup) else None)
        def admin_notifications_suppressed(monitor_id, domain_id):
            monitor_pref = monitor_repository.get_state("notify-admin:" + monitor_id) or {}
            domain_pref = monitor_repository.get_state("notify-admin:" + domain_id) or {}
            return bool(monitor_pref.get("suppressed") or domain_pref.get("suppressed"))
        audit = DomainAudit(context.services.audit)
        engine = (MonitorEngine(monitor_repository, dns, transport, observability, events, clock,
                                maintenance, service_id_for_account=service_id_for_account,
                                admin_notifications_suppressed=admin_notifications_suppressed,
                                audit=audit)
                  if monitoring_ready else None)
        self._engine = engine
        register_task = getattr(context, "register_periodic_task", None)
        if callable(register_task):
            register_task("probe", self._run_periodic_probe)
            self._periodic_task_registered = True
        # Compatibility with an explicitly injected SDK-v1 scheduler adapter.
        self._scheduler = bundle.get("scheduler") if isinstance(bundle, Mapping) else None
        # Atlas imports approved wheels with a verified import hook. Flask
        # cannot infer a Blueprint root from that loader, so use the standard
        # package-resource protocol implemented by the SDK's verified loader.
        bp = Blueprint("domain_watcher", __name__, root_path=str(files(__package__)),
                       template_folder="templates")

        def identity():
            item = context.services.identity.current_identity()
            if item is None or not item.authenticated: return None
            return item

        def emit_event(event_type, payload, key):
            if events is not None and event_type in CORE_NOTIFICATION_EVENTS:
                try:
                    events.emit(event_type, payload, key)
                except Exception:
                    audit.event_delivery_failed(event_type)
                return
            operation = {
                "domain_watcher.domain.verification_requested": "verification.request",
                "domain_watcher.domain.verified": "verification.confirm",
                "domain_watcher.domain.hosting_associated": "hosting.associate",
                "domain_watcher.domain.hosting_disassociated": "hosting.disassociate",
                "domain_watcher.domain.registered": "domain.register",
                "domain_watcher.domain.renamed": "domain.rename",
                "domain_watcher.domain.associated": "domain.associate",
                "domain_watcher.domain.archived": "domain.archive",
                "domain_watcher.monitor.created": "monitor.create",
                "domain_watcher.monitor.updated": "monitor.update",
                "domain_watcher.notification.preference_changed": "notification.preference",
                "domain_watcher.maintenance.created": "maintenance.create",
            }.get(event_type, "configuration.update")
            resource_type = "monitor" if ".monitor." in event_type else "domain"
            resource_id = payload.get("monitor_id") or payload.get("domain_id")
            if ".maintenance." in event_type or ".notification." in event_type:
                resource_type, resource_id = "configuration", None
            audit.configuration_changed(operation, resource_type, resource_id)

        def request_data():
            data = request.get_json(silent=True)
            if isinstance(data, Mapping):
                return dict(data)
            return request.form.to_dict()

        def form_submission():
            return bool(request.form) and not request.is_json

        def mutation_response(payload, *, status=200, message=None):
            if form_submission():
                if message:
                    flash(message, "success")
                return redirect(url_for("domain_watcher.index", lang=request.args.get("lang", "pt")), code=303)
            return jsonify(payload), status

        def bool_value(value, *, default=False):
            if type(value) is bool:
                return value
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"true", "1", "yes", "on"}: return True
                if lowered in {"false", "0", "no", "off"}: return False
            return default

        def active_account(item):
            if item.role == "superadmin": return item.account_id
            resolver = getattr(context.services, "client_context", None)
            if not callable(resolver): return None
            client = resolver()
            return getattr(client, "access_account_id", None) if client is not None else None

        def can_access_domain(item, domain):
            if item.role == "superadmin": return domain is not None
            account_id = active_account(item)
            return bool(domain and account_id and domain.account_id == account_id)

        def authorized(permission, *, resource_id=None):
            item = identity()
            if item is None: return None, (jsonify(error="unauthenticated"), 401)
            return item, None

        def ownership_mutation(handler):
            """Keep domain and Registry side effects inside the frozen writer gate."""
            @wraps(handler)
            def guarded(*args, **kwargs):
                try:
                    with writer_gate.writer():
                        return handler(*args, **kwargs)
                except DomainOwnershipFrozen:
                    return jsonify(error="domain_migration_writer_frozen"), 423
            return guarded

        def audit_resource_error(event, resource_id, exc):
            operation = "resource.invalidate" if event.endswith("invalidate_failed") else "resource.publish"
            audit.operation_failed(operation, "domain", resource_id)

        def register_domain_resource(domain, service_id):
            if self._resources is None or domain is None or domain.archived or not domain.account_id:
                return None
            if not isinstance(service_id, str) or not service_id:
                return None
            key = domain.id
            try:
                resource = self._resources.register(domain.account_id, service_id,
                    RESOURCE_TYPE_DOMAIN, domain.id, {"fqdn": domain.name})
                self._resource_ids[key] = resource.id
                self._resource_revisions[key] = resource.revision
                repository.set_state("resource-domain:" + key,
                    {"resource_id": resource.id, "revision": resource.revision,
                     "service_id": service_id})
                return resource.id
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.publish_failed", domain.id, exc)
                return None

        def invalidate_domain_resource(domain_id):
            resource_id = self._resource_ids.get(domain_id)
            revision = self._resource_revisions.get(domain_id)
            if resource_id is None or revision is None:
                saved = repository.get_state("resource-domain:" + domain_id) or {}
                resource_id, revision = saved.get("resource_id"), saved.get("revision")
            if self._resources is None or resource_id is None or revision is None:
                return
            try:
                self._resources.invalidate(resource_id, expected_revision=revision)
                self._resource_ids.pop(domain_id, None)
                self._resource_revisions.pop(domain_id, None)
                repository.set_state("resource-domain:" + domain_id,
                    {"resource_id": resource_id, "revision": revision + 1, "status": "revoked"})
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.invalidate_failed", domain_id, exc)

        def provider_service_id(account_id):
            lookup = getattr(account_directory, "service_id", None)
            if not account_id or not callable(lookup):
                return None
            return lookup(account_id, "domain-watcher")

        def shared_shell_context(item, csrf_token):
            # The shared Core navigation partial is a presentation component;
            # pass it only the authenticated account context and shell values
            # available through the public Core services. Never infer account
            # context from request parameters.
            client_context = None
            client_context_resolver = getattr(context.services, "client_context", None)
            if item.role == "client" and callable(client_context_resolver):
                resolved_context = client_context_resolver()
                if resolved_context is not None:
                    client_context = {
                        "client": {"name": getattr(
                            resolved_context, "owner_account_id", "") or "Conta atual"},
                        "access_client": {"name": getattr(
                            resolved_context, "access_account_id", "") or "Conta selecionada"},
                        "delegated": bool(getattr(resolved_context, "delegated", False)),
                    }
            auth_extensions = current_app.extensions
            shell_logout_enabled = bool(
                callable(current_app.jinja_env.globals.get("core_path_available"))
                and current_app.jinja_env.globals["core_path_available"]("/dashboard/logout")
                and ("47flare.identity.local_auth" in auth_extensions
                     or "47flare.lab.oauth_flow" in auth_extensions
                     or "47flare.identity.oauth_flow" in auth_extensions))
            return {"ticket_unread_count": 0, "client_context": client_context,
                    "csrf": csrf_token, "dashboard_logout_enabled": shell_logout_enabled}

        def render_index(item):
            admin = item.role == "superadmin"
            now = clock.now()
            accounts = []
            if admin and account_directory is not None:
                listing = getattr(account_directory, "list_active", None)
                if callable(listing):
                    try:
                        for account in listing():
                            account_id = account.get("id") if isinstance(account, Mapping) else getattr(account, "id", None)
                            account_name = account.get("name") if isinstance(account, Mapping) else getattr(account, "name", None)
                            if account_id and account_name and provider_service_id(account_id):
                                accounts.append({"id": account_id, "name": account_name})
                    except Exception:
                        accounts = []
            domains = domain_service.list_for(active_account(item), superadmin=admin)
            query = request.args.get("q", "").strip()[:120].casefold()
            account_filter = request.args.get("account_id", "") if admin else ""
            visibility = request.args.get("visibility", "active")
            kind_filter = request.args.get("kind", "") if admin else ""
            account_names = {row["id"]: row["name"] for row in accounts}
            if admin and account_filter:
                domains = [domain for domain in domains if domain.account_id == account_filter]
            if visibility == "active":
                domains = [domain for domain in domains if not domain.archived]
            elif visibility == "archived":
                domains = [domain for domain in domains if domain.archived]
            if kind_filter in {"customer_associated", "platform_managed", "external_monitor_only", "legacy_unclassified"}:
                domains = [domain for domain in domains if domain.domain_kind == kind_filter]
            if query:
                domains = [domain for domain in domains if query in domain.name.casefold()
                    or query in str(domain.account_id or "").casefold()
                    or query in str(account_names.get(domain.account_id, "")).casefold()]
            domain_ids = {d.id for d in domains}
            resource_publication = {}
            for domain in domains:
                saved_resource = repository.get_state("resource-domain:" + domain.id) or {}
                resource_publication[domain.id] = bool(
                    saved_resource.get("resource_id") and saved_resource.get("status") != "revoked")
            monitors = ([m for m in monitor_repository.list_monitors() if m.domain_id in domain_ids]
                        if monitor_store_ready else [])
            rows = []
            for monitor in monitors:
                history = monitor_repository.results(monitor.id, limit=1)
                latest = history[-1] if history else None
                state = monitor_repository.get_state("incident:" + monitor.id) or {}
                user_preference = monitor_repository.get_state(
                    f"notify-user:{item.subject_id}:{monitor.id}") or {"enabled": True}
                admin_preference = monitor_repository.get_state(
                    "notify-admin:" + monitor.id) or {"suppressed": False}
                rows.append({"monitor": monitor, "domain": repository.get_domain(monitor.domain_id),
                             "state": state.get("state", "UNKNOWN"),
                             "incident": _incident_summary(state, now),
                             "code": latest.status_code if latest else None,
                             "latency": latest.latency_ms if latest else None,
                             "checked": latest.checked_at.isoformat() if latest else "—",
                             "user_notifications_enabled": bool(user_preference.get("enabled", True)),
                             "admin_notifications_enabled": not bool(admin_preference.get("suppressed", False)),
                             "latest": latest})

            settings = getattr(context, "settings", None)
            targets = bundle.get("control_targets")
            if settings is not None and callable(getattr(settings, "get", None)):
                targets = {suffix: settings.get("domain-watcher.control_target_" + suffix)
                           for suffix in ("a", "b", "c")}
            controls_configured = False
            if isinstance(targets, Mapping) and dns is not None and transport is not None:
                try:
                    ControlTargetsObservability(dns, transport, dict(targets),
                        timeout_seconds=(settings.get("domain-watcher.control_timeout_seconds", 3)
                                         if settings is not None else
                                         bundle.get("control_timeout_seconds", 3)))
                    controls_configured = True
                except (TypeError, ValueError):
                    controls_configured = False

            worker = repository.get_state("worker:probe") or {}
            last_completed = None
            try:
                if worker.get("last_completed_at"):
                    last_completed = datetime.fromisoformat(worker["last_completed_at"])
                    if last_completed.tzinfo is None:
                        last_completed = last_completed.replace(tzinfo=timezone.utc)
                worker_age = ((now - last_completed).total_seconds()
                              if last_completed is not None else None)
            except (TypeError, ValueError):
                worker_age = None
            schedule_declared = self._periodic_task_registered or callable(
                getattr(self._scheduler, "register_periodic", None))
            worker_available = worker.get("status") == "ok" and worker_age is not None and worker_age <= 150
            scheduler_active = bool(schedule_declared and worker_available and worker.get("task") == "probe")
            last_result = max((row["latest"] for row in rows if row["latest"] is not None),
                              key=lambda result: result.checked_at, default=None)
            recent_result = False
            if last_result is not None:
                monitor_for_result = next((row["monitor"] for row in rows
                    if row["monitor"].id == last_result.monitor_id), None)
                if monitor_for_result is not None:
                    try:
                        checked_at = last_result.checked_at
                        if checked_at.tzinfo is None:
                            checked_at = checked_at.replace(tzinfo=timezone.utc)
                        recent_result = (now - checked_at).total_seconds() <= (
                            2 * monitor_for_result.interval_seconds + monitor_for_result.timeout_seconds)
                    except (TypeError, ValueError):
                        recent_result = False
            fully_operational = bool(monitoring_ready and worker_available and scheduler_active
                and controls_configured and int(worker.get("healthy_controls", 0)) >= 2
                and len(monitors) > 0 and recent_result
                and last_result is not None and last_result.state in {"ONLINE", "OFFLINE"})
            status = {"plugin_active": True, "worker_available": worker_available,
                "scheduler_active": scheduler_active, "controls_configured": controls_configured,
                "healthy_controls": int(worker.get("healthy_controls", 0)),
                "monitor_count": len(monitors), "last_cycle": worker.get("last_completed_at"),
                "last_result": ({"state": last_result.state, "status_code": last_result.status_code,
                    "latency_ms": last_result.latency_ms, "checked_at": last_result.checked_at.isoformat(),
                    "error": last_result.error} if last_result else None),
                "fully_operational": fully_operational}

            if request.args.get("format") == "json" or "application/json" in request.headers.get("Accept", ""):
                return jsonify({"domains": [{**d.__dict__,
                    "resource_registry_published": resource_publication.get(d.id, False)} for d in domains],
                    "monitors": [{"id": r["monitor"].id, "domain": r["domain"].name,
                                  "state": r["state"], "incident": r["incident"],
                                  "status_code": r["code"],
                                  "latency_ms": r["latency"], "last_checked": r["checked"]} for r in rows],
                    "status": status, "operational": fully_operational})
            language = "en" if request.args.get("lang") == "en" else "pt"
            en = {
                "title":"Domainer — Domains", "operation":"Operational status", "plugin":"Plugin",
                "active":"Active", "inactive":"Inactive", "worker":"Worker", "available":"Available",
                "scheduler":"Scheduler", "controls":"Connectivity controls", "configured":"Configured",
                "not_configured":"Not configured", "monitor_count":"Monitors", "last_result":"Latest check",
                "partial":"Partial: monitoring is not fully operational until the worker, scheduler, three controls and a recent monitor result are confirmed.",
                "ready":"Monitoring is operating with a recent result.", "control_settings":"Control settings",
                "domains":"Domains", "monitors":"Monitors", "domain":"Domain", "account":"Account",
                "search_domains":"Search domains or clients", "all_accounts":"All clients",
                "visibility":"Visibility", "active_domains":"Active", "archived_domains":"Archived",
                "all_domains":"All domains", "domain_kind":"Domain category",
                "customer_domain":"Customer domain", "platform_domain":"Platform managed",
                "external_domain":"External monitoring only", "legacy_domain":"Unclassified",
                "choose_account":"Choose account", "verified":"Verified", "yes":"Yes", "no":"No",
                "archived":"Archived", "actions":"Actions", "add_domain":"Add demonstration domain",
                "add":"Add", "admin_domain_note":"Administrative registration does not prove DNS ownership.",
                "no_domain_service":"No account has an active Domain Watcher service: this domain will remain unassigned and will not be published to the Resource Registry.",
                "edit_domain":"Edit domain", "rename_note":"Changing the name resets DNS verification.",
                "associate":"Associate account", "unassigned":"Unassigned", "save":"Save", "archive":"Archive",
                "url":"URL", "state":"State", "latency":"Latency", "checked":"Last check",
                "history":"History", "incident":"Incident:", "incident_open":"Open",
                "incident_closed":"Closed", "incident_opened":"Opened", "incident_recovered":"Recovered",
                "incident_duration":"Duration", "disabled":"Disabled", "edit_monitor":"Edit monitor",
                "interval":"Interval (seconds)", "timeout":"Timeout (seconds)", "http_min":"Accepted HTTP minimum",
                "http_max":"Accepted HTTP maximum", "monitoring":"Monitoring", "enabled":"Enabled",
                "notification_preferences":"Notification preferences", "notifications":"Notifications",
                "create_monitor":"Create monitor", "add_monitor":"Create monitor", "maintenance":"Maintenance windows",
                "scope":"Scope", "all_monitors":"All monitors", "starts_utc":"Starts (UTC)",
                "ends_utc":"Ends (UTC)", "suppress_events":"Suppress incident events", "create":"Create",
                "monitor_label":"monitor", "suppress":"Events suppressed", "notify":"Events allowed",
                "unknown":"Unknown", "resource_registry":"Registry"}
            pt = {
                "title":"Domainer — Domínios", "operation":"Estado operacional", "plugin":"Plugin",
                "active":"Ativo", "inactive":"Inativo", "worker":"Worker", "available":"Disponível",
                "scheduler":"Scheduler", "controls":"Controlos de conectividade", "configured":"Configurados",
                "not_configured":"Por configurar", "monitor_count":"Monitores", "last_result":"Última verificação",
                "partial":"Parcial: a monitorização só é operacional com worker, scheduler, três controlos e um resultado recente confirmados.",
                "ready":"Monitorização ativa com um resultado recente.", "control_settings":"Configurar controlos",
                "domains":"Domínios", "monitors":"Monitores", "domain":"Domínio", "account":"Conta",
                "search_domains":"Pesquisar domínios ou clientes", "all_accounts":"Todos os clientes",
                "visibility":"Visibilidade", "active_domains":"Ativos", "archived_domains":"Arquivados",
                "all_domains":"Todos os domínios", "domain_kind":"Categoria do domínio",
                "customer_domain":"Domínio de cliente", "platform_domain":"Gerido pela plataforma",
                "external_domain":"Apenas monitorização externa", "legacy_domain":"Não classificado",
                "choose_account":"Escolher conta", "verified":"Verificado", "yes":"Sim", "no":"Não",
                "archived":"Arquivado", "actions":"Ações", "add_domain":"Adicionar domínio de demonstração",
                "add":"Adicionar", "admin_domain_note":"O registo administrativo não comprova a propriedade DNS.",
                "no_domain_service":"Nenhuma conta tem um serviço Domain Watcher ativo: este domínio ficará sem associação e não será publicado no Resource Registry.",
                "edit_domain":"Editar domínio", "rename_note":"Alterar o nome repõe a verificação DNS.",
                "associate":"Associar conta", "unassigned":"Sem associação", "save":"Guardar", "archive":"Arquivar",
                "url":"URL", "state":"Estado", "latency":"Latência", "checked":"Última verificação",
                "history":"Histórico", "incident":"Incidente:", "incident_open":"Aberto",
                "incident_closed":"Encerrado", "incident_opened":"Abertura", "incident_recovered":"Recuperação",
                "incident_duration":"Duração", "disabled":"Desativado", "edit_monitor":"Editar monitor",
                "interval":"Intervalo (segundos)", "timeout":"Timeout (segundos)", "http_min":"HTTP mínimo aceite",
                "http_max":"HTTP máximo aceite", "monitoring":"Monitorização", "enabled":"Ativo",
                "notification_preferences":"Preferências de notificações", "notifications":"Notificações",
                "create_monitor":"Criar monitor", "add_monitor":"Criar monitor", "maintenance":"Janelas de manutenção",
                "scope":"Âmbito", "all_monitors":"Todos os monitores", "starts_utc":"Início (UTC)",
                "ends_utc":"Fim (UTC)", "suppress_events":"Suprimir eventos de incidentes", "create":"Criar",
                "monitor_label":"monitor", "suppress":"Eventos suprimidos", "notify":"Eventos permitidos",
                "unknown":"Desconhecido", "resource_registry":"Resource Registry"}
            labels = en if language == "en" else pt
            csrf_factory = current_app.jinja_env.globals.get("core_csrf_token")
            csrf_token = csrf_factory() if callable(csrf_factory) else ""
            maintenance_windows = (monitor_repository.get_state("maintenance") or {}).get("windows", [])
            return render_template("domain_watcher_dashboard.html", lang=language, labels=labels, status=status,
                admin=admin, settings_url="/dashboard/admin/plugins/domain-watcher/settings",
                csrf_token=csrf_token, accounts=accounts, domains=domains, monitors=monitors, rows=rows,
                domain_query=query, account_filter=account_filter, visibility=visibility, kind_filter=kind_filter,
                resource_publication=resource_publication,
                manageable_domains=[domain for domain in domains if not domain.archived],
                maintenance_windows=maintenance_windows,
                **shared_shell_context(item, csrf_token),
                notices=__import__("flask").get_flashed_messages(with_categories=True))

        @bp.get("/")
        def index():
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
            return render_index(item)

        @bp.post("/domains/verification")
        @ownership_mutation
        def begin_verification():
            item, failure = authorized("domain-watcher:add")
            if failure: return failure
            data = request.get_json(silent=True) or {}
            if item.role == "superadmin": return jsonify(error="use_admin_registration"), 400
            try:
                account_id = active_account(item)
                challenge = domain_service.begin_verification(data.get("domain", ""), account_id)
                emit_event("domain_watcher.domain.verification_requested",
                    {"domain": challenge["domain"], "account_id": account_id,
                     "expires_at": challenge["expires_at"]},
                    "verification-request:" + challenge["domain"] + ":" + challenge["expires_at"])
                return jsonify(challenge), 201
            except (ValueError, TypeError) as exc: return jsonify(error=str(exc)), 400

        @bp.post("/domains/verification/confirm")
        @ownership_mutation
        def confirm_verification():
            item, failure = authorized("domain-watcher:add")
            if failure: return failure
            if dns is None: return jsonify(error="dns_adapter_unavailable"), 503
            data = request.get_json(silent=True) or {}
            try:
                account_id = active_account(item)
                if item.role != "superadmin" and not account_id:
                    audit.operation_denied("verification.confirm")
                    return jsonify(error="account_context_unavailable"), 403
                domain = domain_service.confirm_verification(data.get("domain", ""), account_id)
                service_id = provider_service_id(account_id)
                if service_id: register_domain_resource(domain, service_id)
                emit_event("domain_watcher.domain.verified",
                    {"domain_id": domain.id, "account_id": account_id}, "domain-verified:" + domain.id)
                return jsonify({"id": domain.id, "domain": domain.name, "verified": True}), 200
            except PermissionError as exc:
                audit.operation_denied("verification.confirm")
                return jsonify(error=str(exc)), 403
            except ValueError as exc: return jsonify(error=str(exc)), 409

            except ValueError as exc: return jsonify(error=str(exc)), 400

        @bp.post("/domains/<domain_id>/archive")
        @ownership_mutation
        def archive_domain(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            current = repository.get_domain(domain_id)
            if not can_access_domain(item, current): return jsonify(error="domain_unavailable"), 404
            try:
                if current.account_id:
                    register_domain_resource(current, provider_service_id(current.account_id))
                domain_service.archive(domain_id, account_id=active_account(item),
                                       superadmin=item.role == "superadmin")
                invalidate_domain_resource(domain_id)
                return mutation_response({"domain_id": domain_id, "archived": True},
                                         message="Domain archived")
            except PermissionError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/domains/<domain_id>/hosting")
        @ownership_mutation
        def associate_hosting(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if self._resources is None:
                return jsonify(error="resource_registry_unavailable"), 503
            domain = repository.get_domain(domain_id)
            if not can_access_domain(item, domain): return jsonify(error="domain_unavailable"), 404
            if not domain.verified: return jsonify(error="domain_unverified"), 409
            service_id = provider_service_id(domain.account_id)
            source_id = register_domain_resource(domain, service_id)
            if source_id is None: return jsonify(error="domain_resource_unavailable"), 503
            data = request.get_json(silent=True) or {}
            target_id = data.get("resource_id")
            if not isinstance(target_id, str) or not target_id:
                return jsonify(error="hosting_resource_id_required"), 400
            try:
                target = self._resources.get(target_id, permission="domain-watcher:manage")
                if (target is None or target.type != "hosting" or
                        target.account_id != domain.account_id):
                    return jsonify(error="hosting_resource_unavailable"), 404
                existing = self._resources.related(source_id, "domain-watcher.domain.hosted_on",
                    permission="domain-watcher:manage")
                if existing and all(resource.id != target_id for resource in existing):
                    return jsonify(error="domain_already_associated"), 409
                relation = self._resources.relate(source_id, "domain-watcher.domain.hosted_on", target_id)
                with repository.transaction():
                    repository.set_state("hosting-relation:" + domain.id, {
                        "status": "active", "resource_id": target_id,
                        "relation_id": relation.id})
                emit_event("domain_watcher.domain.hosting_associated",
                    {"domain_id": domain.id, "resource_id": target_id},
                    "domain-hosting:" + relation.id)
                return jsonify({"domain_id": domain.id, "resource_id": target_id,
                                "relation_id": relation.id}), 200
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.relation_failed", domain.id, exc)
                return jsonify(error="resource_relation_unavailable"), 503

        @bp.get("/domains/<domain_id>/hosting")
        @ownership_mutation
        def domain_hosting(domain_id):
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
            if self._resources is None: return jsonify(error="resource_registry_unavailable"), 503
            domain = repository.get_domain(domain_id)
            if not can_access_domain(item, domain): return jsonify(error="domain_unavailable"), 404
            source_id = register_domain_resource(domain, provider_service_id(domain.account_id))
            if source_id is None: return jsonify(error="domain_resource_unavailable"), 503
            try:
                rows = self._resources.related(source_id, "domain-watcher.domain.hosted_on",
                    permission="domain-watcher:view")
                return jsonify({"domain_id": domain.id, "resources": [
                    {"id": row.id, "type": row.type, "metadata": dict(row.metadata)}
                    for row in rows]})
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.relation_read_failed", domain.id, exc)
                return jsonify(error="resource_relation_unavailable"), 503

        @bp.delete("/domains/<domain_id>/hosting")
        @ownership_mutation
        def disassociate_hosting(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if self._resources is None: return jsonify(error="resource_registry_unavailable"), 503
            domain = repository.get_domain(domain_id)
            if not can_access_domain(item, domain): return jsonify(error="domain_unavailable"), 404
            source_id = register_domain_resource(domain, provider_service_id(domain.account_id))
            if source_id is None: return jsonify(error="domain_resource_unavailable"), 503
            link = repository.get_state("hosting-relation:" + domain.id) or {}
            if link.get("status") != "active" or not link.get("relation_id"):
                return jsonify(error="domain_hosting_not_associated"), 404
            try:
                rows = self._resources.related(source_id, "domain-watcher.domain.hosted_on",
                    permission="domain-watcher:manage")
                if not any(row.id == link.get("resource_id") for row in rows):
                    return jsonify(error="domain_hosting_relation_unavailable"), 409
                self._resources.unrelate(link["relation_id"])
                with repository.transaction():
                    repository.set_state("hosting-relation:" + domain.id, {"status": "unlinked"})
                emit_event("domain_watcher.domain.hosting_disassociated",
                    {"domain_id": domain.id, "resource_id": link["resource_id"]},
                    "domain-hosting-unlinked:" + link["relation_id"])
                return jsonify({"domain_id": domain.id, "disassociated": True}), 200
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.relation_revoke_failed", domain.id, exc)
                return jsonify(error="resource_relation_unavailable"), 503

        @bp.get("/hosting-resources")
        def hosting_resources():
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if self._resources is None: return jsonify(error="resource_registry_unavailable"), 503
            try:
                rows = self._resources.discover("hosting", permission="domain-watcher:manage")
                return jsonify({"resources": [{"id": row.id, "type": row.type,
                    "metadata": dict(row.metadata)} for row in rows]})
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.discovery_failed", "hosting", exc)
                return jsonify(error="hosting_discovery_unavailable"), 503

        @bp.post("/admin/domains")
        @ownership_mutation
        def admin_add():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("domain.register")
                return jsonify(error="forbidden"), 403
            data = request_data()
            account_id = data.get("account_id")
            if account_id == "": account_id = None
            if account_id is not None and (not isinstance(account_id, str) or
                    account_directory is None or not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            service_id = provider_service_id(account_id) if account_id is not None else None
            if account_id is not None and not service_id:
                return jsonify(error="domain_service_unavailable"), 409
            try:
                domain = domain_service.add_admin(data.get("domain", ""), account_id,
                    domain_kind=data.get("domain_kind") or None)
                resource_id = register_domain_resource(domain, service_id)
                if account_id is not None and resource_id is None:
                    domain_service.archive(domain.id, superadmin=True)
                    return jsonify(error="domain_resource_unavailable"), 503
                emit_event("domain_watcher.domain.registered",
                    {"domain_id": domain.id, "account_id": account_id, "method": "admin"},
                    "domain-registered:" + domain.id)
                return mutation_response({"id": domain.id, "domain": domain.name}, status=201,
                                         message="Domain registered")
            except ValueError as exc:
                if form_submission():
                    flash("The domain could not be registered. Check its name and whether it already exists.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 409

        @bp.post("/admin/domains/<domain_id>/edit")
        @ownership_mutation
        def admin_edit_domain(domain_id):
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("domain.rename")
                return jsonify(error="forbidden"), 403
            data = request_data()
            domain = repository.get_domain(domain_id)
            if domain is None or domain.archived: return jsonify(error="domain_unavailable"), 404
            try:
                updated = domain_service.rename(domain_id, data.get("domain", ""), superadmin=True)
                if updated.account_id:
                    resource_id = register_domain_resource(updated,
                        provider_service_id(updated.account_id))
                    if resource_id is None:
                        return jsonify(error="domain_resource_unavailable"), 503
                emit_event("domain_watcher.domain.renamed",
                    {"domain_id": updated.id, "verified": updated.verified},
                    f"domain-renamed:{updated.id}:{updated.updated_at.isoformat()}")
                return mutation_response({"id": updated.id, "domain": updated.name,
                                          "verified": updated.verified}, message="Domain updated")
            except (DomainConflict, ValueError) as exc:
                if form_submission():
                    flash("The domain could not be updated. Check its name and whether it already exists.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 409

        @bp.post("/admin/domains/<domain_id>/association")
        @ownership_mutation
        def admin_associate(domain_id):
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("domain.associate")
                return jsonify(error="forbidden"), 403
            data = request_data()
            account_id = data.get("account_id")
            if account_id == "": account_id = None
            if account_id is not None and (not isinstance(account_id, str) or
                    account_directory is None or not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            previous = repository.get_domain(domain_id)
            try:
                if account_id is not None and not provider_service_id(account_id):
                    return jsonify(error="domain_service_unavailable"), 409
                if previous and previous.account_id:
                    register_domain_resource(previous,
                        provider_service_id(previous.account_id))
                domain = (domain_service.disassociate(domain_id, superadmin=True)
                          if account_id is None else
                          domain_service.associate(domain_id, account_id, superadmin=True))
                if previous and previous.account_id:
                    invalidate_domain_resource(domain_id)
                if account_id is not None:
                    resource_id = register_domain_resource(domain, provider_service_id(account_id))
                    if resource_id is None:
                        return jsonify(error="domain_resource_unavailable"), 503
                emit_event("domain_watcher.domain.associated",
                    {"domain_id": domain.id, "account_id": account_id},
                    f"domain-association:{domain.id}:{domain.updated_at.isoformat()}")
                return mutation_response({"domain_id": domain.id, "account_id": domain.account_id},
                                         message="Account association updated")
            except ValueError as exc:
                if form_submission():
                    flash("The account association could not be changed.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 404

        @bp.post("/admin/domains/<domain_id>/archive")
        @ownership_mutation
        def admin_archive(domain_id):
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("domain.archive")
                return jsonify(error="forbidden"), 403
            domain = repository.get_domain(domain_id)
            try:
                if domain is not None and domain.account_id:
                    register_domain_resource(domain,
                        provider_service_id(domain.account_id))
                domain_service.archive(domain_id, superadmin=True)
                if domain is not None:
                    invalidate_domain_resource(domain.id)
                emit_event("domain_watcher.domain.archived", {"domain_id": domain_id},
                    "domain-archived:" + domain_id)
                return mutation_response({"domain_id": domain_id, "archived": True},
                                         message="Domain archived")
            except PermissionError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/admin/monitor/run-once")
        def admin_run_once():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("probe.run", "monitor")
                return jsonify(error="forbidden"), 403
            if engine is None: return jsonify(error="monitoring_adapters_unavailable"), 503
            return jsonify({"results": [r.__dict__ for r in engine.run_once()]}), 200

        @bp.post("/domains/<domain_id>/monitors")
        def create_monitor(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if monitor_service is None: return jsonify(error="monitor_store_unavailable"), 503
            domain = repository.get_domain(domain_id)
            if not can_access_domain(item, domain): return jsonify(error="domain_unavailable"), 404
            if domain.archived: return jsonify(error="domain_unavailable"), 404
            data = request_data()
            try:
                monitor = monitor_service.create(domain_id, data.get("url", ""),
                    interval_seconds=data.get("interval_seconds", 60),
                    timeout_seconds=data.get("timeout_seconds", 10),
                    accepted_status_min=data.get("accepted_status_min", 200),
                    accepted_status_max=data.get("accepted_status_max", 399))
                emit_event("domain_watcher.monitor.created", {"monitor_id": monitor.id,
                    "domain_id": domain_id}, "monitor-created:" + monitor.id)
                return mutation_response(monitor.__dict__, status=201, message="Monitor created")
            except (TypeError, ValueError) as exc:
                if form_submission():
                    flash("The monitor settings are invalid or the URL is not allowed.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 400

        @bp.post("/monitors/<monitor_id>/edit")
        def edit_monitor(monitor_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if monitor_service is None: return jsonify(error="monitor_store_unavailable"), 503
            current = monitor_repository.get_monitor(monitor_id)
            domain = repository.get_domain(current.domain_id) if current else None
            if current is None or not can_access_domain(item, domain) or domain.archived:
                return jsonify(error="monitor_unavailable"), 404
            data = request_data()
            try:
                updated = monitor_service.update(monitor_id, data.get("url", current.url),
                    interval_seconds=data.get("interval_seconds", current.interval_seconds),
                    timeout_seconds=data.get("timeout_seconds", current.timeout_seconds),
                    accepted_status_min=data.get("accepted_status_min", current.accepted_status_min),
                    accepted_status_max=data.get("accepted_status_max", current.accepted_status_max),
                    enabled=bool_value(data.get("enabled"), default=current.enabled))
                emit_event("domain_watcher.monitor.updated", {"monitor_id": monitor_id,
                    "domain_id": domain.id, "enabled": updated.enabled},
                    f"monitor-updated:{monitor_id}:{uuid.uuid4().hex}")
                return mutation_response(updated.__dict__, message="Monitor updated")
            except (TypeError, ValueError) as exc:
                if form_submission():
                    flash("The monitor settings are invalid or the URL is not allowed.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 400

        @bp.get("/monitors/<monitor_id>/history")
        def monitor_history(monitor_id):
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
            if not monitoring_ready: return jsonify(error="monitoring_adapters_unavailable"), 503
            monitor = monitor_repository.get_monitor(monitor_id)
            domain = repository.get_domain(monitor.domain_id) if monitor else None
            if not monitor or not can_access_domain(item, domain):
                return jsonify(error="monitor_unavailable"), 404
            incident_state = monitor_repository.get_state("incident:" + monitor_id) or {}
            incident = _incident_summary(incident_state, clock.now())
            pending_events = getattr(monitor_repository, "pending_events", None)
            outbox = []
            if callable(pending_events):
                try:
                    outbox = [{"event_type": event.get("event_type"),
                        "idempotency_key": event.get("idempotency_key"),
                        "attempts": event.get("attempts", 0)}
                        for event in pending_events()
                        if event.get("payload", {}).get("monitor_id") == monitor_id]
                except Exception:
                    outbox = []
            results = monitor_repository.results(monitor_id)
            if (request.args.get("format") == "html" or
                    (request.args.get("format") != "json" and
                     request.accept_mimetypes.best == "text/html")):
                language = "en" if request.args.get("lang") == "en" else "pt"
                labels = ({"title": "Monitor history", "incident": "Incident",
                           "open": "Open", "closed": "Closed", "none": "No incident",
                           "opened": "Opened", "recovered": "Recovered", "duration": "Duration",
                           "checked": "Checked (UTC)", "state": "State", "http": "HTTP",
                           "latency": "Latency", "error": "Error", "outbox": "Pending outbox",
                           "event_type": "Event", "key": "Idempotency key", "attempts": "Attempts",
                           "dashboard": "Dashboard"} if language == "en" else
                          {"title": "Histórico do monitor", "incident": "Incidente",
                           "open": "Aberto", "closed": "Encerrado", "none": "Sem incidente",
                           "opened": "Abertura", "recovered": "Recuperação", "duration": "Duração",
                           "checked": "Verificado (UTC)", "state": "Estado", "http": "HTTP",
                           "latency": "Latência", "error": "Erro", "outbox": "Outbox pendente",
                           "event_type": "Evento", "key": "Chave de idempotência", "attempts": "Tentativas",
                           "dashboard": "Dashboard"})
                csrf_factory = current_app.jinja_env.globals.get("core_csrf_token")
                return render_template("domain_watcher_history.html", lang=language,
                    labels=labels, monitor=monitor, domain=domain, incident=incident,
                    results=results, outbox=outbox,
                    **shared_shell_context(item, csrf_factory() if callable(csrf_factory) else ""))
            return jsonify({"monitor_id": monitor_id,
                            "results": [r.__dict__ for r in results],
                            "incident": incident, "pending_outbox_events": outbox})

        @bp.post("/preferences/<scope>")
        def set_preference(scope):
            item, failure = authorized("domain-watcher:preferences")
            if failure: return failure
            if preferences is None: return jsonify(error="preferences_store_unavailable"), 503
            data = request_data()
            administrative = bool_value(data.get("administrative"), default=False)
            if not administrative:
                return jsonify(error="use_atlas_notification_preferences"), 409
            if item.role != "superadmin":
                audit.operation_denied("notification.preference")
                return jsonify(error="forbidden"), 403
            enabled = bool_value(data.get("enabled"), default=None)
            if not isinstance(enabled, bool): return jsonify(error="enabled_boolean_required"), 400
            if administrative: preferences.set_admin_suppressed(scope, not enabled)
            else: preferences.set_user_enabled(item.subject_id, scope, enabled)
            emit_event("domain_watcher.notification.preference_changed",
                {"scope": scope, "enabled": enabled, "administrative": administrative},
                "notification-preference:" + uuid.uuid4().hex)
            return mutation_response({"scope": scope, "enabled": enabled},
                                     message="Notification preferences saved")

        @bp.post("/admin/maintenance")
        def create_maintenance():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("maintenance.create", "configuration")
                return jsonify(error="forbidden"), 403
            if maintenance is None: return jsonify(error="maintenance_store_unavailable"), 503
            data = request_data()
            try:
                starts_at = datetime.fromisoformat(data["starts_at"])
                ends_at = datetime.fromisoformat(data["ends_at"])
                if starts_at.tzinfo is None: starts_at = starts_at.replace(tzinfo=timezone.utc)
                if ends_at.tzinfo is None: ends_at = ends_at.replace(tzinfo=timezone.utc)
                window = maintenance.create(data.get("scope", ""),
                    starts_at, ends_at,
                    suppress_incident_events=bool_value(data.get("suppress_incident_events"), default=True))
                emit_event("domain_watcher.maintenance.created", {"window_id": window.id,
                    "scope": window.scope, "starts_at": window.starts_at.isoformat(),
                    "ends_at": window.ends_at.isoformat()}, "maintenance-created:" + window.id)
                return mutation_response(window.__dict__, status=201, message="Maintenance window created")
            except (KeyError, TypeError, ValueError) as exc:
                if form_submission():
                    flash("The maintenance window has invalid dates or scope.", "error")
                    return redirect(url_for("domain_watcher.index"), code=303)
                return jsonify(error=str(exc)), 400

        @bp.get("/admin/migration/status")
        def migration_status():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.status")
                return jsonify(error="forbidden"), 403
            return jsonify({"port_available": self._migration_adapter is not None,
                            "writer": writer_gate.status()}), 200

        @bp.post("/admin/migration/freeze")
        def migration_freeze():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.freeze")
                return jsonify(error="forbidden"), 403
            if self._migration_adapter is None:
                return jsonify(error="domain_migration_port_unavailable"), 503
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping):
                return jsonify(error="operation_id_required"), 400
            operation_id = data.get("operation_id")
            try:
                writer_gate.freeze_local(operation_id)
                ack = writer_gate.acknowledge_freeze(self._migration_adapter, operation_id)
            except DomainWriterConflict as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.freeze_ack", "configuration")
                return jsonify(error="domain_migration_ack_unavailable",
                               local_writer_state=writer_gate.status()), 503
            audit.configuration_changed("migration.freeze", "domain_inventory", operation_id)
            return jsonify({"writer": writer_gate.status(), "core_ack": ack}), 200

        @bp.post("/admin/migration/unfreeze")
        def migration_unfreeze():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.unfreeze")
                return jsonify(error="forbidden"), 403
            if self._migration_adapter is None:
                return jsonify(error="domain_migration_port_unavailable"), 503
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping):
                return jsonify(error="operation_id_required"), 400
            try:
                ack = writer_gate.unfreeze(self._migration_adapter,
                    data.get("operation_id"), confirmation=data.get("confirmation"))
            except DomainWriterConflict as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.unfreeze_ack", "configuration")
                return jsonify(error="domain_migration_ack_unavailable",
                               local_writer_state=writer_gate.status()), 503
            audit.configuration_changed("migration.unfreeze", "domain_inventory",
                                        data.get("operation_id"))
            return jsonify({"writer": writer_gate.status(), "core_ack": ack}), 200

        @bp.post("/admin/migration/dry-run")
        def migration_dry_run():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.dry_run")
                return jsonify(error="forbidden"), 403
            if self._migration_adapter is None:
                return jsonify(error="domain_migration_port_unavailable"), 503
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping):
                return jsonify(error="snapshot_request_required"), 400
            operation_id, snapshot_id = data.get("operation_id"), data.get("snapshot_id")
            try:
                with writer_gate.read_frozen(operation_id):
                    plugin_snapshot = build_local_plugin_snapshot(repository,
                        monitor_repository, operation_id=operation_id)
                atlas_snapshot = self._migration_adapter.load_snapshot(
                    snapshot_id=snapshot_id, operation_id=operation_id)
                with writer_gate.read_frozen(operation_id):
                    if (repository.get_state("domain-migration:writer-state") or {}).get(
                            "operation_id") != operation_id:
                        raise DomainWriterConflict("domain_migration_freeze_mismatch")
                result = run_dry_run(atlas_snapshot, plugin_snapshot,
                                     operation_id=operation_id)
            except DomainWriterConflict as exc:
                return jsonify(error=str(exc)), 409
            except SnapshotIntegrityError as exc:
                return jsonify(error=str(exc)), 409
            except ValueError as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.dry_run", "configuration")
                return jsonify(error="domain_migration_snapshot_unavailable"), 503
            audit.configuration_changed("migration.dry_run", "domain_inventory", operation_id)
            # This route is Superadmin-only. Crosswalk rows are explicit review
            # proposals; no staging/import or parity acknowledgement is done.
            response = result.safe_dict()
            response["crosswalk_proposals"] = list(result.crosswalk_proposals)
            return jsonify(response), 200

        @bp.post("/admin/migration/plan")
        def migration_plan():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.plan")
                return jsonify(error="forbidden"), 403
            if self._migration_adapter is None or self._import_manager is None:
                return jsonify(error="domain_migration_port_unavailable"), 503
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping): return jsonify(error="snapshot_request_required"), 400
            operation_id, snapshot_id = data.get("operation_id"), data.get("snapshot_id")
            try:
                with writer_gate.read_frozen(operation_id):
                    local = build_local_plugin_snapshot(repository, monitor_repository,
                        operation_id=operation_id)
                atlas = self._migration_adapter.load_snapshot(snapshot_id=snapshot_id,
                                                               operation_id=operation_id)
                proposal = self._import_manager.propose(atlas, local)
            except DomainImportError as exc:
                return jsonify(error=str(exc)), 409
            except (DomainWriterConflict, SnapshotIntegrityError, ValueError) as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.plan", "configuration")
                return jsonify(error="domain_migration_plan_unavailable"), 503
            audit.configuration_changed("migration.plan", "domain_inventory", operation_id)
            return jsonify({**proposal.safe_dict(), "candidate_domains": [
                {"domain": row["canonical_domain"], "account_id": row["account_id"],
                 "target_id": row["target_domain_id"], "operation": row["operation"]}
                for row in proposal.candidates]}), 200

        @bp.post("/admin/migration/approve")
        def migration_approve():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.approve")
                return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping): return jsonify(error="plan_digest_required"), 400
            try:
                # The host independently loads and validates the immutable
                # plan before recording the Superadmin approval. Plugin-local
                # approval alone is never sufficient to import or cut over.
                self._migration_adapter.port.approve_import_plan(
                    operation_id=data.get("operation_id"),
                    snapshot_id=data.get("snapshot_id"),
                    plan_digest=data.get("plan_digest"))
                result = self._import_manager.approve(data.get("plan_digest"),
                    operation_id=data.get("operation_id"), actor_id=item.subject_id)
            except DomainImportError as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.approve", "configuration")
                return jsonify(error="domain_migration_plan_unavailable"), 503
            audit.configuration_changed("migration.approve", "domain_inventory",
                                        data.get("operation_id"))
            return jsonify(result), 200

        @bp.post("/admin/migration/import")
        def migration_import():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.import")
                return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping): return jsonify(error="plan_digest_required"), 400
            try:
                self._migration_adapter.port.assert_import_plan_approved(
                    operation_id=data.get("operation_id"),
                    snapshot_id=data.get("snapshot_id"),
                    plan_digest=data.get("plan_digest"))
                result = self._import_manager.import_approved(data.get("plan_digest"),
                    operation_id=data.get("operation_id"))
                verification = self._migration_adapter.port.verify_import(
                    operation_id=data.get("operation_id"),
                    snapshot_id=data.get("snapshot_id"),
                    plan_digest=data.get("plan_digest"))
            except DomainImportError as exc:
                audit.operation_failed("migration.import", "configuration")
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.import", "host_verification")
                return jsonify(error="domain_migration_import_verification_required"), 409
            audit.configuration_changed("migration.import", "domain_inventory",
                                        data.get("operation_id"))
            return jsonify({**result, "host_parity": verification}), 200

        @bp.post("/admin/migration/recover")
        def migration_recover():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.recover")
                return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping): return jsonify(error="plan_digest_required"), 400
            try:
                result = self._import_manager.recover_interrupted(data.get("plan_digest"),
                    operation_id=data.get("operation_id"))
            except DomainImportError as exc:
                return jsonify(error=str(exc)), 409
            return jsonify(result), 200

        @bp.post("/admin/migration/rollback")
        def migration_rollback():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin":
                audit.operation_denied("migration.rollback")
                return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True)
            if not isinstance(data, Mapping): return jsonify(error="plan_digest_required"), 400
            if data.get("confirmation") != "ROLLBACK_DOMAIN_IMPORT":
                return jsonify(error="domain_migration_confirmation_required"), 400
            if self._migration_adapter is None:
                return jsonify(error="domain_migration_port_unavailable"), 503
            try:
                self._migration_adapter.port.assert_import_plan_approved(
                    operation_id=data.get("operation_id"),
                    snapshot_id=data.get("snapshot_id"),
                    plan_digest=data.get("plan_digest"))
                result = self._import_manager.rollback_import(data.get("plan_digest"),
                    operation_id=data.get("operation_id"))
                self._migration_adapter.port.record_import_rollback(
                    operation_id=data.get("operation_id"),
                    snapshot_id=data.get("snapshot_id"),
                    plan_digest=data.get("plan_digest"))
            except DomainImportError as exc:
                return jsonify(error=str(exc)), 409
            except Exception:
                audit.operation_failed("migration.rollback", "configuration")
                return jsonify(error="domain_migration_rollback_unavailable"), 503
            audit.configuration_changed("migration.rollback", "domain_inventory",
                                        data.get("operation_id"))
            return jsonify(result), 200

        context.add_blueprint(bp, url_prefix="/domain-watcher", policies={
            "index": {"GET": "domain-watcher:view"},
            "begin_verification": {"POST": "domain-watcher:add"},
            "confirm_verification": {"POST": "domain-watcher:add"},
            "archive_domain": {"POST": "domain-watcher:manage"},
            "associate_hosting": {"POST": "domain-watcher:manage"},
            "domain_hosting": {"GET": "domain-watcher:view"},
            "disassociate_hosting": {"DELETE": "domain-watcher:manage"},
            "hosting_resources": {"GET": "domain-watcher:manage"},
            "admin_add": {"POST": "domain-watcher:admin"},
            "admin_edit_domain": {"POST": "domain-watcher:admin"},
            "admin_associate": {"POST": "domain-watcher:admin"},
            "admin_archive": {"POST": "domain-watcher:admin"},
            "admin_run_once": {"POST": "domain-watcher:admin"},
            "migration_status": {"GET": "domain-watcher:admin"},
            "migration_freeze": {"POST": "domain-watcher:admin"},
            "migration_unfreeze": {"POST": "domain-watcher:admin"},
            "migration_dry_run": {"POST": "domain-watcher:admin"},
            "migration_plan": {"POST": "domain-watcher:admin"},
            "migration_approve": {"POST": "domain-watcher:admin"},
            "migration_import": {"POST": "domain-watcher:admin"},
            "migration_recover": {"POST": "domain-watcher:admin"},
            "migration_rollback": {"POST": "domain-watcher:admin"},
            "create_monitor": {"POST": "domain-watcher:manage"},
            "edit_monitor": {"POST": "domain-watcher:manage"},
            "monitor_history": {"GET": "domain-watcher:view"},
            "set_preference": {"POST": "domain-watcher:preferences"},
            "create_maintenance": {"POST": "domain-watcher:admin"},
        })
        context.add_menu_item({"key": "domain-watcher.home",
            "label": {"pt": "Domainer — Domínios", "en": "Domainer — Domains"},
            "endpoint": "domain_watcher.index", "permission": "domain-watcher:view"})

    def initialize(self, context):
        for repository in self._repositories_to_initialize:
            repository.initialize_schema()
        # Legacy adapter is supported only when the Core has no declarative task API.
        if (not self._periodic_task_registered and self._scheduler is not None
                and self._engine is not None):
            interval = int(context.config.get("interval_seconds", 60))
            if not 30 <= interval <= 86400:
                raise DomainWatcherCompatibilityError("invalid monitor interval")
            register = getattr(self._scheduler, "register_periodic", None)
            if not callable(register):
                raise DomainWatcherCompatibilityError("scheduler port is incompatible")
            register("domain-watcher.probe", interval, self._run_periodic_probe)
        return None

    def _run_periodic_probe(self):
        if self._engine is None:
            raise DomainWatcherCompatibilityError("monitor engine unavailable")
        if self._repository is None or self._clock is None:
            raise DomainWatcherCompatibilityError("worker heartbeat storage unavailable")
        started = self._clock.now()
        prior = self._repository.get_state("worker:probe") or {}
        running = {**prior, "task": "probe", "status": "running",
                   "last_started_at": started.isoformat()}
        self._repository.set_state("worker:probe", running)
        try:
            results = self._engine.run_once()
        except Exception as exc:
            failed = {**running, "status": "error", "error_type": type(exc).__name__,
                      "last_completed_at": self._clock.now().isoformat(),
                      "controls": dict(self._engine.last_controls)}
            failed["healthy_controls"] = sum(failed["controls"].values())
            failed["control_count"] = len(failed["controls"])
            self._repository.set_state("worker:probe", failed)
            raise
        completed = self._clock.now()
        controls = dict(self._engine.last_controls)
        self._repository.set_state("worker:probe", {**running, "status": "ok",
            "last_completed_at": completed.isoformat(), "result_count": len(results),
            "healthy_controls": sum(controls.values()), "control_count": len(controls),
            "controls": controls, "error_type": None})
        return results

    def shutdown(self, context):
        self._services = None
        self._engine = None
        self._scheduler = None
        self._resources = None
        self._resource_ids = {}
        self._resource_revisions = {}
        self._repositories_to_initialize = ()
        self._periodic_task_registered = False
        self._repository = None
        self._clock = None
        self._writer_gate = None
        self._migration_adapter = None
        self._import_manager = None
        self._ownership_read_facade = None

    def verify_import(self, operation_id, snapshot_id, plan_digest):
        """Narrow host-invoked callback; host must bind this instance to its approved wheel."""
        if self._import_manager is None:
            raise DomainImportError("domain_migration_import_adapter_unavailable")
        return self._import_manager.verify_import(operation_id, snapshot_id, plan_digest)

    def migration_import_plan(self, plan_digest):
        """Host-only readback for independent Core plan validation."""
        if self._import_manager is None:
            raise DomainImportError("domain_migration_import_adapter_unavailable")
        return self._import_manager.migration_import_plan(plan_digest)

    def migration_import_state(self, plan_digest):
        """Host-only lifecycle state for the matching immutable import plan."""
        if self._import_manager is None:
            raise DomainImportError("domain_migration_import_adapter_unavailable")
        return self._import_manager.import_state(plan_digest)

    def migration_writer_state(self):
        """Host-only read of the durable writer gate state."""
        if self._writer_gate is None:
            raise DomainImportError("domain_migration_import_adapter_unavailable")
        return self._writer_gate.status()

    def domain_ownership_provider(self):
        """Host-facing Core compatibility provider; no HTTP route exposes it."""
        if self._ownership_read_facade is None:
            raise DomainImportError("domain_ownership_provider_unavailable")
        return self._ownership_read_facade

def create_plugin(): return DomainWatcherPlugin()
