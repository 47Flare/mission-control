"""Official SDK v1 lifecycle adapter for Domain Watcher."""
from __future__ import annotations

from collections.abc import Mapping
from importlib.resources import files
from datetime import datetime
import uuid
from dataclasses import asdict
from flask import Blueprint, jsonify, render_template_string, request

from .domains import DomainService
from .monitoring import (ControlTargetsObservability, MonitorEngine,
                         SettingsControlTargetsObservability)
from .monitor_admin import MaintenanceService, MonitorService
from .preferences import NotificationPreferences
from .contracts import MonitorRepository, RESOURCE_TYPE_DOMAIN
from .core_adapters import CoreAccountDirectoryAdapter
from .sqlite_store import SQLiteDomainWatcherStore
from .dns_resolver import DNSResolutionError, SystemDNSResolver
from .security import PinnedHTTPTransport


class DomainWatcherCompatibilityError(RuntimeError): pass


class _SystemClock:
    def now(self):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc)


def _valid(port, methods):
    return all(callable(getattr(port, name, None)) for name in methods)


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
        observability, events = bundle.get("observability"), bundle.get("events")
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
                    timeout_seconds=bundle.get("control_timeout_seconds", 3))
        clock = bundle.get("clock") or _SystemClock()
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
        self._repositories_to_initialize = tuple({id(repo): repo for repo in
            (repository, monitor_repository) if repo is not None and
            callable(getattr(repo, "initialize_schema", None))}.values())
        domain_service = DomainService(repository, dns, clock)
        monitor_service = MonitorService(monitor_repository) if monitor_store_ready else None
        maintenance = MaintenanceService(monitor_repository) if monitor_store_ready else None
        preferences = NotificationPreferences(monitor_repository) if monitor_store_ready else None
        monitoring_ready = monitor_store_ready and all((dns, transport, observability))
        engine = (MonitorEngine(monitor_repository, dns, transport, observability, events, clock, maintenance)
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
        bp = Blueprint("domain_watcher", __name__, root_path=str(files(__package__)))

        def identity():
            item = context.services.identity.current_identity()
            if item is None or not item.authenticated: return None
            return item

        def emit_event(event_type, payload, key):
            if events is not None:
                events.emit(event_type, payload, key)
            else:
                context.services.audit.emit(event_type, {**payload, "event_key": key})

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

        def audit_resource_error(event, resource_id, exc):
            context.services.audit.emit(event,
                {"resource_id": resource_id, "error": type(exc).__name__})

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
                return resource.id
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.publish_failed", domain.id, exc)
                return None

        def invalidate_domain_resource(domain_id):
            resource_id = self._resource_ids.get(domain_id)
            revision = self._resource_revisions.get(domain_id)
            if self._resources is None or resource_id is None or revision is None:
                return
            try:
                self._resources.invalidate(resource_id, expected_revision=revision)
                self._resource_ids.pop(domain_id, None)
                self._resource_revisions.pop(domain_id, None)
            except Exception as exc:
                audit_resource_error("domain_watcher.resource.invalidate_failed", domain_id, exc)

        def provider_service_id(account_id):
            lookup = getattr(account_directory, "service_id", None)
            if not account_id or not callable(lookup):
                return None
            return lookup(account_id, "domain-watcher")

        def render_index(item):
            admin = item.role == "superadmin"
            domains = domain_service.list_for(active_account(item), superadmin=admin)
            domain_ids = {d.id for d in domains}
            monitors = ([m for m in monitor_repository.list_monitors() if m.domain_id in domain_ids]
                        if monitoring_ready else [])
            rows = []
            for monitor in monitors:
                history = monitor_repository.results(monitor.id, limit=1)
                latest = history[-1] if history else None
                state = monitor_repository.get_state("incident:" + monitor.id) or {}
                rows.append({"monitor": monitor, "domain": repository.get_domain(monitor.domain_id),
                             "state": state.get("state", "UNKNOWN"),
                             "code": latest.status_code if latest else None,
                             "latency": latest.latency_ms if latest else None,
                             "checked": latest.checked_at.isoformat() if latest else "—"})
            if request.args.get("format") == "json" or "application/json" in request.headers.get("Accept", ""):
                return jsonify({"domains": [d.__dict__ for d in domains],
                    "monitors": [{"id": r["monitor"].id, "domain": r["domain"].name,
                                  "state": r["state"], "status_code": r["code"],
                                  "latency_ms": r["latency"], "last_checked": r["checked"]} for r in rows],
                    "operational": False})
            language = "en" if request.args.get("lang") == "en" else "pt"
            labels = ({"title": "Domains and monitoring", "domains": "Domains", "monitors": "Monitors",
                       "domain": "Domain", "client": "Account", "state": "State", "url": "URL",
                       "http": "HTTP", "latency": "Latency", "checked": "Last check",
                       "history": "History", "verified": "Verified", "unverified": "Unverified",
                       "unavailable": "Monitoring adapters or scheduler are not operational."}
                      if language == "en" else
                      {"title": "Domínios e monitorização", "domains": "Domínios", "monitors": "Monitores",
                       "domain": "Domínio", "client": "Conta", "state": "Estado", "url": "URL",
                       "http": "HTTP", "latency": "Latência", "checked": "Última verificação",
                       "history": "Histórico", "verified": "Verificado", "unverified": "Por verificar",
                       "unavailable": "Os adapters de monitorização ou o scheduler ainda não estão operacionais."})
            return render_template_string("""<!doctype html><html lang="{{ lang }}"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ labels.title }} · 47Flare</title><style>
body{font:16px system-ui,sans-serif;margin:0;background:#f4f6f8;color:#18212b}main{max-width:1100px;margin:auto;padding:1.25rem}
h1{font-size:1.6rem}.note{padding:.8rem 1rem;border-left:4px solid #c58a16;background:#fff8e6;border-radius:.4rem}
section{background:white;margin:1rem 0;padding:1rem;border-radius:.6rem;box-shadow:0 1px 5px #15202b18}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:650px}th,td{text-align:left;padding:.65rem;border-bottom:1px solid #e6eaee}
.state{font-weight:700}.ONLINE{color:#147847}.OFFLINE{color:#b42318}.UNKNOWN,.PAUSED{color:#8a6100}
a{color:#135f9b}@media(max-width:600px){main{padding:.75rem}section{padding:.7rem}}
</style></head><body><main><header><h1>{{ labels.title }}</h1><nav><a href="?lang=pt">PT</a> · <a href="?lang=en">EN</a></nav></header>
<p class="note">{{ labels.unavailable }}</p><section><h2>{{ labels.domains }} ({{ domains|length }})</h2>
<div class="scroll"><table><thead><tr><th>{{ labels.domain }}</th><th>{{ labels.client }}</th><th>{{ labels.verified }}</th></tr></thead><tbody>
{% for d in domains %}<tr><td>{{ d.name }}</td><td>{{ d.account_id or '—' }}</td><td>{{ labels.verified if d.verified else labels.unverified }}</td></tr>
{% else %}<tr><td colspan="3">—</td></tr>{% endfor %}</tbody></table></div></section>
<section><h2>{{ labels.monitors }} ({{ rows|length }})</h2><div class="scroll"><table><thead><tr><th>{{ labels.domain }}</th><th>{{ labels.url }}</th><th>{{ labels.state }}</th><th>{{ labels.http }}</th><th>{{ labels.latency }}</th><th>{{ labels.checked }}</th><th>{{ labels.history }}</th></tr></thead><tbody>
{% for r in rows %}<tr><td>{{ r.domain.name if r.domain else '—' }}</td><td>{{ r.monitor.url }}</td><td class="state {{ r.state }}">{{ r.state }}</td><td>{{ r.code or '—' }}</td><td>{{ (r.latency|string + ' ms') if r.latency is not none else '—' }}</td><td>{{ r.checked }}</td><td><a href="{{ url_for('domain_watcher.monitor_history', monitor_id=r.monitor.id) }}">{{ labels.history }}</a></td></tr>
{% else %}<tr><td colspan="7">—</td></tr>{% endfor %}</tbody></table></div></section></main></body></html>""",
                lang=language, labels=labels, domains=domains, rows=rows)

        @bp.get("/")
        def index():
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
            return render_index(item)

        @bp.post("/domains/verification")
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
        def confirm_verification():
            item, failure = authorized("domain-watcher:add")
            if failure: return failure
            if dns is None: return jsonify(error="dns_adapter_unavailable"), 503
            data = request.get_json(silent=True) or {}
            try:
                account_id = active_account(item)
                if item.role != "superadmin" and not account_id:
                    return jsonify(error="account_context_unavailable"), 403
                domain = domain_service.confirm_verification(data.get("domain", ""), account_id)
                service_id = provider_service_id(account_id)
                if service_id: register_domain_resource(domain, service_id)
                emit_event("domain_watcher.domain.verified",
                    {"domain_id": domain.id, "account_id": account_id}, "domain-verified:" + domain.id)
                return jsonify({"id": domain.id, "domain": domain.name, "verified": True}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 403
            except ValueError as exc: return jsonify(error=str(exc)), 409

            except ValueError as exc: return jsonify(error=str(exc)), 400

        @bp.post("/domains/<domain_id>/archive")
        def archive_domain(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            current = repository.get_domain(domain_id)
            if not can_access_domain(item, current): return jsonify(error="domain_unavailable"), 404
            try:
                domain_service.archive(domain_id, account_id=active_account(item),
                                       superadmin=item.role == "superadmin")
                invalidate_domain_resource(domain_id)
                return jsonify({"domain_id": domain_id, "archived": True}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/domains/<domain_id>/hosting")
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
        def admin_add():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            account_id = data.get("account_id")
            if account_id is not None and (not isinstance(account_id, str) or
                    account_directory is None or not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            try:
                domain = domain_service.add_admin(data.get("domain", ""), account_id)
                register_domain_resource(domain, provider_service_id(account_id))
                emit_event("domain_watcher.domain.registered",
                    {"domain_id": domain.id, "account_id": account_id, "method": "admin"},
                    "domain-registered:" + domain.id)
                return jsonify({"id": domain.id, "domain": domain.name}), 201
            except ValueError as exc: return jsonify(error=str(exc)), 409

        @bp.post("/admin/domains/<domain_id>/association")
        def admin_associate(domain_id):
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            account_id = data.get("account_id")
            if account_id is not None and (not isinstance(account_id, str) or
                    account_directory is None or not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            previous = repository.get_domain(domain_id)
            try:
                domain = (domain_service.disassociate(domain_id, superadmin=True)
                          if account_id is None else
                          domain_service.associate(domain_id, account_id, superadmin=True))
                if previous and previous.account_id:
                    invalidate_domain_resource(domain_id)
                if account_id is not None:
                    register_domain_resource(domain, provider_service_id(account_id))
                emit_event("domain_watcher.domain.associated",
                    {"domain_id": domain.id, "account_id": account_id},
                    f"domain-association:{domain.id}:{domain.updated_at.isoformat()}")
                return jsonify({"domain_id": domain.id, "account_id": domain.account_id}), 200
            except ValueError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/admin/domains/<domain_id>/archive")
        def admin_archive(domain_id):
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            domain = repository.get_domain(domain_id)
            try:
                domain_service.archive(domain_id, superadmin=True)
                if domain is not None:
                    invalidate_domain_resource(domain.id)
                emit_event("domain_watcher.domain.archived", {"domain_id": domain_id},
                    "domain-archived:" + domain_id)
                return jsonify({"domain_id": domain_id, "archived": True}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/admin/monitor/run-once")
        def admin_run_once():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            if engine is None: return jsonify(error="monitoring_adapters_unavailable"), 503
            return jsonify({"results": [r.__dict__ for r in engine.run_once()]}), 200

        @bp.post("/domains/<domain_id>/monitors")
        def create_monitor(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            if monitor_service is None: return jsonify(error="monitor_store_unavailable"), 503
            domain = repository.get_domain(domain_id)
            if not can_access_domain(item, domain): return jsonify(error="domain_unavailable"), 404
            data = request.get_json(silent=True) or {}
            try:
                monitor = monitor_service.create(domain_id, data.get("url", ""),
                    interval_seconds=data.get("interval_seconds", 60),
                    timeout_seconds=data.get("timeout_seconds", 10),
                    accepted_status_min=data.get("accepted_status_min", 200),
                    accepted_status_max=data.get("accepted_status_max", 399))
                emit_event("domain_watcher.monitor.created", {"monitor_id": monitor.id,
                    "domain_id": domain_id}, "monitor-created:" + monitor.id)
                return jsonify(monitor.__dict__), 201
            except ValueError as exc: return jsonify(error=str(exc)), 400

        @bp.get("/monitors/<monitor_id>/history")
        def monitor_history(monitor_id):
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
            if not monitoring_ready: return jsonify(error="monitoring_adapters_unavailable"), 503
            monitor = monitor_repository.get_monitor(monitor_id)
            domain = repository.get_domain(monitor.domain_id) if monitor else None
            if not monitor or not can_access_domain(item, domain):
                return jsonify(error="monitor_unavailable"), 404
            return jsonify({"monitor_id": monitor_id,
                            "results": [r.__dict__ for r in monitor_repository.results(monitor_id)]})

        @bp.post("/preferences/<scope>")
        def set_preference(scope):
            item, failure = authorized("domain-watcher:preferences")
            if failure: return failure
            if preferences is None: return jsonify(error="preferences_store_unavailable"), 503
            data = request.get_json(silent=True) or {}
            administrative = data.get("administrative") is True
            if administrative and item.role != "superadmin": return jsonify(error="forbidden"), 403
            if item.role != "superadmin" or not administrative:
                monitor = monitor_repository.get_monitor(scope) if monitor_store_ready else None
                domain = (repository.get_domain(monitor.domain_id) if monitor else repository.get_domain(scope))
                if not can_access_domain(item, domain): return jsonify(error="scope_unavailable"), 404
            enabled = data.get("enabled")
            if not isinstance(enabled, bool): return jsonify(error="enabled_boolean_required"), 400
            if administrative: preferences.set_admin_suppressed(scope, not enabled)
            else: preferences.set_user_enabled(item.subject_id, scope, enabled)
            emit_event("domain_watcher.notification.preference_changed",
                {"scope": scope, "enabled": enabled, "administrative": administrative},
                "notification-preference:" + uuid.uuid4().hex)
            return jsonify({"scope": scope, "enabled": enabled}), 200

        @bp.post("/admin/maintenance")
        def create_maintenance():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            if maintenance is None: return jsonify(error="maintenance_store_unavailable"), 503
            data = request.get_json(silent=True) or {}
            try:
                window = maintenance.create(data.get("scope", ""),
                    datetime.fromisoformat(data["starts_at"]), datetime.fromisoformat(data["ends_at"]),
                    suppress_incident_events=data.get("suppress_incident_events", True))
                emit_event("domain_watcher.maintenance.created", {"window_id": window.id,
                    "scope": window.scope, "starts_at": window.starts_at.isoformat(),
                    "ends_at": window.ends_at.isoformat()}, "maintenance-created:" + window.id)
                return jsonify(window.__dict__), 201
            except (KeyError, TypeError, ValueError) as exc: return jsonify(error=str(exc)), 400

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
            "admin_associate": {"POST": "domain-watcher:admin"},
            "admin_archive": {"POST": "domain-watcher:admin"},
            "admin_run_once": {"POST": "domain-watcher:admin"},
            "create_monitor": {"POST": "domain-watcher:manage"},
            "monitor_history": {"GET": "domain-watcher:view"},
            "set_preference": {"POST": "domain-watcher:preferences"},
            "create_maintenance": {"POST": "domain-watcher:admin"},
        })
        context.add_menu_item({"key": "domain-watcher.home",
            "label": {"pt": "Domínios e monitorização", "en": "Domains and monitoring"},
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
            register("domain-watcher.probe", interval, self._engine.run_once)
        return None

    def _run_periodic_probe(self):
        if self._engine is None:
            raise DomainWatcherCompatibilityError("monitor engine unavailable")
        return self._engine.run_once()

    def shutdown(self, context):
        self._services = None
        self._engine = None
        self._scheduler = None
        self._resources = None
        self._resource_ids = {}
        self._resource_revisions = {}
        self._repositories_to_initialize = ()
        self._periodic_task_registered = False

def create_plugin(): return DomainWatcherPlugin()
