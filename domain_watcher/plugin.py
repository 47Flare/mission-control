"""Official SDK v1 lifecycle adapter for Domain Watcher."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
import uuid
from dataclasses import asdict
from flask import Blueprint, jsonify, render_template_string, request

from .domains import DomainService
from .monitoring import ControlTargetsObservability, MonitorEngine
from .monitor_admin import MaintenanceService, MonitorService
from .preferences import NotificationPreferences
from .hosting import HostingRegistry, HostingRegistryError
from .contracts import Domain, HostingAssignment, HostingServer, HostingServerView, MonitorRepository
from .dns_resolver import DNSResolutionError, SystemDNSResolver
from .security import PinnedHTTPTransport


class DomainWatcherCompatibilityError(RuntimeError): pass


class _SystemClock:
    def now(self):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc)


def _port(ports, name):
    value = ports.get(name) if isinstance(ports, Mapping) else None
    if value is None: raise DomainWatcherCompatibilityError(f"missing domain-watcher port: {name}")
    return value


def _valid(port, methods):
    return all(callable(getattr(port, name, None)) for name in methods)


class DomainWatcherPlugin:
    def __init__(self):
        self._services = None
        self._engine = None
        self._scheduler = None

    def register(self, context):
        if context.name != "domain-watcher":
            raise DomainWatcherCompatibilityError("manifest/plugin id mismatch")
        ports = getattr(context.services, "plugin_ports", {})
        bundle = ports.get("domain-watcher") if isinstance(ports, Mapping) else None
        if bundle is None: raise DomainWatcherCompatibilityError("CoreServices.plugin_ports['domain-watcher'] required")
        repository = bundle.get("domain_repository")
        if repository is None: repository = bundle.get("repository")
        if repository is None:
            raise DomainWatcherCompatibilityError("missing domain-watcher port: domain_repository")
        hosting_repository = _port(bundle, "hosting_repository")
        monitor_repository = bundle.get("monitor_repository")
        if monitor_repository is None: monitor_repository = repository
        account_directory = _port(bundle, "account_directory")
        dns = bundle.get("dns")
        if dns is None:
            try: dns = SystemDNSResolver()
            except (DNSResolutionError, ValueError): dns = None
        transport = bundle.get("transport") or PinnedHTTPTransport()
        observability, events = bundle.get("observability"), bundle.get("events")
        if observability is None and dns is not None and bundle.get("control_targets"):
            try:
                observability = ControlTargetsObservability(
                    dns, transport, bundle.get("control_targets"),
                    timeout_seconds=bundle.get("control_timeout_seconds", 3))
            except (TypeError, ValueError):
                observability = None
        clock = bundle.get("clock") or _SystemClock()
        required = ((repository, ("get_domain", "find_domain", "save_domain", "list_domains",
                    "get_state", "set_state", "transaction")),
                    (hosting_repository, ("get_server", "find_server", "list_servers",
                    "save_server", "list_assignments", "save_assignment", "transaction")),
                    (account_directory, ("exists",)), (clock, ("now",)))
        if any(not _valid(obj, methods) for obj, methods in required):
            raise DomainWatcherCompatibilityError("incompatible Domain/Hosting Registry adapter")
        if dns is not None and not _valid(dns, ("txt_records", "resolve")):
            raise DomainWatcherCompatibilityError("incompatible DNS adapter")
        if any(obj is not None and not _valid(obj, methods) for obj, methods in (
                (transport, ("request",)), (observability, ("check_controls",)),
                (events, ("emit",)))):
            raise DomainWatcherCompatibilityError("incompatible monitoring adapter")
        monitor_store_ready = _valid(monitor_repository, tuple(
            name for name in MonitorRepository.__dict__ if not name.startswith("_")
            and callable(getattr(MonitorRepository, name, None))))
        self._services = bundle
        domain_service = DomainService(repository, dns, clock)
        hosting = HostingRegistry(hosting_repository, repository, account_directory, clock)
        monitor_service = MonitorService(monitor_repository) if monitor_store_ready else None
        maintenance = MaintenanceService(monitor_repository) if monitor_store_ready else None
        preferences = NotificationPreferences(monitor_repository) if monitor_store_ready else None
        monitoring_ready = monitor_store_ready and all((dns, transport, observability))
        engine = (MonitorEngine(monitor_repository, dns, transport, observability, events, clock, maintenance)
                  if monitoring_ready else None)
        self._engine = engine
        self._scheduler = bundle.get("scheduler") if isinstance(bundle, Mapping) else None
        bp = Blueprint("domain_watcher", __name__)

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
            # The SDK's staged route policy has already made the live Core
            # authorization decision. Never duplicate Core auth with a private
            # import; handlers still scope every returned/mutated resource.
            return item, None

        @bp.get("/")
        def index():
            item, failure = authorized("domain-watcher:view")
            if failure: return failure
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
            visible_servers = hosting.list_servers(superadmin=admin, account_id=active_account(item))
            server_rows = []
            for server in visible_servers:
                if admin:
                    client_count = len(hosting.clients_for_server(server.id, superadmin=True))
                    domain_count = len(hosting.domains_for_server(server.id, superadmin=True))
                else:
                    client_count = domain_count = None
                server_rows.append({"server": server, "clients": client_count, "domains": domain_count})
            if request.args.get("format") == "json" or "application/json" in request.headers.get("Accept", ""):
                return jsonify({"domains": [d.__dict__ for d in domains],
                    "hosting_servers": [asdict(row["server"]) for row in server_rows],
                    "monitors": [{"id": r["monitor"].id, "domain": r["domain"].name,
                                  "state": r["state"], "status_code": r["code"],
                                  "latency_ms": r["latency"], "last_checked": r["checked"]} for r in rows],
                    "operational": False})
            language = "en" if request.args.get("lang") == "en" else "pt"
            labels = ({"title": "Domains and monitoring", "domains": "Domains", "monitors": "Monitors",
                       "domain": "Domain", "client": "Account", "state": "State", "url": "URL",
                       "http": "HTTP", "latency": "Latency", "checked": "Last check",
                       "history": "History", "verified": "Verified", "unverified": "Unverified",
                       "hosting": "Hosting servers", "type": "Type", "clients": "Clients", "server_domains": "Domains",
                       "unavailable": "Monitoring adapters or scheduler are not operational."}
                      if language == "en" else
                      {"title": "Domínios e monitorização", "domains": "Domínios", "monitors": "Monitores",
                       "domain": "Domínio", "client": "Conta", "state": "Estado", "url": "URL",
                       "http": "HTTP", "latency": "Latência", "checked": "Última verificação",
                       "history": "Histórico", "verified": "Verificado", "unverified": "Por verificar",
                       "hosting": "Servidores de alojamento", "type": "Tipo", "clients": "Clientes", "server_domains": "Domínios",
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
<section><h2>{{ labels.hosting }} ({{ server_rows|length }})</h2><div class="scroll"><table><thead><tr><th>{{ labels.domain }}</th><th>{{ labels.type }}</th><th>{{ labels.state }}</th><th>{{ labels.clients }}</th><th>{{ labels.server_domains }}</th></tr></thead><tbody>
{% for row in server_rows %}<tr><td>{{ row.server.name }}</td><td>{{ row.server.hosting_type }}</td><td>{{ row.server.administrative_state }}</td><td>{{ row.clients if row.clients is not none else '—' }}</td><td>{{ row.domains if row.domains is not none else '—' }}</td></tr>
{% else %}<tr><td colspan="5">—</td></tr>{% endfor %}</tbody></table></div></section>
<section><h2>{{ labels.monitors }} ({{ rows|length }})</h2><div class="scroll"><table><thead><tr><th>{{ labels.domain }}</th><th>{{ labels.url }}</th><th>{{ labels.state }}</th><th>{{ labels.http }}</th><th>{{ labels.latency }}</th><th>{{ labels.checked }}</th><th>{{ labels.history }}</th></tr></thead><tbody>
{% for r in rows %}<tr><td>{{ r.domain.name if r.domain else '—' }}</td><td>{{ r.monitor.url }}</td><td class="state {{ r.state }}">{{ r.state }}</td><td>{{ r.code or '—' }}</td><td>{{ (r.latency|string + ' ms') if r.latency is not none else '—' }}</td><td>{{ r.checked }}</td><td><a href="{{ url_for('domain_watcher.monitor_history', monitor_id=r.monitor.id) }}">{{ labels.history }}</a></td></tr>
{% else %}<tr><td colspan="7">—</td></tr>{% endfor %}</tbody></table></div></section></main></body></html>""",
                lang=language, labels=labels, domains=domains, rows=rows, server_rows=server_rows)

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
                emit_event("domain_watcher.domain.verified",
                    {"domain_id": domain.id, "account_id": account_id},
                    "domain-verified:" + domain.id)
                return jsonify({"id": domain.id, "domain": domain.name, "verified": True}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 403
            except ValueError as exc: return jsonify(error=str(exc)), 409

        @bp.patch("/domains/<domain_id>")
        def update_domain(domain_id):
            item, failure = authorized("domain-watcher:manage")
            if failure: return failure
            current = repository.get_domain(domain_id)
            if not can_access_domain(item, current): return jsonify(error="domain_unavailable"), 404
            data = request.get_json(silent=True) or {}
            try:
                domain = domain_service.update_metadata(domain_id,
                    account_id=active_account(item), superadmin=item.role == "superadmin",
                    hosting_type=data.get("hosting_type"))
                return jsonify({"id": domain.id, "domain": domain.name,
                                "hosting_type": domain.hosting_type}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 404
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
                return jsonify({"domain_id": domain_id, "archived": True}), 200
            except PermissionError as exc: return jsonify(error=str(exc)), 404

        @bp.post("/admin/domains")
        def admin_add():
            item, failure = authorized("domain-watcher:admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            account_id = data.get("account_id")
            if account_id is not None and (not isinstance(account_id, str) or
                                           not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            try:
                domain = domain_service.add_admin(data.get("domain", ""), account_id,
                                                  data.get("hosting_type", "other"))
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
                                           not account_directory.exists(account_id)):
                return jsonify(error="account_unavailable"), 400
            try:
                domain = (domain_service.disassociate(domain_id, superadmin=True)
                          if account_id is None else
                          domain_service.associate(domain_id, account_id, superadmin=True))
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
            try:
                domain_service.archive(domain_id, superadmin=True)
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
            if not can_access_domain(item, domain):
                return jsonify(error="domain_unavailable"), 404
            data = request.get_json(silent=True) or {}
            try:
                monitor = monitor_service.create(domain_id, data.get("url", ""),
                    interval_seconds=data.get("interval_seconds", 60),
                    timeout_seconds=data.get("timeout_seconds", 10),
                    accepted_status_min=data.get("accepted_status_min", 200),
                    accepted_status_max=data.get("accepted_status_max", 399))
                emit_event("domain_watcher.monitor.created",
                    {"monitor_id": monitor.id, "domain_id": domain_id},
                    "monitor-created:" + monitor.id)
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
            if administrative and item.role != "superadmin":
                return jsonify(error="forbidden"), 403
            if item.role != "superadmin" or not administrative:
                monitor = monitor_repository.get_monitor(scope) if monitor_store_ready else None
                domain = (repository.get_domain(monitor.domain_id) if monitor else
                          repository.get_domain(scope))
                if not can_access_domain(item, domain): return jsonify(error="scope_unavailable"), 404
            enabled = data.get("enabled")
            if not isinstance(enabled, bool): return jsonify(error="enabled_boolean_required"), 400
            if item.role == "superadmin" and data.get("administrative") is True:
                preferences.set_admin_suppressed(scope, not enabled)
            else:
                preferences.set_user_enabled(item.subject_id, scope, enabled)
            emit_event("domain_watcher.notification.preference_changed",
                {"scope": scope,
                 "enabled": enabled, "administrative": bool(data.get("administrative"))},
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
                    datetime.fromisoformat(data["starts_at"]),
                    datetime.fromisoformat(data["ends_at"]),
                    suppress_incident_events=data.get("suppress_incident_events", True))
                emit_event("domain_watcher.maintenance.created",
                    {"window_id": window.id, "scope": window.scope,
                     "starts_at": window.starts_at.isoformat(), "ends_at": window.ends_at.isoformat()},
                    "maintenance-created:" + window.id)
                return jsonify(window.__dict__), 201
            except (KeyError, TypeError, ValueError) as exc: return jsonify(error=str(exc)), 400

        @bp.get("/hosting-servers")
        def client_hosting_servers():
            item, failure = authorized("domain-watcher:hosting-view")
            if failure: return failure
            if item.role == "superadmin":
                rows = hosting.list_servers(superadmin=True)
                return jsonify({"servers": [asdict(server) for server in rows]})
            account_id = active_account(item)
            if not account_id: return jsonify(error="account_context_unavailable"), 403
            rows = hosting.list_servers(account_id=account_id)
            return jsonify({"servers": [asdict(view) for view in rows]})

        @bp.get("/domains/<domain_id>/hosting")
        def domain_hosting(domain_id):
            item, failure = authorized("domain-watcher:hosting-view")
            if failure: return failure
            try:
                server = hosting.hosting_for_domain(domain_id, superadmin=item.role == "superadmin",
                                                    account_id=active_account(item))
            except PermissionError:
                return jsonify(error="domain_unavailable"), 404
            if server is None: return jsonify({"server": None})
            return jsonify({"server": asdict(server)})

        @bp.get("/admin/hosting-servers")
        def admin_hosting_servers():
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            output = []
            for server in hosting.list_servers(superadmin=True):
                row = asdict(server)
                row["account_count"] = len(hosting.clients_for_server(server.id, superadmin=True))
                row["domain_count"] = len(hosting.domains_for_server(server.id, superadmin=True))
                output.append(row)
            return jsonify({"servers": output})

        @bp.post("/admin/hosting-servers")
        def admin_create_hosting_server():
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            allowed = {"key", "name", "hosting_type", "physical_owner", "managed_by",
                       "description", "public_hostname", "public_connection_endpoint",
                       "infrastructure_ref", "service_endpoints", "client_visible",
                       "client_visible_services"}
            if set(data) - allowed: return jsonify(error="unsupported_field"), 400
            try:
                server = hosting.create_server(**data, superadmin=True)
                emit_event("domain_watcher.hosting.server.created",
                    {"server_id": server.id, "server_key": server.key,
                     "hosting_type": server.hosting_type}, "hosting-server-created:" + server.id)
                return jsonify(asdict(server)), 201
            except (HostingRegistryError, TypeError) as exc:
                return jsonify(error=str(exc)), 400

        @bp.patch("/admin/hosting-servers/<server_id>")
        def admin_update_hosting_server(server_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            try:
                server = hosting.update_server(server_id, superadmin=True, **data)
                emit_event("domain_watcher.hosting.server.updated",
                    {"server_id": server.id, "changed_fields": sorted(data)},
                    f"hosting-server-updated:{server.id}:{server.updated_at.isoformat()}")
                return jsonify(asdict(server)), 200
            except (HostingRegistryError, TypeError) as exc:
                return jsonify(error=str(exc)), 400

        @bp.post("/admin/hosting-servers/<server_id>/archive")
        def admin_archive_hosting_server(server_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            try:
                server = hosting.archive_server(server_id, superadmin=True)
                emit_event("domain_watcher.hosting.server.archived",
                    {"server_id": server.id}, "hosting-server-archived:" + server.id)
                return jsonify({"server_id": server.id, "administrative_state": server.administrative_state}), 200
            except HostingRegistryError as exc:
                return jsonify(error=str(exc)), 404

        @bp.post("/admin/hosting-servers/<server_id>/accounts")
        def admin_assign_account_server(server_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            account_id = data.get("account_id")
            if not isinstance(account_id, str): return jsonify(error="account_id_required"), 400
            try:
                assignment = hosting.assign_account(account_id, server_id, superadmin=True,
                                                   metadata=data.get("metadata"))
                emit_event("domain_watcher.hosting.account.assigned",
                    {"server_id": server_id, "account_id": account_id},
                    "hosting-account-assigned:" + assignment.id)
                return jsonify(asdict(assignment)), 201
            except HostingRegistryError as exc: return jsonify(error=str(exc)), 400

        @bp.delete("/admin/hosting-servers/<server_id>/accounts/<account_id>")
        def admin_unassign_account_server(server_id, account_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            ended = hosting.unassign_account(account_id, server_id, superadmin=True)
            emit_event("domain_watcher.hosting.account.unassigned",
                {"server_id": server_id, "account_id": account_id},
                f"hosting-account-unassigned:{server_id}:{account_id}:{clock.now().isoformat()}")
            return jsonify({"ended": len(ended)}), 200

        @bp.get("/admin/hosting-servers/<server_id>/associations")
        def admin_server_associations(server_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            if not hosting_repository.get_server(server_id): return jsonify(error="server_unavailable"), 404
            return jsonify({"account_ids": hosting.clients_for_server(server_id, superadmin=True),
                            "domains": [asdict(domain) for domain in hosting.domains_for_server(
                                server_id, superadmin=True)]})

        @bp.post("/admin/domains/<domain_id>/hosting")
        def admin_assign_domain_server(domain_id):
            item, failure = authorized("domain-watcher:hosting-admin")
            if failure: return failure
            if item.role != "superadmin": return jsonify(error="forbidden"), 403
            data = request.get_json(silent=True) or {}
            server_id = data.get("server_id")
            try:
                if server_id is None:
                    ended = hosting.unassign_domain(domain_id, superadmin=True)
                    emit_event("domain_watcher.hosting.domain.unassigned",
                        {"domain_id": domain_id, "ended_assignments": len(ended)},
                        f"hosting-domain-unassigned:{domain_id}:{clock.now().isoformat()}")
                    return jsonify({"domain_id": domain_id, "server": None}), 200
                assignment = hosting.assign_domain(domain_id, server_id, superadmin=True,
                    metadata=data.get("metadata"),
                    effective_target_type=data.get("effective_target_type"),
                    effective_target_ref=data.get("effective_target_ref"))
                emit_event("domain_watcher.hosting.domain.assigned",
                    {"domain_id": domain_id, "server_id": server_id},
                    "hosting-domain-assigned:" + assignment.id)
                return jsonify(asdict(assignment)), 201
            except HostingRegistryError as exc: return jsonify(error=str(exc)), 400

        context.add_blueprint(bp, url_prefix="/domain-watcher", policies={
            "index": {"GET": "domain-watcher:view"},
            "begin_verification": {"POST": "domain-watcher:add"},
            "confirm_verification": {"POST": "domain-watcher:add"},
            "update_domain": {"PATCH": "domain-watcher:manage"},
            "archive_domain": {"POST": "domain-watcher:manage"},
            "admin_add": {"POST": "domain-watcher:admin"},
            "admin_associate": {"POST": "domain-watcher:admin"},
            "admin_archive": {"POST": "domain-watcher:admin"},
            "admin_run_once": {"POST": "domain-watcher:admin"},
            "create_monitor": {"POST": "domain-watcher:manage"},
            "monitor_history": {"GET": "domain-watcher:view"},
            "set_preference": {"POST": "domain-watcher:preferences"},
            "create_maintenance": {"POST": "domain-watcher:admin"},
            "client_hosting_servers": {"GET": "domain-watcher:hosting-view"},
            "domain_hosting": {"GET": "domain-watcher:hosting-view"},
            "admin_hosting_servers": {"GET": "domain-watcher:hosting-admin"},
            "admin_create_hosting_server": {"POST": "domain-watcher:hosting-admin"},
            "admin_update_hosting_server": {"PATCH": "domain-watcher:hosting-admin"},
            "admin_archive_hosting_server": {"POST": "domain-watcher:hosting-admin"},
            "admin_assign_account_server": {"POST": "domain-watcher:hosting-admin"},
            "admin_unassign_account_server": {"DELETE": "domain-watcher:hosting-admin"},
            "admin_server_associations": {"GET": "domain-watcher:hosting-admin"},
            "admin_assign_domain_server": {"POST": "domain-watcher:hosting-admin"},
        })
        context.add_permission("domain-watcher:registry-view")
        context.add_menu_item({"key": "domain-watcher.home",
            "label": {"pt": "Domínios e monitorização", "en": "Domains and monitoring"},
            "endpoint": "domain_watcher.index", "permission": "domain-watcher:view"})

    def initialize(self, context):
        # Register with a host worker only when supplied; never start a loop.
        if self._scheduler is not None and self._engine is not None:
            interval = int(context.config.get("interval_seconds", 60))
            if not 30 <= interval <= 86400:
                raise DomainWatcherCompatibilityError("invalid monitor interval")
            register = getattr(self._scheduler, "register_periodic", None)
            if not callable(register):
                raise DomainWatcherCompatibilityError("scheduler port is incompatible")
            register("domain-watcher.probe", interval, self._engine.run_once)
        # No schema creation, network calls, or worker loops in plugin lifecycle.
        return None

    def shutdown(self, context):
        self._services = None
        self._engine = None
        self._scheduler = None


def create_plugin(): return DomainWatcherPlugin()
