"""Atlas Plugin Contract v1 adapter. Integration stays fail-closed by default."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from flask import Blueprint, abort, current_app, render_template_string, request
from jinja2 import TemplateNotFound

from .diagnostics import certificate_diagnostics
from .adapters import hostname_matches
from .host_contracts import read_authorized_inventory, read_domain_dns_diagnostics
from .models import ManagerKind, OperationalState, filter_inventory
from .repository import CertificateRepository


@dataclass(frozen=True)
class _InventoryViewRecord:
    certificate_id: str
    record: object
    domain_refs: tuple[str, ...] = ()

    def __getattr__(self, name):
        return getattr(self.record, name)


class SslManagerPlugin:
    _SERVER_HOSTS_HOSTING = "servers-manager.server.hosts_hosting"
    _DOMAIN_HOSTED_ON = "domain-watcher.domain.hosted_on"
    _MAX_INVENTORY_ITEMS = 500
    _MAX_INVENTORY_PAGES = 500

    def register(self, context) -> None:
        self.context = context
        blueprint = Blueprint("ssl_manager", __name__)
        blueprint.add_url_rule("/ssl-manager", "index", self.index, methods=["GET"])
        blueprint.add_url_rule("/ssl-manager/certificate", "detail", self.detail, methods=["GET"])
        blueprint.add_url_rule("/ssl-manager/dns", "dns", self.dns_diagnostics, methods=["GET"])
        context.add_blueprint(blueprint, policies={
            "index": {"GET": "ssl-manager:view"},
            "detail": {"GET": "ssl-manager:view"},
            "dns": {"GET": "ssl-manager:diagnose"},
        })
        task_registry = getattr(context, "register_periodic_task", None)
        if callable(task_registry):
            task_registry("monitor_inventory", self.monitor_inventory)
        action_registry = getattr(context, "register_assistant_action", None)
        if callable(action_registry):
            for action_id, handler in (
                    ("inventory.by_domain", self.assistant_inventory),
                    ("certificate.validity", self.assistant_validity),
                    ("domain.preflight", self.assistant_preflight)):
                action_registry(action_id, handler)
        context.add_menu_item({
            "key": "ssl-manager.home",
            "label": {"pt": "Certificados SSL", "en": "SSL certificates"},
            "endpoint": "ssl_manager.index",
            "permission": "ssl-manager:view",
        })

    def initialize(self, context) -> None:
        self.context = context
        self._storage = context.services.plugin_ports.get("core.plugin_storage")
        if self._storage is not None:
            # The host binds this port to the approved plugin ID and private
            # data directory. Migrations never access the Core database.
            self._storage.migrate({
                1: self._migration_1,
                2: self._migration_2,
                3: self._migration_3,
            })

    @staticmethod
    def _migration_1(db) -> None:
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_certificates (
                certificate_id TEXT PRIMARY KEY,
                identity_key TEXT NOT NULL UNIQUE,
                primary_name TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                manager TEXT NOT NULL,
                issuer TEXT,
                issued_at TEXT,
                expires_at TEXT,
                fingerprint_sha256 TEXT,
                chain_trusted INTEGER,
                auto_renewal INTEGER,
                last_checked_at TEXT,
                last_issued_at TEXT,
                operational_state TEXT NOT NULL,
                ownership_confirmed INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_certificates_name ON ssl_certificates(primary_name)")
        db.execute("CREATE INDEX IF NOT EXISTS ssl_certificates_expiry ON ssl_certificates(expires_at)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_alerts (
                alert_id TEXT PRIMARY KEY,
                dedupe_key TEXT NOT NULL UNIQUE,
                domain_name TEXT NOT NULL,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_alerts_open ON ssl_alerts(status,severity,last_seen_at)")

    @staticmethod
    def _migration_2(db) -> None:
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_certificate_observations (
                observation_id TEXT PRIMARY KEY,
                certificate_id TEXT NOT NULL,
                server_ref TEXT NOT NULL,
                source TEXT NOT NULL,
                sni TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                observation_state TEXT NOT NULL DEFAULT 'current',
                metadata_json TEXT NOT NULL,
                UNIQUE(server_ref,source,sni,certificate_id)
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_observations_server ON ssl_certificate_observations(server_ref,observed_at)")

    @staticmethod
    def _migration_3(db) -> None:
        db.execute("""
            CREATE TABLE IF NOT EXISTS ssl_certificate_domain_bindings (
                observation_id TEXT NOT NULL,
                domain_ref TEXT NOT NULL,
                hosting_ref TEXT NOT NULL,
                server_ref TEXT NOT NULL,
                domain_revision INTEGER NOT NULL,
                hosting_revision INTEGER NOT NULL,
                server_revision INTEGER NOT NULL,
                observed_at TEXT NOT NULL,
                PRIMARY KEY(observation_id,domain_ref,hosting_ref,server_ref),
                FOREIGN KEY(observation_id) REFERENCES ssl_certificate_observations(observation_id) ON DELETE CASCADE
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS ssl_domain_bindings_server ON ssl_certificate_domain_bindings(server_ref,domain_ref,hosting_ref)")

    def shutdown(self, context) -> None:
        return None

    def monitor_inventory(self):
        """Run local read-only reconciliation with three host-injected contracts."""
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        reader = ports.get("core.worker_resource_reader") if hasattr(ports, "get") else None
        source = ports.get("servers_manager.certificate_inventory.v1") if hasattr(ports, "get") else None
        storage = getattr(self, "_storage", None)
        if (reader is None or not callable(getattr(source, "inventory", None))
                or storage is None or not callable(getattr(storage, "connect", None))):
            return {"status": "integration_unavailable", "checked": 0}
        return self._reconcile_inventory(reader, source, storage)

    def _reconcile_inventory(self, reader, source, storage):
        """Resolve current Core relations, read bounded pages, then commit atomically."""
        servers = tuple(reader.discover("server"))
        domains = tuple(reader.discover("domain"))
        hosting_by_server: dict[str, dict[str, object]] = {}
        servers_by_account_hosting: dict[tuple[str, str], set[str]] = {}
        for server in servers:
            server_ref = self._resource_ref(server, "server")
            account_id = getattr(server, "account_id", None)
            if not isinstance(account_id, str) or not account_id:
                raise ValueError("worker_server_scope_invalid")
            server_revision = self._resource_revision(server)
            hosting_refs = {}
            for hosting in reader.related(server_ref, self._SERVER_HOSTS_HOSTING):
                hosting_ref = self._resource_ref(hosting, "hosting")
                if getattr(hosting, "account_id", None) != account_id:
                    continue
                hosting_refs[hosting_ref] = self._resource_revision(hosting)
                servers_by_account_hosting.setdefault((account_id, hosting_ref), set()).add(server_ref)
            hosting_by_server[server_ref] = {"account_id": account_id,
                                             "revision": server_revision,
                                             "hostings": hosting_refs}

        domain_bindings_by_server: dict[str, dict[str, dict[str, object]]] = {
            server_ref: {} for server_ref in hosting_by_server}
        for domain in domains:
            domain_ref = self._resource_ref(domain, "domain")
            account_id = getattr(domain, "account_id", None)
            if not isinstance(account_id, str) or not account_id:
                raise ValueError("worker_domain_scope_invalid")
            domain_revision = self._resource_revision(domain)
            domain_names = self._canonical_domain_names(domain)
            for hosting in reader.related(domain_ref, self._DOMAIN_HOSTED_ON):
                hosting_ref = self._resource_ref(hosting, "hosting")
                if getattr(hosting, "account_id", None) != account_id:
                    continue
                for server_ref in servers_by_account_hosting.get((account_id, hosting_ref), ()):
                    server_scope = hosting_by_server[server_ref]
                    domain_bindings_by_server[server_ref][domain_ref] = {
                        "hosting_revision": server_scope["hostings"][hosting_ref],
                        "server_revision": server_scope["revision"],
                        "domain_revision": domain_revision,
                        "hosting_ref": hosting_ref,
                        "canonical_names": domain_names,
                    }

        scans = []
        total_items = 0
        total_pages = 0
        partial = False
        for server_ref in sorted(hosting_by_server):
            domain_refs = tuple(sorted(domain_bindings_by_server[server_ref]))
            cursor = None
            seen_cursors = set()
            observations = []
            while True:
                total_pages += 1
                if total_pages > self._MAX_INVENTORY_PAGES:
                    return {"status": "limit_exceeded", "checked": total_items}
                page = read_authorized_inventory(
                    source, server_ref=server_ref,
                    authorized_domain_refs=domain_refs, cursor=cursor, limit=100)
                if not domain_refs and page.items:
                    raise ValueError("inventory_returned_without_authorized_domains")
                total_items += len(page.items)
                if total_items > self._MAX_INVENTORY_ITEMS:
                    return {"status": "limit_exceeded", "checked": total_items}
                partial = partial or page.partial
                for item in page.items:
                    if item.record is not None:
                        reported_names = set(item.configured_names) | set(item.certificate_sans)
                        matched_domain_refs = tuple(sorted(
                            domain_ref for domain_ref, binding in
                            domain_bindings_by_server[server_ref].items()
                            if self._inventory_names_match_domain(
                                reported_names, binding["canonical_names"])))
                        if not matched_domain_refs:
                            raise ValueError("inventory_item_has_no_authorized_domain_match")
                        bindings = []
                        for domain_ref in matched_domain_refs:
                            binding = domain_bindings_by_server[server_ref].get(domain_ref)
                            if binding is None:
                                raise ValueError("inventory_domain_relation_not_current")
                            bindings.append((domain_ref, binding["hosting_ref"],
                                             binding["domain_revision"],
                                             binding["hosting_revision"],
                                             binding["server_revision"]))
                        observations.append((item.record, matched_domain_refs,
                                             tuple(bindings), page.observed_at))
                next_cursor = page.next_cursor
                if next_cursor is None:
                    break
                if next_cursor == cursor or next_cursor in seen_cursors:
                    raise ValueError("inventory_cursor_repeated")
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            scans.append((server_ref, observations))

        if partial:
            return {"status": "partial", "checked": total_items,
                    "servers": len(scans)}

        connection = storage.connect()
        checked_records = 0
        expiry_findings = 0
        try:
            repository = CertificateRepository(connection)
            connection.execute("BEGIN IMMEDIATE")
            for server_ref, observations in scans:
                current_ids = []
                current_bindings = []
                for record, _domain_refs, bindings, observed_at in observations:
                    _certificate_id, observation_id = repository.record_server_observation(
                        record, server_ref=server_ref, source="manager_inventory",
                        observed_at=observed_at, sni=record.primary_name, _commit=False)
                    current_ids.append(observation_id)
                    current_bindings.extend(
                        (observation_id, domain_ref, hosting_ref, domain_revision,
                         hosting_revision, server_revision, observed_at.isoformat())
                        for domain_ref, hosting_ref, domain_revision,
                            hosting_revision, server_revision in bindings)
                    checked_records += 1
                    expiry_findings += sum(
                        diagnostic.code in {"TLS_CERTIFICATE_EXPIRED"}
                        or diagnostic.code.startswith("TLS_EXPIRY_T")
                        for diagnostic in certificate_diagnostics(record))
                repository.supersede_missing_server_inventory_observations(
                    server_ref, current_ids, _commit=False)
                repository.replace_server_inventory_bindings(
                    server_ref, current_bindings, _commit=False)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return {"status": "ok", "checked": checked_records,
                "items": total_items, "servers": len(scans),
                "expiry_findings": expiry_findings}

    @staticmethod
    def _resource_ref(resource, expected_type):
        if getattr(resource, "type", None) != expected_type:
            raise ValueError("worker_resource_type_mismatch")
        resource_ref = getattr(resource, "id", None)
        if not isinstance(resource_ref, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", resource_ref):
            raise ValueError("worker_resource_ref_invalid")
        return resource_ref

    @staticmethod
    def _resource_revision(resource):
        revision = getattr(resource, "revision", None)
        if type(revision) is not int or revision < 0:
            raise ValueError("worker_resource_revision_invalid")
        return revision

    @staticmethod
    def _canonical_domain_names(resource):
        """Return only canonical names supplied by the Core Registry resource."""
        metadata = getattr(resource, "metadata", None)
        if isinstance(metadata, Mapping):
            # The Core Resource Registry exposes Domain Watcher `fqdn` through
            # metadata. Once the real Registry shape is present, do not fall
            # back to plugin/test-only attributes that could disagree with it.
            values = metadata.get("fqdn")
        else:
            # Compatibility for narrow test doubles predating the Core model.
            values = getattr(resource, "canonical_names", None)
            if values is None:
                values = (getattr(resource, "canonical_name", None),
                          getattr(resource, "name", None))
        if isinstance(values, str):
            values = (values,)
        if not isinstance(values, (tuple, list, set, frozenset)):
            raise ValueError("worker_domain_names_invalid")
        names = set()
        for value in values:
            if not isinstance(value, str):
                continue
            name = value.strip().rstrip(".").lower()
            if name and re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name):
                names.add(name)
        if not names:
            raise ValueError("worker_domain_names_invalid")
        return frozenset(names)

    @staticmethod
    def _inventory_names_match_domain(reported_names, canonical_names):
        """Bind only an exact projected name to an exact Registry domain name."""
        return bool(set(reported_names).intersection(canonical_names))

    @staticmethod
    def require_service_entitlement(context, *, service_key: str, permission: str,
                                    client_context=None):
        """Fail-closed entitlement lookup for a Core-resolved account/service."""
        entitlements = context.services.plugin_ports.get("core.service_entitlements")
        if entitlements is None:
            raise RuntimeError("service entitlement provider is unavailable")
        limits = entitlements.limits_for_service(
            service_key, permission=permission, context=client_context)
        if not limits:
            raise PermissionError("SSL entitlement is not active for this service")
        return limits

    def index(self):
        settings = getattr(self.context, "settings", None)
        language = settings.get("language", "pt") if settings and hasattr(settings, "get") else "pt"
        title = "SSL Manager" if language == "en" else "Gestor de certificados SSL"
        entries = self._authorized_inventory_entries()
        all_records = entries or ()
        query = request.args.get("q", "")[:120]
        state_value = request.args.get("state", "")[:40]
        manager_value = request.args.get("manager", "")[:40]
        try:
            state = OperationalState(state_value) if state_value else None
            manager = ManagerKind(manager_value) if manager_value else None
            offset = max(0, min(int(request.args.get("offset", "0")), 100000))
        except (ValueError, TypeError):
            state, manager, offset = None, None, 0
        try:
            page_window = filter_inventory(all_records, query=query, state=state, manager=manager,
                                           sort_by="primary_name", limit=101, offset=offset)
            records = page_window[:100]
            has_next = len(page_window) > 100
        except ValueError:
            records = ()
            has_next = False
        english = str(language).lower().startswith("en")
        message = ((f"{len(records)} certificate(s) in the selected account."
                    if english else f"{len(records)} certificado(s) na conta selecionada.")
                   if entries is not None else
                   ("Awaiting approved certificate inventory integration."
                    if english else "A aguardar integração aprovada do inventário de certificados."))
        return _render_native_shell(
            _PAGE_SHELL + _INVENTORY_TEMPLATE,
            lang="en" if english else "pt-PT",
            title=title,
            message=message,
            records=records,
            q=query, state_filter=state_value, manager_filter=manager_value,
            next_offset=offset + len(records), has_next=has_next,
            states=tuple(item.value for item in OperationalState),
            english=english,
        )

    def detail(self):
        certificate_id = request.args.get("certificate_id", "")[:32]
        if not re.fullmatch(r"[a-f0-9]{32}", certificate_id):
            abort(404)
        entries = self._authorized_inventory_entries()
        entry = next((item for item in entries or ()
                      if item.certificate_id == certificate_id), None)
        if entry is None:
            abort(404)
        record = entry.record
        settings = getattr(self.context, "settings", None)
        language = settings.get("language", "pt") if settings and hasattr(settings, "get") else "pt"
        english = str(language).lower().startswith("en")
        return _render_native_shell(
            _PAGE_SHELL + _DETAIL_TEMPLATE,
            lang="en" if english else "pt-PT", english=english, record=record,
            domain_refs=entry.domain_refs,
            title=("Certificate details" if english else "Detalhe do certificado"),
        )

    def dns_diagnostics(self):
        """Show DNS evidence only for a Domain ref reauthorized by the Core."""
        domain_ref = request.args.get("domain_ref", "")[:80]
        resources = getattr(self.context, "resources", None)
        get = getattr(resources, "get", None) if resources is not None else None
        if not re.fullmatch(r"res_[a-f0-9]{32}", domain_ref) or not callable(get):
            abort(404)
        domain = get(domain_ref, permission="ssl-manager:diagnose")
        if domain is None or getattr(domain, "type", None) != "domain":
            abort(404)
        related = getattr(resources, "related", None)
        if not callable(related):
            abort(404)

        def current_hostings():
            values = related(domain_ref, self._DOMAIN_HOSTED_ON,
                             permission="ssl-manager:diagnose")
            refs = []
            for hosting in values:
                if getattr(hosting, "type", None) != "hosting":
                    continue
                refs.append((self._resource_ref(hosting, "hosting"),
                             self._resource_revision(hosting)))
            return tuple(sorted(set(refs)))

        try:
            hosting_bindings = current_hostings()
            domain_revision = self._resource_revision(domain)
        except Exception:
            abort(404)
        if not hosting_bindings:
            abort(404)
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        provider = ports.get("core.domain_dns_snapshot") if hasattr(ports, "get") else None
        report = None
        state = "unavailable"
        if provider is not None:
            try:
                report = read_domain_dns_diagnostics(
                    provider, domain_ref=domain_ref, permission="ssl-manager:diagnose")
                state = "partial" if any(
                    item.answer_status == "unavailable" for item in report.answers
                ) or report.caa_policy.error_code else "ok"
                current_domain = get(domain_ref, permission="ssl-manager:diagnose")
                if (current_domain is None
                        or self._resource_revision(current_domain) != domain_revision
                        or current_hostings() != hosting_bindings):
                    report = None
                    state = "changed"
            except Exception:
                # The capability is candidate/optional; never render provider
                # exception text or fall back to a hostname-based resolver.
                report = None
                state = "invalid"
        settings = getattr(self.context, "settings", None)
        language = settings.get("language", "pt") if settings and hasattr(settings, "get") else "pt"
        english = str(language).lower().startswith("en")
        return _render_native_shell(
            _PAGE_SHELL + _DNS_TEMPLATE,
            lang="en" if english else "pt-PT", english=english,
            title=("Domain DNS diagnostics" if english else "Diagnóstico DNS do domínio"),
            report=report, state=state,
        )

    def _assistant_domain(self, resource_id, permission, *,
                          action_local_id, assistant_action_context, client=None):
        """Resolve a resource under the Core v1 action context lease."""
        if (not isinstance(resource_id, str)
                or not re.fullmatch(r"res_[a-f0-9]{32}", resource_id)):
            raise PermissionError("authorized domain resource required")
        action_context = assistant_action_context
        self._require_assistant_action_current(action_context)
        bound_client = getattr(action_context, "client", None)
        if client is not None and client != bound_client:
            raise PermissionError("action client does not match the host context")
        client = bound_client
        account_id = getattr(client, "access_account_id", None)
        if (getattr(action_context, "plugin_id", None) != "ssl-manager"
                or getattr(action_context, "action_id", None)
                    != f"ssl-manager.{action_local_id}"
                or getattr(action_context, "action_version", None) != "1.0.0"
                or getattr(action_context, "capability", None) != permission
                or getattr(action_context, "scope", None) != "resource"
                or getattr(action_context, "service_key", None) != "ssl.hosting"
                or getattr(action_context, "resource_type", None) != "domain"
                or getattr(action_context, "resource_id", None) != resource_id
                or ("domain", resource_id) not in getattr(action_context, "resource_refs", ())):
            raise PermissionError("host action context is missing or mismatched")
        resources = getattr(self.context, "resources", None)
        get = getattr(resources, "get", None) if resources is not None else None
        related = getattr(resources, "related", None) if resources is not None else None
        if not isinstance(account_id, str) or not callable(get) or not callable(related):
            raise PermissionError("active account and resource view required")
        domain = get(resource_id, permission=permission)
        if (domain is None or getattr(domain, "type", None) != "domain"
                or getattr(domain, "account_id", None) != account_id):
            raise PermissionError("domain is outside the active account")
        self._require_assistant_action_current(
            action_context, reason="action authorization changed during resource lookup")
        hostings = tuple(related(resource_id, self._DOMAIN_HOSTED_ON,
                                 permission=permission))
        self._require_assistant_action_current(
            action_context, reason="action authorization changed during relation lookup")
        if not any(getattr(item, "type", None) == "hosting"
                   and getattr(item, "account_id", None) == account_id
                   for item in hostings):
            raise PermissionError("domain has no authorized hosting association")
        return domain, account_id

    @staticmethod
    def _require_assistant_action_current(action_context, *,
                                          reason="host action context is missing or expired"):
        require_current = getattr(action_context, "require_current", None)
        if not callable(require_current) or require_current() is not True:
            raise PermissionError(reason)

    @staticmethod
    def _assistant_public_names(record, canonical_name):
        candidates = tuple(dict.fromkeys((record.primary_name, *record.sans)))
        return tuple(sorted(name for name in candidates
                            if hostname_matches(canonical_name, (name,))))

    def _assistant_inventory_rows(self, domain_ref, canonical_name):
        entries = self._authorized_inventory_entries()
        if entries is None:
            return None
        rows = []
        for entry in entries:
            if domain_ref not in entry.domain_refs:
                continue
            names = self._assistant_public_names(entry.record, canonical_name)
            if not names:
                continue
            record = entry.record
            row = {
                "matching_names": names,
                "manager": record.manager.value,
                "operational_state": record.operational_state.value,
                "source": record.source,
            }
            optional = {
                "issuer": record.issuer,
                "expires_at": record.expires_at.isoformat() if record.expires_at else None,
                "days_remaining": record.days_remaining,
                "fingerprint_sha256": record.fingerprint_sha256,
                "chain_trusted": record.chain_trusted,
                "auto_renewal": record.auto_renewal,
                "last_checked_at": (record.last_checked_at.isoformat()
                                    if record.last_checked_at else None),
            }
            row.update({key: value for key, value in optional.items() if value is not None})
            rows.append(row)
        rows.sort(key=lambda row: (row["expires_at"] is None,
                                   row["expires_at"] or "", row["manager"]))
        return rows

    def assistant_inventory(self, *, parameters, principal, resource_id,
                            idempotency_key, assistant_action_context, client=None):
        domain, _account_id = self._assistant_domain(
            resource_id, "ssl-manager:view",
            action_local_id="inventory.by_domain",
            assistant_action_context=assistant_action_context, client=client)
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        source = ports.get("servers_manager.certificate_inventory.v1") if hasattr(ports, "get") else None
        if not callable(getattr(source, "inventory", None)):
            return {"status": "unavailable", "certificates": [], "truncated": False}
        canonical_name = self._canonical_domain_names(domain)
        rows = []
        for name in sorted(canonical_name):
            current = self._assistant_inventory_rows(resource_id, name)
            if current is None:
                return {"status": "unavailable", "certificates": [], "truncated": False}
            rows.extend(current)
        self._require_assistant_action_current(assistant_action_context)
        unique = {}
        for row in rows:
            identity = (row.get("fingerprint_sha256"), row["manager"],
                        tuple(row["matching_names"]), row.get("expires_at"))
            unique.setdefault(identity, row)
        selected = list(unique.values())[:parameters["limit"]]
        return {"status": "available", "certificates": selected,
                "truncated": len(unique) > len(selected)}

    def assistant_validity(self, *, parameters, principal, resource_id,
                           idempotency_key, assistant_action_context, client=None):
        domain, _account_id = self._assistant_domain(
            resource_id, "ssl-manager:view",
            action_local_id="certificate.validity",
            assistant_action_context=assistant_action_context, client=client)
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        source = ports.get("servers_manager.certificate_inventory.v1") if hasattr(ports, "get") else None
        if not callable(getattr(source, "inventory", None)):
            return {"status": "unavailable", "certificates": [], "truncated": False}
        rows = []
        for name in sorted(self._canonical_domain_names(domain)):
            current = self._assistant_inventory_rows(resource_id, name)
            if current is None:
                return {"status": "unavailable", "certificates": [], "truncated": False}
            rows.extend(current)
        self._require_assistant_action_current(assistant_action_context)
        unique = {}
        for row in rows:
            identity = (row.get("fingerprint_sha256"), row["manager"],
                        tuple(row["matching_names"]), row.get("expires_at"))
            unique.setdefault(identity, row)
        selected = list(unique.values())[:parameters["limit"]]
        result = {"status": "available", "certificates": selected,
                  "truncated": len(unique) > len(selected)}
        return {"status": result["status"], "certificates": [
            {key: row[key] for key in ("matching_names", "expires_at", "days_remaining",
                                       "operational_state", "fingerprint_sha256",
                                       "last_checked_at")
             if key in row}
            for row in result["certificates"]], "truncated": result["truncated"]}

    def assistant_preflight(self, *, parameters, principal, resource_id,
                            idempotency_key, assistant_action_context, client=None):
        domain, _account_id = self._assistant_domain(
            resource_id, "ssl-manager:diagnose",
            action_local_id="domain.preflight",
            assistant_action_context=assistant_action_context, client=client)
        self._canonical_domain_names(domain)
        services = getattr(self.context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services else {}
        provider = ports.get("core.domain_dns_snapshot") if hasattr(ports, "get") else None
        if provider is None:
            return {"status": "unavailable", "assessment": "review_required",
                    "issuance_ready": False, "reason": "dns_capability_unavailable"}
        report = read_domain_dns_diagnostics(
            provider, domain_ref=resource_id, permission="ssl-manager:diagnose")
        # Revalidate ownership/association after the external DNS reads. This is
        # diagnostic evidence only; it never authorizes or triggers issuance.
        current, _ = self._assistant_domain(
            resource_id, "ssl-manager:diagnose",
            action_local_id="domain.preflight",
            assistant_action_context=assistant_action_context, client=client)
        if (self._resource_revision(current) != self._resource_revision(domain)):
            return {"status": "changed", "assessment": "review_required",
                    "issuance_ready": False}
        answers = [{
            "record_type": item.record_type,
            "answer_status": item.answer_status,
            "records": [record for record in item.records
                        if parameters["include_records"] and len(record) <= 4096][:32],
            "records_truncated": bool(parameters["include_records"]
                                       and any(len(record) > 4096 for record in item.records)),
            "dnssec_state": item.dnssec_state,
        } for item in report.answers]
        caa_records = list(report.caa_policy.records) if parameters["include_records"] else []
        return {"status": "available", "assessment": "review_required",
                "issuance_ready": False, "reason": "read_only_diagnostics_only",
                "answers": answers,
                "caa": {"policy_status": report.caa_policy.policy_status,
                        "complete": report.caa_policy.complete,
                        "dnssec_state": report.caa_policy.dnssec_state,
                        "records": [record for record in caa_records
                                    if len(record) <= 4096][:32],
                        "records_truncated": bool(any(
                            len(record) > 4096 for record in caa_records))},
                "dnssec_state": report.dnssec_state,
                "proxy_state": report.proxy_state}

    def _current_resource_bindings(self):
        """Revalidate every stored ref and relation with the current user context."""
        resources = getattr(self.context, "resources", None)
        if resources is None:
            return None
        get = getattr(resources, "get", None)
        related = getattr(resources, "related", None)
        if not callable(get) or not callable(related):
            return None
        permission = "ssl-manager:view"
        storage = getattr(self, "_storage", None)
        if storage is None or not callable(getattr(storage, "connect", None)):
            return None
        connection = storage.connect()
        try:
            repository = CertificateRepository(connection)
            rows = repository.db.execute(
                "SELECT DISTINCT domain_ref,hosting_ref,server_ref,domain_revision,"
                "hosting_revision,server_revision FROM ssl_certificate_domain_bindings"
            ).fetchall()
        finally:
            connection.close()
        bindings = set()
        for row in rows:
            domain_ref, hosting_ref, server_ref = row["domain_ref"], row["hosting_ref"], row["server_ref"]
            domain = get(domain_ref, permission=permission)
            hosting = get(hosting_ref, permission=permission)
            server = get(server_ref, permission=permission)
            if (domain is None or hosting is None or server is None
                    or self._resource_ref(domain, "domain") != domain_ref
                    or self._resource_ref(hosting, "hosting") != hosting_ref
                    or self._resource_ref(server, "server") != server_ref):
                continue
            domain_account = getattr(domain, "account_id", None)
            if (not isinstance(domain_account, str) or not domain_account
                    or getattr(hosting, "account_id", None) != domain_account
                    or getattr(server, "account_id", None) != domain_account):
                continue
            if (self._resource_revision(domain) != row["domain_revision"]
                    or self._resource_revision(hosting) != row["hosting_revision"]
                    or self._resource_revision(server) != row["server_revision"]):
                continue
            domain_hostings = tuple(related(domain_ref, self._DOMAIN_HOSTED_ON,
                                            permission=permission))
            server_hostings = tuple(related(server_ref, self._SERVER_HOSTS_HOSTING,
                                            permission=permission))
            if (not any(self._resource_ref(item, "hosting") == hosting_ref
                        for item in domain_hostings)
                    or not any(self._resource_ref(item, "hosting") == hosting_ref
                               for item in server_hostings)):
                continue
            bindings.add((domain_ref, hosting_ref, server_ref))
        return tuple(sorted(bindings))

    def _authorized_inventory_entries(self):
        """Read private observations only after Core revalidates current refs."""
        storage = getattr(self, "_storage", None)
        bindings = self._current_resource_bindings()
        if storage is None or bindings is None or not callable(getattr(storage, "connect", None)):
            return None
        connection = storage.connect()
        try:
            repository = CertificateRepository(connection)
            rows = repository.list_authorized_domain_observations(bindings)
            grouped = {}
            for row in rows:
                certificate_id = row["certificate_id"]
                grouped.setdefault(certificate_id, set()).add(row["domain_ref"])
            entries = []
            for certificate_id, domain_refs in grouped.items():
                record = repository.get(certificate_id)
                if record is not None:
                    entries.append(_InventoryViewRecord(
                        certificate_id, record, tuple(sorted(domain_refs))))
            return tuple(entries)
        finally:
            connection.close()


_PAGE_SHELL = """<!doctype html><html lang='{{ lang }}'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>{{ title }}</title><style>
*{box-sizing:border-box}.muted{color:var(--muted)}.card{border:1px solid var(--line);border-radius:18px;padding:18px;margin:16px 0;background:var(--panel)}
.toolbar,.filters{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.filters{margin-top:16px}.filters input,.filters select{min-height:40px;padding:8px 10px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:var(--text)}
.button,button{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:8px 14px;border:1px solid var(--line);border-radius:10px;background:var(--accent);color:var(--bg);text-decoration:none;font:inherit;cursor:pointer}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:680px}th,td{text-align:left;padding:12px;border-bottom:1px solid var(--line)}th{font-size:.85rem;color:var(--muted)}td a{color:var(--text);text-decoration-color:var(--accent);text-underline-offset:3px}.badge{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:3px 9px;font-size:.82rem}
dl{display:grid;grid-template-columns:minmax(130px,220px) 1fr;gap:12px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}@media(max-width:560px){dl{grid-template-columns:1fr;gap:5px}dd{margin-bottom:12px}}
</style></head><body><main>{% autoescape true %}"""


def _render_native_shell(source: str, **values):
    """Render plugin content inside Mission Control's native themed shell."""
    try:
        current_app.jinja_env.get_template("client_base.html")
    except TemplateNotFound:
        # The minimal Plugin Contract harness has no Dashboard templates. Keep
        # its standalone rendering useful while using the host shell in DEV.
        return render_template_string(source, **values)
    style = re.search(r"<style>(.*?)</style>", source, re.DOTALL)
    opening = re.search(r"<main(?:\s[^>]*)?>", source, re.IGNORECASE)
    closing = source.lower().rfind("</main>")
    if not opening or closing < opening.end():
        raise RuntimeError("ssl_manager_shell_template_invalid")
    css = style.group(1) if style else ""
    for selector in (r":root", r"html\[data-theme=light\]", r"\*", r"body", r"main"):
        css = re.sub(selector + r"\s*\{[^{}]*\}", "", css, flags=re.IGNORECASE)
    content = source[opening.end():closing]
    template = ("{% extends 'client_base.html' %}{% block title %}{{ title }}{% endblock %}"
                "{% block content %}<style>" + css + "</style>" + content + "{% endblock %}")
    return render_template_string(template, **values)

_INVENTORY_TEMPLATE = """
<header><h1>{{ 'SSL certificate inventory' if english else 'Inventário de certificados SSL' }}</h1>
<p class="muted">{{ message }}</p></header>
{% if records or q or state_filter or manager_filter %}<form class="filters" method="get" action="/ssl-manager">
<input name="q" maxlength="120" value="{{ q }}" placeholder="{{ 'Domain or SAN' if english else 'Domínio ou SAN' }}" aria-label="{{ 'Search certificates' if english else 'Pesquisar certificados' }}">
<select name="manager" aria-label="{{ 'Manager' if english else 'Gestor' }}"><option value="">{{ 'All managers' if english else 'Todos os gestores' }}</option>
{% for value in ('caddy','certbot','unknown') %}<option value="{{ value }}" {% if manager_filter==value %}selected{% endif %}>{{ value }}</option>{% endfor %}</select>
<select name="state" aria-label="{{ 'Status' if english else 'Estado' }}"><option value="">{{ 'All statuses' if english else 'Todos os estados' }}</option>
{% for value in states %}<option value="{{ value }}" {% if state_filter==value %}selected{% endif %}>{{ value|replace('_',' ') }}</option>{% endfor %}</select>
<button type="submit">{{ 'Filter' if english else 'Filtrar' }}</button></form>{% endif %}
<section class="card"><div class="table-wrap"><table><thead><tr><th>{{ 'Domain' if english else 'Domínio' }}</th><th>{{ 'Manager' if english else 'Gestor' }}</th><th>{{ 'Issuer' if english else 'Emissor' }}</th><th>{{ 'Expires' if english else 'Expiração' }}</th><th>{{ 'Renewal' if english else 'Renovação' }}</th><th>{{ 'State' if english else 'Estado' }}</th></tr></thead><tbody>
{% for record in records %}<tr><td><a href="/ssl-manager/certificate?certificate_id={{ record.certificate_id|urlencode }}">{{ record.primary_name }}</a></td><td><span class="badge">{{ record.manager.value }}</span></td><td>{{ record.issuer or '—' }}</td><td>{{ record.expires_at or '—' }}</td><td>{{ ('Automatic' if english else 'Automática') if record.auto_renewal else (('Unknown' if english else 'Desconhecida') if record.auto_renewal is none else ('Manual' if english else 'Manual')) }}</td><td>{{ record.operational_state.value|replace('_',' ') }}</td></tr>
{% else %}<tr><td colspan="6" class="muted">{{ 'No certificates match this view.' if english else 'Não existem certificados nesta vista.' }}</td></tr>{% endfor %}</tbody></table></div></section>
{% if has_next %}<nav class="toolbar"><a class="button" href="/ssl-manager?q={{ q|urlencode }}&manager={{ manager_filter|urlencode }}&state={{ state_filter|urlencode }}&offset={{ next_offset }}">{{ 'Load more' if english else 'Carregar mais' }}</a></nav>{% endif %}{% endautoescape %}</main></body></html>"""

_DETAIL_TEMPLATE = """
<nav><a href="/ssl-manager">{{ 'Back to inventory' if english else 'Voltar ao inventário' }}</a></nav>
<header><h1>{{ record.primary_name }}</h1><p class="muted">{{ 'Certificate details' if english else 'Detalhe do certificado' }}</p></header>
<section class="card"><dl>
<dt>{{ 'Manager' if english else 'Gestor' }}</dt><dd>{{ record.manager.value }}</dd>
<dt>{{ 'State' if english else 'Estado' }}</dt><dd><span class="badge">{{ record.operational_state.value|replace('_',' ') }}</span></dd>
<dt>{{ 'Subject alternative names' if english else 'Nomes alternativos (SAN)' }}</dt><dd>{{ record.sans|join(', ') or '—' }}</dd>
<dt>{{ 'Issuer' if english else 'Emissor' }}</dt><dd>{{ record.issuer or '—' }}</dd>
<dt>{{ 'Valid from' if english else 'Válido desde' }}</dt><dd>{{ record.issued_at or '—' }}</dd>
<dt>{{ 'Expires' if english else 'Expira em' }}</dt><dd>{{ record.expires_at or '—' }}</dd>
<dt>SHA-256</dt><dd>{{ record.fingerprint_sha256 or '—' }}</dd>
<dt>{{ 'Chain trusted' if english else 'Cadeia validada' }}</dt><dd>{{ record.chain_trusted if record.chain_trusted is not none else ('Unknown' if english else 'Desconhecida') }}</dd>
<dt>{{ 'Native renewal' if english else 'Renovação nativa' }}</dt><dd>{{ ('Automatic' if english else 'Automática') if record.auto_renewal else (('Unknown' if english else 'Desconhecida') if record.auto_renewal is none else ('Manual' if english else 'Manual')) }}</dd>
<dt>{{ 'Observation source' if english else 'Origem da observação' }}</dt><dd>{{ record.source }}</dd>
<dt>{{ 'Last checked' if english else 'Última verificação' }}</dt><dd>{{ record.last_checked_at or '—' }}</dd>
</dl></section>
{% if domain_refs %}<section class="card"><h2>{{ 'DNS diagnostics' if english else 'Diagnóstico DNS' }}</h2><ul>{% for domain_ref in domain_refs %}<li><a href="/ssl-manager/dns?domain_ref={{ domain_ref|urlencode }}">{{ ('Inspect authorized Domain ' if english else 'Consultar domínio autorizado ') }}{{ loop.index }}</a></li>{% endfor %}</ul></section>{% endif %}
<p class="muted">{{ 'The installed origin certificate and the public endpoint certificate are separate observations; neither is inferred from this inventory record.' if english else 'O certificado instalado na origem e o certificado do endpoint público são observações distintas; este registo de inventário não infere nenhum deles.' }}</p>
{% endautoescape %}</main></body></html>"""

_DNS_TEMPLATE = """
<nav><a href="/ssl-manager">{{ 'Back to inventory' if english else 'Voltar ao inventário' }}</a></nav>
<header><h1>{{ 'Domain DNS diagnostics' if english else 'Diagnóstico DNS do domínio' }}</h1>
<p class="muted">{% if state=='unavailable' %}{{ 'The approved Core DNS capability is unavailable.' if english else 'A capability DNS aprovada do Core não está disponível.' }}{% elif state=='invalid' %}{{ 'DNS evidence could not be validated.' if english else 'Não foi possível validar a resposta DNS.' }}{% elif state=='changed' %}{{ 'Domain or hosting association changed during the lookup; results were discarded.' if english else 'O domínio ou alojamento mudou durante a consulta; os resultados foram descartados.' }}{% elif state=='partial' %}{{ 'Some DNS observations are unavailable.' if english else 'Algumas observações DNS estão indisponíveis.' }}{% else %}{{ 'Read-only observations from the approved DNS resolver.' if english else 'Observações read-only do resolver DNS aprovado.' }}{% endif %}</p></header>
{% if report %}<section class="card"><dl>
<dt>{{ 'Domain' if english else 'Domínio' }}</dt><dd>{{ report.query_name or '—' }}</dd>
<dt>DNSSEC</dt><dd>{{ report.dnssec_state }}</dd>
<dt>{{ 'CDN / proxy' if english else 'CDN / proxy' }}</dt><dd>{{ report.proxy_state }}</dd>
</dl></section>
<section class="card"><h2>{{ 'Records' if english else 'Registos' }}</h2><div class="table-wrap"><table><thead><tr><th>{{ 'Type' if english else 'Tipo' }}</th><th>{{ 'Result' if english else 'Resultado' }}</th><th>DNSSEC</th><th>{{ 'Values' if english else 'Valores' }}</th></tr></thead><tbody>
{% for item in report.answers %}<tr><td>{{ item.record_type }}</td><td>{{ item.answer_status }}{% if item.error_code %} ({{ item.error_code }}){% endif %}</td><td>{{ item.dnssec_state }}</td><td>{{ item.records|join(', ') or '—' }}</td></tr>{% endfor %}
</tbody></table></div></section>
<section class="card"><h2>CAA</h2><dl><dt>{{ 'Policy status' if english else 'Estado da política' }}</dt><dd>{{ report.caa_policy.policy_status }}{% if report.caa_policy.error_code %} ({{ report.caa_policy.error_code }}){% endif %}</dd><dt>{{ 'Effective name' if english else 'Nome efetivo' }}</dt><dd>{{ report.caa_policy.effective_name or '—' }}</dd><dt>{{ 'Records' if english else 'Registos' }}</dt><dd>{{ report.caa_policy.records|join(', ') or '—' }}</dd><dt>{{ 'Complete' if english else 'Completa' }}</dt><dd>{{ report.caa_policy.complete }}</dd></dl></section>{% endif %}
{% endautoescape %}</main></body></html>"""
