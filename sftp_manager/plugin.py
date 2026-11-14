"""Atlas Plugin SDK v1 adapter for the independent SFTP Manager."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
import uuid

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

from .contracts import SftpAccess, SftpHosting
from .service import SftpHostingUnavailable, SftpManager, SftpManagerUnavailable, SftpOperationUncertain


class SftpManagerPlugin:
    def __init__(self):
        self._context = None
        self._bundle = None
        self._provided_bundle = None
        self._resources = None
        self._manager = None
        self._dev_demo6_enabled = False

    def register(self, context):
        if context.name != "sftp-manager":
            raise RuntimeError("SFTP Manager manifest/plugin ID mismatch")
        self._context = context
        self._resources = getattr(context, "resources", None)
        ports = getattr(context.services, "plugin_ports", {})
        self._bundle = ports.get("sftp-manager") if isinstance(ports, Mapping) else None
        self._provided_bundle = self._bundle
        if isinstance(self._bundle, Mapping):
            self._set_manager(self._bundle)

        # Core's approved wheel loader uses a verified import hook. Its module
        # spec has the RECORD-verified origin, but Python intentionally does
        # not set ``__file__`` for that loader. Give Flask the package path
        # explicitly so template/static discovery works for both verified
        # wheel imports and ordinary source-based tests.
        module_origin = getattr(getattr(__import__(__name__), "__spec__", None),
                                "origin", None)
        if not isinstance(module_origin, str) or not module_origin:
            raise RuntimeError("SFTP Manager package origin is unavailable")
        package_root = Path(module_origin).resolve().parent
        bp = Blueprint("sftp_manager", __name__, root_path=str(package_root),
                       template_folder="templates",
                       static_folder="static")

        @bp.before_request
        def limit_request_body():
            if request.content_length is not None and request.content_length > 16384:
                return jsonify(error="request_too_large"), 413

        @bp.get("/")
        def index():
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None:
                return jsonify(error="unauthenticated"), 401
            if self._manager is None:
                return self._unavailable()
            try:
                resolver = self._resolver()
                if item.role == "superadmin":
                    hostings = resolver.list_for_admin()
                    client = None
                else:
                    client = self._active_client(item)
                    if not client:
                        return jsonify(error="client_context_unavailable"), 403
                    hostings = resolver.list_authorized(item, client, "sftp-manager:view")
                if len(hostings) > 1000:
                    return jsonify(error="hosting_inventory_too_large"), 503
            except Exception:
                return self._unavailable()
            rows = []
            for hosting in hostings:
                if not self._valid_hosting(hosting, None if item.role == "superadmin" else client):
                    continue
                if self._dev_demo6_enabled and item.role != "superadmin":
                    return jsonify(error="forbidden"), 403
                if not self._dev_demo6_enabled and not self._core_authorizes(
                        item, hosting, "sftp-manager:view"):
                    continue
                accesses = self._manager.list_accesses(hosting)
                rows.append(self._hosting_row(hosting, accesses, item.role == "superadmin"))
            return render_template("index.html", rows=rows,
                lang=self._language(), admin=item.role == "superadmin")

        # The Core route guard resolves a host-owned HostingContext for a
        # Flask view argument named ``hosting_id`` before the handler runs.
        # Keep this adapter's route reference plugin-owned so the explicit
        # Superadmin-only DEV resolver can provide the scope when Servers
        # Manager has no operational context yet. The URL is unchanged and
        # this handler still performs the plugin permission/scope checks.
        @bp.get("/hostings/<hosting_ref>")
        def hosting_detail(hosting_ref):
            item, hosting, failure = self._resolve_authorized_hosting(hosting_ref, "sftp-manager:view")
            if failure:
                return failure
            accesses = self._manager.list_accesses(hosting)
            return render_template("detail.html", row=self._hosting_row(hosting, accesses,
                item.role == "superadmin"), accesses=accesses, lang=self._language(),
                admin=item.role == "superadmin")

        @bp.post("/hostings/<hosting_ref>/accesses")
        def create_access(hosting_ref):
            item, hosting, failure = self._resolve_authorized_hosting(hosting_ref, "sftp-manager:create")
            if failure:
                return failure
            data = request.get_json(silent=True) if request.is_json else request.form
            data = data or {}
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:create")
                record = self._manager.create_access(hosting, data.get("label"),
                    data.get("public_key"), data.get("operation_id"))
            except ValueError as exc:
                return jsonify(error="invalid_request", message=str(exc)), 400
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return jsonify(error="operation_pending_reconciliation"), 202
            except Exception:
                return jsonify(error="sftp_manager_unavailable"), 503
            result = {"access": self._public_access(record),
                "connection": {"host": hosting.endpoint, "port": hosting.port,
                               "username": record.username,
                               "host_key_fingerprint": hosting.host_key_fingerprint}}
            if request.is_json:
                return jsonify(result), 201
            return render_template("created.html", row=self._hosting_row(hosting, (),
                item.role == "superadmin"), access=result["access"],
                connection=result["connection"], lang=self._language()), 201

        @bp.post("/accesses/<access_id>/revoke")
        def revoke_access(access_id):
            access = self._access(access_id)
            if access is None:
                return jsonify(error="access_unavailable"), 404
            item, hosting, failure = self._resolve_authorized_hosting(
                access.hosting_id, "sftp-manager:revoke", expected_client=access.client_id)
            if failure:
                return failure
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:revoke")
                updated = self._manager.revoke_access(hosting, access, self._operation_id())
            except ValueError as exc:
                return jsonify(error="invalid_request", message=str(exc)), 400
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return jsonify(error="operation_pending_reconciliation"), 202
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except Exception:
                return jsonify(error="sftp_manager_unavailable"), 503
            if not request.is_json:
                if item.role == "superadmin":
                    return redirect(url_for("sftp_manager.admin_accesses",
                        client_id=hosting.client_id, hosting_ref=hosting.hosting_id), code=303)
                return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?revoked=1", code=303)
            return jsonify({"access": self._public_access(updated)}), 200

        @bp.post("/accesses/<access_id>/replace-key")
        def replace_key(access_id):
            access = self._access(access_id)
            if access is None:
                return jsonify(error="access_unavailable"), 404
            item, hosting, failure = self._resolve_authorized_hosting(
                access.hosting_id, "sftp-manager:replace-key", expected_client=access.client_id)
            if failure:
                return failure
            data = request.get_json(silent=True) if request.is_json else request.form
            data = data or {}
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:replace-key")
                updated = self._manager.replace_key(hosting, access,
                    data.get("public_key"), data.get("operation_id"))
            except ValueError as exc:
                return jsonify(error="invalid_request", message=str(exc)), 400
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return jsonify(error="operation_pending_reconciliation"), 202
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except Exception:
                return jsonify(error="sftp_manager_unavailable"), 503
            if not request.is_json:
                return redirect(url_for("sftp_manager.hosting_detail",
                    hosting_ref=hosting.hosting_id, lang=self._language()) + "?replaced=1", code=303)
            return jsonify({"access": self._public_access(updated)}), 200

        @bp.get("/admin/<client_id>/<hosting_ref>")
        def admin_accesses(client_id, hosting_ref):
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None or item.role != "superadmin":
                return jsonify(error="forbidden"), 403
            hosting = self._resolve(client_id, hosting_ref)
            if not hosting:
                return jsonify(error="hosting_unavailable"), 404
            if not self._dev_demo6_enabled and not self._core_authorizes(
                    item, hosting, "sftp-manager:admin"):
                return jsonify(error="forbidden"), 403
            if self._manager is None:
                return self._unavailable()
            accesses = self._manager.list_accesses(hosting)
            return render_template("admin.html", row=self._hosting_row(hosting, accesses, True),
                accesses=accesses, lang=self._language())

        @bp.get("/admin/<client_id>/<hosting_ref>/agent")
        def admin_agent_status(client_id, hosting_ref):
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None or item.role != "superadmin":
                return jsonify(error="forbidden"), 403
            hosting = self._resolve(client_id, hosting_ref)
            if not hosting:
                return jsonify(error="hosting_unavailable"), 404
            if not self._dev_demo6_enabled and not self._core_authorizes(
                    item, hosting, "sftp-manager:agents"):
                return jsonify(error="forbidden"), 403
            try:
                state = self._agent().status(hosting.server_id)
                # Return only the stable, non-secret operational summary.
                return jsonify({"server_id": hosting.server_id,
                    "reachable": state.get("reachable") is True,
                    "version": state.get("version") if isinstance(state.get("version"), str) else None,
                    "capabilities": sorted(hosting.capabilities)})
            except Exception:
                return jsonify(error="agent_unavailable"), 503

        policies = {
            # Core authentication is enforced on every request. The plugin
            # revalidates its declared permission and hosting scope in-handler;
            # this also supports standalone DEV, whose local auth intentionally
            # exposes only core:authenticated to Superadmin.
            "index": {"GET": "core:authenticated"},
            "static": {"GET": "core:authenticated"},
            "hosting_detail": {"GET": "core:authenticated"},
            "create_access": {"POST": "core:authenticated"},
            "revoke_access": {"POST": "core:authenticated"},
            "replace_key": {"POST": "core:authenticated"},
            "admin_accesses": {"GET": "core:authenticated"},
            "admin_agent_status": {"GET": "core:authenticated"},
        }
        for permission in ("sftp-manager:view", "sftp-manager:create",
                "sftp-manager:replace-key", "sftp-manager:revoke",
                "sftp-manager:admin", "sftp-manager:agents"):
            context.add_permission(permission)
        context.add_blueprint(bp, url_prefix="/sftp-manager", policies=policies)
        context.add_menu_item({"key": "sftp-manager.home",
            "label": {"pt": "Acessos SFTP", "en": "SFTP Access"},
            "endpoint": "sftp_manager.index", "permission": "sftp-manager:view"})

    def _set_manager(self, bundle):
        repo = bundle.get("repository") if isinstance(bundle, Mapping) else None
        agent = bundle.get("agent") if isinstance(bundle, Mapping) else None
        self._manager = None
        if repo is not None:
            clock = bundle.get("clock") or _Clock()
            self._manager = SftpManager(repo, agent, clock, resources=self._resources)
            self._manager.audit = self._context.services.audit

    def _refresh_dev_adapter(self):
        if self._provided_bundle is not None:
            return
        settings = getattr(self._context, "settings", None)
        getter = getattr(settings, "get", None)
        try:
            enabled = getter("sftp-manager.dev_demo6_enabled") is True
            account_id = getter("sftp-manager.dev_demo6_account_id")
            fingerprint = getter("sftp-manager.dev_demo6_host_key_fingerprint")
            if not enabled or not account_id or not fingerprint:
                self._dev_demo6_enabled = False
                self._manager = None
                self._bundle = None
                return
            from .dev_demo6 import build_demo6_bundle
            bundle = build_demo6_bundle(account_id, fingerprint)
            self._dev_demo6_enabled = True
            self._bundle = bundle
            self._set_manager(bundle)
        except Exception:
            # A partially configured adapter stays unavailable; no fallback
            # hosting, path, or network target is inferred.
            self._dev_demo6_enabled = False
            self._manager = None
            self._bundle = None

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        self._manager = None
        self._bundle = None
        self._provided_bundle = None
        self._context = None
        self._dev_demo6_enabled = False

    def _identity(self):
        try:
            identity = self._context.services.identity.current_identity()
            return identity if identity and identity.authenticated else None
        except Exception:
            return None

    def _active_client(self, identity):
        resolver = getattr(self._context.services, "client_context", None)
        if not callable(resolver):
            return None
        client = resolver()
        if client is None or not getattr(client, "owner_account_id", None):
            return None
        # Hosting inventory keys are owned by the Core-resolved account. The
        # Core route guard separately evaluates the active access/delegation.
        return client.owner_account_id

    def _resolve_authorized_hosting(self, hosting_id, permission, expected_client=None):
        self._refresh_dev_adapter()
        identity = self._identity()
        if identity is None:
            return None, None, (jsonify(error="unauthenticated"), 401)
        if self._dev_demo6_enabled:
            if identity.role != "superadmin":
                return identity, None, (jsonify(error="forbidden"), 403)
            hosting = self._resolve(self._bundle["hosting_resolver"].account_id,
                                    hosting_id)
            if not hosting or (expected_client and expected_client != hosting.client_id):
                return identity, None, (jsonify(error="hosting_unavailable"), 404)
            return identity, hosting, None
        client_id = expected_client
        if identity.role != "superadmin":
            client_id = self._active_client(identity)
            if not client_id or (expected_client and expected_client != client_id):
                return identity, None, (jsonify(error="hosting_unavailable"), 404)
        elif client_id is None:
            resolver = getattr(self._context.services, "hosting_context", None)
            resolved_context = resolver(hosting_id) if callable(resolver) else None
            client_id = getattr(resolved_context, "owner_account_id", None)
        hosting = self._resolve(client_id, hosting_id) if client_id else None
        host_context_resolver = getattr(self._context.services, "hosting_context", None)
        host_context = host_context_resolver(hosting_id) if callable(host_context_resolver) else None
        if (not hosting or host_context is None
                or getattr(host_context, "owner_account_id", None) != hosting.client_id
                or (expected_client is not None and hosting.client_id != expected_client)):
            return identity, None, (jsonify(error="hosting_unavailable"), 404)
        if not self._core_authorizes(identity, hosting, permission):
            return identity, None, (jsonify(error="forbidden"), 403)
        return identity, hosting, None

    def _revalidate_before_effect(self, identity, hosting, permission):
        self._refresh_dev_adapter()
        if self._dev_demo6_enabled:
            current = self._identity()
            resolver = self._bundle.get("hosting_resolver")
            if (current is None or current.role != "superadmin"
                    or current.subject_id != identity.subject_id
                    or resolver.resolve(hosting.client_id, hosting.hosting_id) != hosting):
                raise SftpHostingUnavailable("DEV demo6 authorization is unavailable.")
            return
        if not self._core_authorizes(identity, hosting, permission):
            raise SftpHostingUnavailable("Core authorization denied the operation.")

    def _core_authorizes(self, identity, hosting, permission):
        try:
            authorization = self._context.services.authorization
            hosting_context_resolver = getattr(self._context.services, "hosting_context", None)
            host_context = (hosting_context_resolver(hosting.hosting_id)
                if callable(hosting_context_resolver) else None)
            if (host_context is None
                    or getattr(host_context, "owner_account_id", None) != hosting.client_id):
                return False
            client_resolver = getattr(self._context.services, "client_context", None)
            client = (client_resolver() if identity.role != "superadmin"
                      and callable(client_resolver) else None)
            if identity.role != "superadmin":
                delegation_id = getattr(client, "delegation_id", None)
                delegation = getattr(self._context.services, "delegation", None)
                if delegation_id and (delegation is None or not delegation.revalidate(delegation_id)):
                    return False
            from core.contracts import AuthorizationRequest
            decision = authorization.authorize(AuthorizationRequest(
                identity=identity, permission=permission,
                client=client, hosting=host_context, resource_id=hosting.hosting_id,
            ))
            if not decision or decision.allowed is not True:
                return False
            if decision.delegation_id:
                delegation = getattr(self._context.services, "delegation", None)
                if delegation is None or not delegation.revalidate(decision.delegation_id):
                    return False
            return True
        except Exception:
            return False

    def _resolve(self, client_id, hosting_id):
        self._refresh_dev_adapter()
        try:
            hosting = self._resolver().resolve(client_id, hosting_id)
            if self._valid_hosting(hosting, client_id):
                return hosting
        except Exception:
            pass
        return None

    def _valid_hosting(self, hosting, client_id):
        return (isinstance(hosting, SftpHosting) and hosting.hosting_id
                and hosting.client_id and (client_id is None or hosting.client_id == client_id))

    def _resolver(self):
        self._refresh_dev_adapter()
        resolver = self._bundle.get("hosting_resolver") if isinstance(self._bundle, Mapping) else None
        if resolver is None:
            raise SftpManagerUnavailable("Hosting inventory adapter is unavailable.")
        return resolver

    def _agent(self):
        self._refresh_dev_adapter()
        agent = self._bundle.get("agent") if isinstance(self._bundle, Mapping) else None
        if agent is None:
            raise SftpManagerUnavailable("SFTP agent adapter is unavailable.")
        return agent

    def _access(self, access_id):
        # DEV composition recreates its fixed adapter per request. Ensure
        # revoke/key replacement can resolve the durable record even when the
        # first request handled by this instance is a mutation route.
        self._refresh_dev_adapter()
        if self._manager is None:
            return None
        try:
            access = self._manager.repository.get_access(access_id)
            return access if isinstance(access, SftpAccess) else None
        except Exception:
            return None

    def _operation_id(self):
        data = request.get_json(silent=True) if request.is_json else request.form
        return (data or {}).get("operation_id") or str(uuid.uuid4())

    @staticmethod
    def _public_access(access):
        return {"id": access.access_id, "hosting_id": access.hosting_id,
            "label": access.label, "username": access.username,
            "fingerprint": access.fingerprint, "status": access.status,
            "created_at": access.created_at, "revoked_at": access.revoked_at}

    def _hosting_row(self, hosting, accesses, admin):
        agent_configured = isinstance(self._bundle, Mapping) and self._bundle.get("agent") is not None
        available = (agent_configured and hosting.management_state == "ready"
                     and "public_key_auth" in hosting.capabilities)
        return {"id": hosting.hosting_id, "client_id": hosting.client_id,
            "name": hosting.name, "domain": hosting.primary_domain or "—",
            "server": hosting.server_name, "endpoint": hosting.endpoint,
            "port": hosting.port, "host_key_fingerprint": hosting.host_key_fingerprint,
            "state": hosting.state,
            "available": available, "accesses": accesses,
            "admin": admin}

    @staticmethod
    def _language():
        return "en" if request.args.get("lang") == "en" else "pt"

    @staticmethod
    def _unavailable():
        return jsonify(error="integration_not_configured",
            message="SFTP access integration is not configured."), 503


class _Clock:
    def now(self):
        return datetime.now(timezone.utc)


def create_plugin():
    return SftpManagerPlugin()
