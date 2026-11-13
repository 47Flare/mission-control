"""Atlas Plugin SDK v1 adapter for the independent SFTP Manager."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import uuid

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

from .contracts import SftpAccess, SftpHosting
from .service import SftpHostingUnavailable, SftpManager, SftpManagerUnavailable, SftpOperationUncertain


class SftpManagerPlugin:
    def __init__(self):
        self._context = None
        self._bundle = None
        self._resources = None
        self._manager = None

    def register(self, context):
        if context.name != "sftp-manager":
            raise RuntimeError("SFTP Manager manifest/plugin ID mismatch")
        self._context = context
        self._resources = getattr(context, "resources", None)
        ports = getattr(context.services, "plugin_ports", {})
        self._bundle = ports.get("sftp-manager") if isinstance(ports, Mapping) else None
        if isinstance(self._bundle, Mapping):
            repo = self._bundle.get("repository")
            agent = self._bundle.get("agent")
            if repo is not None:
                clock = self._bundle.get("clock", _Clock())
                self._manager = SftpManager(repo, agent, clock, resources=self._resources)
                self._manager.audit = context.services.audit

        bp = Blueprint("sftp_manager", __name__, template_folder="templates",
                       static_folder="static")

        @bp.before_request
        def limit_request_body():
            if request.content_length is not None and request.content_length > 16384:
                return jsonify(error="request_too_large"), 413

        @bp.get("/")
        def index():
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
                accesses = self._manager.list_accesses(hosting)
                rows.append(self._hosting_row(hosting, accesses, item.role == "superadmin"))
            return render_template("index.html", rows=rows,
                lang=self._language(), admin=item.role == "superadmin")

        @bp.get("/hostings/<hosting_id>")
        def hosting_detail(hosting_id):
            item, hosting, failure = self._resolve_authorized_hosting(hosting_id, "sftp-manager:view")
            if failure:
                return failure
            accesses = self._manager.list_accesses(hosting)
            return render_template("detail.html", row=self._hosting_row(hosting, accesses,
                item.role == "superadmin"), accesses=accesses, lang=self._language(),
                admin=item.role == "superadmin")

        @bp.post("/hostings/<hosting_id>/accesses")
        def create_access(hosting_id):
            item, hosting, failure = self._resolve_authorized_hosting(hosting_id, "sftp-manager:create")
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
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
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
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return jsonify(error="operation_pending_reconciliation"), 202
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except Exception:
                return jsonify(error="sftp_manager_unavailable"), 503
            if not request.is_json:
                if item.role == "superadmin":
                    return redirect(url_for("sftp_manager.admin_accesses",
                        client_id=hosting.client_id, hosting_id=hosting.hosting_id), code=303)
                return redirect(url_for("sftp_manager.hosting_detail",
                    hosting_id=hosting.hosting_id, lang=self._language()) + "?revoked=1", code=303)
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
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return jsonify(error="operation_pending_reconciliation"), 202
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_id=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return jsonify(error="hosting_unavailable"), 409
            except Exception:
                return jsonify(error="sftp_manager_unavailable"), 503
            if not request.is_json:
                return redirect(url_for("sftp_manager.hosting_detail",
                    hosting_id=hosting.hosting_id, lang=self._language()) + "?replaced=1", code=303)
            return jsonify({"access": self._public_access(updated)}), 200

        @bp.get("/admin/<client_id>/<hosting_id>")
        def admin_accesses(client_id, hosting_id):
            item = self._identity()
            if item is None or item.role != "superadmin":
                return jsonify(error="forbidden"), 403
            hosting = self._resolve(client_id, hosting_id)
            if not hosting:
                return jsonify(error="hosting_unavailable"), 404
            if self._manager is None:
                return self._unavailable()
            accesses = self._manager.list_accesses(hosting)
            return render_template("admin.html", row=self._hosting_row(hosting, accesses, True),
                accesses=accesses, lang=self._language())

        @bp.get("/admin/<client_id>/<hosting_id>/agent")
        def admin_agent_status(client_id, hosting_id):
            item = self._identity()
            if item is None or item.role != "superadmin":
                return jsonify(error="forbidden"), 403
            hosting = self._resolve(client_id, hosting_id)
            if not hosting:
                return jsonify(error="hosting_unavailable"), 404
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
            "index": {"GET": "sftp-manager:view"},
            "static": {"GET": "sftp-manager:view"},
            "hosting_detail": {"GET": "sftp-manager:view"},
            "create_access": {"POST": "sftp-manager:create"},
            "revoke_access": {"POST": "sftp-manager:revoke"},
            "replace_key": {"POST": "sftp-manager:replace-key"},
            "admin_accesses": {"GET": "sftp-manager:admin"},
            "admin_agent_status": {"GET": "sftp-manager:agents"},
        }
        for permission in set(value for policy in policies.values()
                              for value in (policy.values() if isinstance(policy, dict) else (policy,))):
            values = (permission,)
            for value in values:
                context.add_permission(value)
        context.add_blueprint(bp, url_prefix="/sftp-manager", policies=policies)
        context.add_menu_item({"key": "sftp-manager.home",
            "label": {"pt": "Acessos SFTP", "en": "SFTP Access"},
            "endpoint": "sftp_manager.index", "permission": "sftp-manager:view"})

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        self._manager = None
        self._bundle = None
        self._context = None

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
        identity = self._identity()
        if identity is None:
            return None, None, (jsonify(error="unauthenticated"), 401)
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
        return identity, hosting, None

    def _revalidate_before_effect(self, identity, hosting, permission):
        authorization = self._context.services.authorization
        hosting_context_resolver = getattr(self._context.services, "hosting_context", None)
        host_context = hosting_context_resolver(hosting.hosting_id) if callable(hosting_context_resolver) else None
        if host_context is None or getattr(host_context, "owner_account_id", None) != hosting.client_id:
            raise SftpHostingUnavailable("Hosting authorization context is unavailable.")
        # The route policy checked the live Core permission and hosting scope.
        # Revalidate delegations immediately before the remote side effect.
        if identity.role != "superadmin":
            client_resolver = getattr(self._context.services, "client_context", None)
            client = client_resolver() if callable(client_resolver) else None
            delegation_id = getattr(client, "delegation_id", None)
            delegation = getattr(self._context.services, "delegation", None)
            if delegation_id and (delegation is None or not delegation.revalidate(delegation_id)):
                raise SftpHostingUnavailable("Delegated authorization has expired.")
        # Re-enter the Core authorization service using the SDK's public request
        # type loaded lazily; failure to construct/authorize always blocks effect.
        from core.contracts import AuthorizationRequest
        decision = authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission,
            client=(client_resolver() if identity.role != "superadmin" and callable(client_resolver) else None),
            hosting=host_context, resource_id=hosting.hosting_id,
        ))
        if not decision or decision.allowed is not True:
            raise SftpHostingUnavailable("Core authorization denied the operation.")
        if decision.delegation_id:
            delegation = getattr(self._context.services, "delegation", None)
            if delegation is None or not delegation.revalidate(decision.delegation_id):
                raise SftpHostingUnavailable("Delegated authorization has expired.")

    def _resolve(self, client_id, hosting_id):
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
        resolver = self._bundle.get("hosting_resolver") if isinstance(self._bundle, Mapping) else None
        if resolver is None:
            raise SftpManagerUnavailable("Hosting inventory adapter is unavailable.")
        return resolver

    def _agent(self):
        agent = self._bundle.get("agent") if isinstance(self._bundle, Mapping) else None
        if agent is None:
            raise SftpManagerUnavailable("SFTP agent adapter is unavailable.")
        return agent

    def _access(self, access_id):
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
