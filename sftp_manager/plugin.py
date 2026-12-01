"""Atlas Plugin SDK v1 adapter for the independent SFTP Manager."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
import uuid
from dataclasses import fields

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

from .contracts import SftpAccess, SftpHosting
from .registry_hosting import RegistryHostingResolver
from .service import SftpHostingUnavailable, SftpManager, SftpManagerUnavailable, SftpOperationUncertain


_LOGGER = logging.getLogger(__name__)
_SAFE_DIAGNOSTIC_VALUE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_SAFE_ENTITLEMENT_CODES = frozenset({
    "service_entitlement_not_declared", "authentication_required",
    "account_context_required", "account_context_invalid", "service_not_active",
    "permission_denied",
})
_SAFE_CREATE_REASON_CODES = frozenset({
    "agent_capabilities_unavailable", "agent_capabilities_invalid",
    "agent_policy_not_ready", "agent_operation_unsupported",
    "sftp_hosting_unavailable",
})


def _log_create_failure(stage, exc):
    """Log only bounded diagnostic labels; never exception text or request data."""
    error_type = type(exc).__name__
    if not _SAFE_DIAGNOSTIC_VALUE.fullmatch(error_type):
        error_type = "UnknownError"
    code = getattr(exc, "code", None)
    if (code is None and error_type == "ServiceEntitlementsDenied"
            and str(exc) in _SAFE_ENTITLEMENT_CODES):
        code = str(exc)
    if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_]{1,64}\Z", code):
        code = "none"
    _LOGGER.warning("sftp_create_failed stage=%s error_type=%s error_code=%s",
                    stage, error_type, code)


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
        # Optional SDK extension. The Core remains the authority for whether
        # this declared action is approved and visible to an OAuth principal.
        register_action = getattr(context, "register_assistant_action", None)
        if callable(register_action):
            from .assistant_actions import register_actions
            register_actions(self, register_action)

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
                return self._friendly_error(413, "request_too_large")

        @bp.get("/")
        def index():
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None:
                return self._friendly_error(401, "unauthenticated")
            if self._manager is None:
                return self._unavailable()
            selected_context = None
            try:
                resolver = self._resolver()
                if item.role == "superadmin" and not self._dev_demo6_enabled:
                    account_id = request.args.get("account_id")
                    if not account_id:
                        return self._render_account_picker()
                    selected_context = self._account_context(account_id)
                    if selected_context is None:
                        return self._friendly_error(404, "account_unavailable")
                    client = selected_context.access_account_id
                    hostings = resolver.list_authorized(item, client,
                        "sftp-manager:view", context=selected_context)
                elif item.role == "superadmin" and self._dev_demo6_enabled:
                    hostings = resolver.list_for_admin()
                    client = None
                else:
                    client = self._active_client(item)
                    if not client:
                        return self._friendly_error(403, "client_context_unavailable")
                    hostings = resolver.list_authorized(item, client, "sftp-manager:view")
                if len(hostings) > 1000:
                    return self._friendly_error(503, "hosting_inventory_too_large")
            except Exception:
                return self._unavailable()
            rows = []
            for hosting in hostings:
                if not self._valid_hosting(hosting, client):
                    continue
                if self._dev_demo6_enabled and item.role != "superadmin":
                    return self._friendly_error(403, "forbidden")
                if not self._dev_demo6_enabled and not self._core_authorizes(
                        item, hosting, "sftp-manager:view", context=selected_context):
                    continue
                can_admin = ((self._dev_demo6_enabled and item.role == "superadmin")
                    or self._core_authorizes(item, hosting, "sftp-manager:admin",
                                             context=selected_context))
                accesses = self._manager.list_accesses(hosting,
                    principal_id=None if can_admin else item.subject_id)
                rows.append(self._hosting_row(hosting, accesses, can_admin))
            return render_template("index.html", rows=rows,
                lang=self._language(), admin=any(row["admin"] for row in rows),
                account_id=(client if selected_context is not None else None))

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
            can_admin = self._can_admin(item, hosting)
            accesses = self._manager.list_accesses(hosting,
                principal_id=None if can_admin else item.subject_id)
            return render_template("detail.html", row=self._hosting_row(hosting, accesses,
                can_admin), accesses=accesses, lang=self._language(),
                admin=can_admin,
                create_operation_id=str(uuid.uuid4()),
                account_id=(hosting.client_id if item.role == "superadmin"
                    and not self._dev_demo6_enabled else None))

        @bp.post("/hostings/<hosting_ref>/accesses")
        def create_access(hosting_ref):
            item, hosting, failure = self._resolve_authorized_hosting(hosting_ref, "sftp-manager:create")
            if failure:
                return failure
            data = request.get_json(silent=True) if request.is_json else request.form
            data = data or {}
            stage = "authorization_revalidation"
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:create")
                stage = "entitlement_lookup"
                access_limit = self._access_limit(hosting, item,
                                                  "sftp-manager:create")
                stage = "manager_create"
                record = self._manager.create_access(hosting, data.get("label"),
                    data.get("public_key"), data.get("operation_id"),
                    principal_id=item.subject_id,
                    max_active_accesses=access_limit,
                    diagnostic=self._create_diagnostic)
            except ValueError as exc:
                code = "access_limit_reached" if "limit" in str(exc).lower() else "invalid_request"
                return self._friendly_error(400, code)
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language(),
                        account_id=hosting.client_id if item.role == "superadmin" else None) + "&unavailable=1", code=303)
                return self._friendly_error(409, "hosting_unavailable")
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language(),
                        account_id=hosting.client_id if item.role == "superadmin" else None) + "&pending=1", code=303)
                return self._friendly_error(202, "operation_pending_reconciliation")
            except Exception as exc:
                _log_create_failure(stage, exc)
                return self._friendly_error(503, "sftp_manager_unavailable")
            result = {"access": self._public_access(record),
                "connection": {"host": hosting.endpoint, "port": hosting.port,
                               "username": record.username,
                               "host_key_fingerprint": hosting.host_key_fingerprint}}
            if request.is_json:
                return jsonify(result), 201
            return render_template("created.html", row=self._hosting_row(hosting, (),
                self._can_admin(item, hosting)), access=result["access"],
                connection=result["connection"], lang=self._language(),
                account_id=(hosting.client_id if item.role == "superadmin"
                    and not self._dev_demo6_enabled else None)), 201

        @bp.post("/accesses/<access_id>/revoke")
        def revoke_access(access_id):
            access = self._access(access_id)
            if access is None:
                return self._friendly_error(404, "access_unavailable")
            item, hosting, failure = self._resolve_authorized_hosting(
                access.hosting_id, "sftp-manager:revoke", expected_client=access.client_id)
            if failure:
                return failure
            if (access.principal_id != item.subject_id
                    and not self._can_admin(item, hosting)):
                return self._friendly_error(403, "access_forbidden")
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:revoke")
                updated = self._manager.revoke_access(hosting, access, self._operation_id())
            except ValueError as exc:
                return self._friendly_error(400, "invalid_request")
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language(),
                        account_id=hosting.client_id if item.role == "superadmin" else None) + "&pending=1", code=303)
                return self._friendly_error(202, "operation_pending_reconciliation")
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language(),
                        account_id=hosting.client_id if item.role == "superadmin" else None) + "&unavailable=1", code=303)
                return self._friendly_error(409, "hosting_unavailable")
            except Exception:
                return self._friendly_error(503, "sftp_manager_unavailable")
            if not request.is_json:
                if self._can_admin(item, hosting):
                    return redirect(url_for("sftp_manager.admin_accesses",
                        hosting_ref=hosting.hosting_id,
                        account_id=hosting.client_id if item.role == "superadmin" else None), code=303)
                return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language(),
                        account_id=hosting.client_id if item.role == "superadmin" else None) + "&revoked=1", code=303)
            return jsonify({"access": self._public_access(updated)}), 200

        @bp.post("/accesses/<access_id>/replace-key")
        def replace_key(access_id):
            access = self._access(access_id)
            if access is None:
                return self._friendly_error(404, "access_unavailable")
            item, hosting, failure = self._resolve_authorized_hosting(
                access.hosting_id, "sftp-manager:replace-key", expected_client=access.client_id)
            if failure:
                return failure
            if (access.principal_id != item.subject_id
                    and not self._can_admin(item, hosting)):
                return self._friendly_error(403, "access_forbidden")
            data = request.get_json(silent=True) if request.is_json else request.form
            data = data or {}
            try:
                self._revalidate_before_effect(item, hosting, "sftp-manager:replace-key")
                updated = self._manager.replace_key(hosting, access,
                    data.get("public_key"), data.get("operation_id"))
            except ValueError as exc:
                return self._friendly_error(400, "invalid_request")
            except SftpOperationUncertain:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?pending=1", code=303)
                return self._friendly_error(202, "operation_pending_reconciliation")
            except SftpHostingUnavailable:
                if not request.is_json:
                    return redirect(url_for("sftp_manager.hosting_detail",
                        hosting_ref=hosting.hosting_id, lang=self._language()) + "?unavailable=1", code=303)
                return self._friendly_error(409, "hosting_unavailable")
            except Exception:
                return self._friendly_error(503, "sftp_manager_unavailable")
            if not request.is_json:
                return redirect(url_for("sftp_manager.hosting_detail",
                    hosting_ref=hosting.hosting_id, lang=self._language(),
                    account_id=hosting.client_id if item.role == "superadmin" else None) + "&replaced=1", code=303)
            return jsonify({"access": self._public_access(updated)}), 200

        @bp.get("/hostings/<hosting_ref>/admin")
        def admin_accesses(hosting_ref):
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None:
                return self._friendly_error(401, "unauthenticated")
            _, hosting, failure = self._resolve_authorized_hosting(
                hosting_ref, "sftp-manager:admin")
            if failure:
                return failure
            if not hosting:
                return self._friendly_error(404, "hosting_unavailable")
            if self._manager is None:
                return self._unavailable()
            accesses = self._manager.list_accesses(hosting)
            return render_template("admin.html", row=self._hosting_row(hosting, accesses, True),
                accesses=accesses, lang=self._language(),
                account_id=(hosting.client_id if item.role == "superadmin"
                    and not self._dev_demo6_enabled else None))

        @bp.get("/hostings/<hosting_ref>/agent")
        def admin_agent_status(hosting_ref):
            self._refresh_dev_adapter()
            item = self._identity()
            if item is None:
                return self._friendly_error(401, "unauthenticated")
            _, hosting, failure = self._resolve_authorized_hosting(
                hosting_ref, "sftp-manager:agents")
            if failure:
                return failure
            if not hosting:
                return self._friendly_error(404, "hosting_unavailable")
            try:
                state = self._agent().status(hosting.server_id)
                # Return only the stable, non-secret operational summary.
                return jsonify({"server_id": hosting.server_id,
                    "reachable": state.get("reachable") is True,
                    "security_policy_ready": state.get("security_policy_ready") is True,
                    "version": state.get("version") if isinstance(state.get("version"), str) else None,
                    "capabilities": sorted(hosting.capabilities)})
            except Exception:
                return self._friendly_error(503, "agent_unavailable")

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
            self._manager = SftpManager(repo, agent, clock,
                resources=self._resources,
                service_id_resolver=self._resolve_service_id)
            self._manager.audit = self._context.services.audit

    def _resolve_service_id(self, account_id, permission):
        if self._resources is None:
            raise SftpManagerUnavailable("Resource Registry service association is unavailable.")
        context = self._account_context(account_id)
        if context is None:
            service_id = self._resources.resolve_service_id(
                "sftp-manager.access", permission=permission)
        else:
            service_id = self._resources.resolve_service_id(
                "sftp-manager.access", permission=permission, context=context)
        return service_id

    def _account_context(self, account_id):
        identity = self._identity()
        if identity is None or identity.role != "superadmin":
            return None
        ports = getattr(self._context.services, "plugin_ports", {})
        resolver = ports.get("core.account_context") if isinstance(ports, Mapping) else None
        if not callable(resolver):
            raise SftpManagerUnavailable("Superadmin account context is unavailable.")
        context = resolver(account_id)
        if context is None:
            return None
        if getattr(context, "access_account_id", None) != account_id:
            raise SftpManagerUnavailable("Superadmin account context is unavailable.")
        return context

    def _render_account_picker(self):
        ports = getattr(self._context.services, "plugin_ports", {})
        directory = ports.get("core.account_directory") if isinstance(ports, Mapping) else None
        list_active = getattr(directory, "list_active", None)
        if not callable(list_active):
            return self._unavailable()
        try:
            accounts = list_active()
            rows = []
            for account in accounts:
                if isinstance(account, Mapping):
                    account_id, name = account.get("id"), account.get("name")
                else:
                    account_id, name = getattr(account, "id", None), getattr(account, "name", None)
                if (isinstance(account_id, str) and account_id
                        and isinstance(name, str) and name
                        and self._account_context(account_id) is not None):
                    rows.append({"id": account_id, "name": name})
            if len(rows) > 1000:
                return self._friendly_error(503, "hosting_inventory_too_large")
            return render_template("accounts.html", accounts=rows, lang=self._language())
        except Exception:
            return self._unavailable()

    def _access_limit(self, hosting, identity, permission, *, context=None):
        ports = getattr(self._context.services, "plugin_ports", {})
        entitlements = (ports.get("core.service_entitlements")
            if isinstance(ports, Mapping) else None)
        if entitlements is None or not callable(getattr(entitlements, "limits_for_service", None)):
            raise SftpManagerUnavailable("SFTP service entitlements are unavailable.",
                                         code="entitlements_port_unavailable")
        if context is not None:
            if getattr(context, "access_account_id", None) != hosting.client_id:
                raise SftpManagerUnavailable("SFTP account context does not match the hosting.",
                                             code="account_context_invalid")
            limits = entitlements.limits_for_service("sftp-manager.access",
                permission=permission, context=context)
        else:
            session_context = self._account_context(hosting.client_id)
            if session_context is None:
                limits = entitlements.limits_for_service("sftp-manager.access",
                    permission=permission)
            else:
                limits = entitlements.limits_for_service("sftp-manager.access",
                    permission=permission, context=session_context)
        if not isinstance(limits, Mapping):
            raise SftpManagerUnavailable("SFTP service entitlement is invalid.",
                                         code="service_entitlement_invalid")
        limit = limits.get("max_accesses")
        if limit is None:
            return None
        if (not isinstance(limit, Mapping) or set(limit) != {"value", "unit"}
                or type(limit["value"]) is not int or limit["value"] < 0
                or limit["value"] > 2**63 - 1
                or limit["unit"] != "count"):
            raise SftpManagerUnavailable("SFTP access limit is invalid.",
                                         code="max_accesses_invalid")
        return limit["value"]

    def _registry_get(self, hosting_id, permission, context=None):
        if self._resources is None:
            return None
        try:
            if context is not None:
                return self._resources.get(hosting_id, permission=permission, context=context)
            return self._resources.get(hosting_id, permission=permission)
        except Exception:
            return None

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
        context = self._client_context()
        account_id = getattr(context, "access_account_id", None)
        return account_id if isinstance(account_id, str) and account_id else None

    def _client_context(self):
        resolver = getattr(self._context.services, "client_context", None)
        if not callable(resolver):
            return None
        try:
            return resolver()
        except Exception:
            return None

    def _resolve_authorized_hosting(self, hosting_id, permission, expected_client=None):
        self._refresh_dev_adapter()
        identity = self._identity()
        if identity is None:
            return None, None, self._friendly_error(401, "unauthenticated")
        if self._dev_demo6_enabled:
            if identity.role != "superadmin":
                return identity, None, self._friendly_error(403, "forbidden")
            hosting = self._resolve(self._bundle["hosting_resolver"].account_id,
                                    hosting_id)
            if not hosting or (expected_client and expected_client != hosting.client_id):
                return identity, None, self._friendly_error(404, "hosting_unavailable")
            return identity, hosting, None
        admin_context = None
        if identity.role == "superadmin":
            account_id = expected_client or request.args.get("account_id")
            if not account_id:
                return identity, None, self._friendly_error(400, "account_selection_required")
            try:
                admin_context = self._account_context(account_id)
            except Exception:
                admin_context = None
            if admin_context is None:
                return identity, None, self._friendly_error(404, "account_unavailable")
            client_id = admin_context.access_account_id
        else:
            client_id = self._active_client(identity)
        if not client_id or (expected_client and expected_client != client_id):
            return identity, None, self._friendly_error(404, "hosting_unavailable")
        hosting = self._resolve(client_id, hosting_id, context=admin_context,
                                permission=permission) if client_id else None
        resource = self._registry_get(hosting_id, permission, context=admin_context)
        if (not hosting or not resource
                or getattr(resource, "type", None) != "hosting"
                or getattr(resource, "account_id", None) != client_id
                or getattr(resource, "status", None) != "active"
                or (expected_client is not None and hosting.client_id != expected_client)):
            return identity, None, self._friendly_error(404, "hosting_unavailable")
        if not self._core_authorizes(identity, hosting, permission, context=admin_context):
            return identity, None, self._friendly_error(403, "forbidden")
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
        context = None
        if identity.role == "superadmin":
            try:
                context = self._account_context(hosting.client_id)
            except Exception:
                context = None
            if context is None:
                raise SftpHostingUnavailable("Core account context is unavailable.")
        current = self._resolve(hosting.client_id, hosting.hosting_id,
                                context=context, permission=permission)
        resource = self._registry_get(hosting.hosting_id, permission, context=context)
        if (current != hosting or resource is None
                or getattr(resource, "status", None) != "active"
                or not self._core_authorizes(identity, hosting, permission, context=context)):
            raise SftpHostingUnavailable("Core authorization denied the operation.")

    def _core_authorizes(self, identity, hosting, permission, context=None):
        try:
            authorization = self._context.services.authorization
            client = context if context is not None else self._client_context()
            if (client is None
                    or getattr(client, "access_account_id", None) != hosting.client_id):
                return False
            delegation_id = getattr(client, "delegation_id", None)
            delegation = getattr(self._context.services, "delegation", None)
            if delegation_id and (delegation is None or not delegation.revalidate(delegation_id)):
                return False
            from core.contracts import AuthorizationRequest
            request_fields = {item.name for item in fields(AuthorizationRequest)}
            request_data = {"identity": identity, "permission": permission,
                "client": client, "resource_id": hosting.hosting_id}
            if "resource_type" in request_fields:
                request_data["resource_type"] = "hosting"
            decision = authorization.authorize(AuthorizationRequest(**request_data))
            if not decision or decision.allowed is not True:
                return False
            if decision.delegation_id:
                delegation = getattr(self._context.services, "delegation", None)
                if delegation is None or not delegation.revalidate(decision.delegation_id):
                    return False
            return True
        except Exception:
            return False

    def _can_admin(self, identity, hosting):
        if self._dev_demo6_enabled and identity.role == "superadmin":
            return True
        context = None
        if identity.role == "superadmin":
            try:
                context = self._account_context(hosting.client_id)
            except Exception:
                return False
        return self._core_authorizes(identity, hosting, "sftp-manager:admin", context=context)

    def _resolve(self, client_id, hosting_id, *, context=None, permission="sftp-manager:view"):
        self._refresh_dev_adapter()
        try:
            resolver = self._resolver()
            if isinstance(resolver, RegistryHostingResolver):
                hosting = resolver.resolve(client_id, hosting_id, permission=permission,
                                           context=context)
            else:
                hosting = resolver.resolve(client_id, hosting_id)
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
        if self._dev_demo6_enabled:
            resolver = self._bundle.get("hosting_resolver")
        else:
            target_resolver = (self._bundle.get("hosting_target_resolver")
                if isinstance(self._bundle, Mapping) else None)
            resolver = (RegistryHostingResolver(self._resources, target_resolver,
                self._client_context) if self._resources is not None else None)
        if resolver is None:
            raise SftpManagerUnavailable("Resource Registry hosting inventory is unavailable.")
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
            "server": hosting.server_name, "endpoint": hosting.endpoint or "—",
            "port": hosting.port or "—", "host_key_fingerprint": hosting.host_key_fingerprint,
            "state": hosting.state,
            "available": available, "accesses": accesses,
            "admin": admin}

    @staticmethod
    def _language():
        return "en" if request.args.get("lang") == "en" else "pt"

    def _friendly_error(self, status, code):
        messages = {
            "unauthenticated": ("Inicia sessão para continuar.", "Sign in to continue."),
            "forbidden": ("Não tens permissão para esta operação.", "You are not allowed to do this."),
            "access_forbidden": ("Este acesso pertence a outro utilizador da conta.", "This access belongs to another account user."),
            "access_unavailable": ("O acesso SFTP já não está disponível.", "This SFTP access is no longer available."),
            "hosting_unavailable": ("O alojamento não está disponível ou não pertence à conta selecionada.", "The hosting is unavailable or does not belong to the selected account."),
            "client_context_unavailable": ("Seleciona uma conta de cliente válida no Dashboard.", "Select a valid client account in the Dashboard."),
            "hosting_inventory_too_large": ("O inventário excede o limite de consulta. Contacta o suporte.", "The inventory exceeds the query limit. Contact support."),
            "request_too_large": ("O pedido excede o tamanho permitido.", "The request exceeds the allowed size."),
            "access_limit_reached": ("A conta atingiu o limite de acessos SFTP do pacote.", "The account has reached its package SFTP access limit."),
            "invalid_request": ("Verifica a descrição, a chave Ed25519 e o identificador da operação.", "Check the label, Ed25519 key and operation identifier."),
            "operation_pending_reconciliation": ("A operação aguarda confirmação do servidor. Não a repitas já.", "The server has not confirmed this operation. Do not retry it yet."),
            "sftp_manager_unavailable": ("O serviço SFTP está temporariamente indisponível.", "The SFTP service is temporarily unavailable."),
            "integration_not_configured": ("A integração SFTP não está configurada para esta conta.", "SFTP integration is not configured for this account."),
            "agent_unavailable": ("Não foi possível contactar o agente SFTP.", "The SFTP agent could not be reached."),
        }
        pt, en = messages.get(code, messages["sftp_manager_unavailable"])
        message = en if self._language() == "en" else pt
        if request.is_json:
            return jsonify(error=code, message=message), status
        return render_template("error.html", code=code, message=message,
                               lang=self._language()), status

    def _unavailable(self):
        return self._friendly_error(503, "integration_not_configured")

    def _create_diagnostic(self, stage, error):
        _log_create_failure(stage, error)
        audit = getattr(self._manager, "audit", None)
        emit_log = getattr(audit, "emit_log", None)
        if callable(emit_log):
            try:
                event = {
                    "category": "operations",
                    "result": "failed",
                    "severity": "error",
                    "metadata": {
                        "operation": "sftp.create",
                        "service": "sftp-manager.access",
                        "state": stage,
                        "status_code": 503,
                    },
                }
                reason_code = getattr(error, "code", None)
                if reason_code in _SAFE_CREATE_REASON_CODES:
                    event["reason_code"] = reason_code
                emit_log("create_failed", event)
            except Exception:
                pass


class _Clock:
    def now(self):
        return datetime.now(timezone.utc)


def create_plugin():
    return SftpManagerPlugin()
