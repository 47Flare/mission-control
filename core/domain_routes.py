"""Authenticated Dashboard routes for Core domain ownership associations."""
from __future__ import annotations

from flask import abort, current_app, redirect, render_template, request
from urllib.parse import quote

from .contracts import AuthorizationRequest, ClientContext
from .customer_ui import customer_status_label, format_customer_datetime
from .domain_ownership import (DomainOwnershipError, emit_domain_core_audit,
                               normalize_domain)


_SAFE_ERRORS = frozenset({
    "domain_name_invalid", "domain_unavailable", "account_unavailable",
    "administrative_reason_required", "administrative_reason_invalid",
    "admin_association_confirmation_required", "domain_confirmation_mismatch",
    "domain_not_found", "domain_list_unavailable", "domain_history_unavailable",
    "domain_filter_invalid", "domain_service_binding_invalid",
    "domain_service_binding_conflict", "domain_service_binding_unavailable",
    "domain_service_link_not_found", "domain_service_unlink_unavailable",
    "verification_not_pending", "verification_expired", "verification_token_invalid",
    "verification_attempts_exceeded", "verification_record_not_found",
    "dns_lookup_unavailable", "dns_lookup_timeout", "dns_name_not_found",
    "dns_resolver_unavailable", "dns_record_type_not_allowed", "dns_name_invalid",
    "dns_name_not_public", "dns_response_invalid", "dns_response_limit_exceeded",
    "plugin_unavailable", "permission_denied", "service_inactive",
    "domain_transfer_invalid", "domain_transfer_conflict",
})
_ERROR_TEXT = {
    "domain_name_invalid": ("Introduza um domínio válido.", "Enter a valid domain."),
    "domain_unavailable": ("Este domínio não pode ser associado nesta operação.", "This domain cannot be associated in this operation."),
    "account_unavailable": ("A conta não está disponível.", "The account is unavailable."),
    "administrative_reason_required": ("Indique um motivo com pelo menos cinco caracteres.", "Provide a reason with at least five characters."),
    "administrative_reason_invalid": ("O motivo contém conteúdo não permitido.", "The reason contains disallowed content."),
    "admin_association_confirmation_required": ("Confirme que pretende criar a associação administrativa.", "Confirm that you want to create the administrative association."),
    "domain_confirmation_mismatch": ("O domínio introduzido para confirmação não corresponde.", "The confirmed domain does not match."),
    "domain_not_found": ("O domínio não está disponível nesta conta.", "The domain is unavailable in this account."),
    "domain_transfer_invalid": ("A transferência não é válida.", "The transfer is invalid."),
    "domain_transfer_conflict": ("A associação foi alterada; atualize a página.", "The association changed; refresh the page."),
    "verification_expired": ("A prova DNS expirou. Peça um token novo.", "The DNS proof expired. Request a new token."),
    "verification_token_invalid": ("O token de verificação não é válido.", "The verification token is invalid."),
    "verification_record_not_found": ("O registo TXT ainda não contém o token exato.", "The TXT record does not contain the exact token yet."),
    "verification_not_pending": ("Não existe uma verificação pendente para este pedido.", "There is no pending verification for this request."),
    "verification_attempts_exceeded": ("A verificação foi encerrada após várias tentativas. Peça um token novo.", "Verification was closed after multiple attempts. Request a new token."),
    "domain_filter_invalid": ("Os filtros não são válidos.", "The filters are invalid."),
    "permission_denied": ("Não tem autorização para esta operação.", "You are not authorized for this operation."),
    "service_inactive": ("A conta não tem o serviço de domínios ativo.", "The account does not have active domain service."),
}


def _language():
    if request.args.get("lang") in {"pt", "en"}:
        return request.args["lang"]
    return request.accept_languages.best_match(["pt", "en"]) or "pt"


def _client_datetime(value):
    return format_customer_datetime(value, language=_language())


def _csrf():
    protector = current_app.extensions.get("47flare.csrf")
    return bool(protector and protector.validate_current_request() is True)


def _manager():
    manager = current_app.extensions.get("47flare.plugin_manager")
    if manager is None:
        abort(503)
    return manager


def _admin_identity():
    manager = _manager()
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
    if getattr(decision, "allowed", False) is not True:
        abort(403)
    return identity, manager


def _admin_account_access(identity, manager, administration, account_id):
    if (not isinstance(account_id, str) or not account_id
            or administration.account_is_active(account_id) is not True):
        return False
    context = ClientContext(account_id, account_id, delegated=True)
    try:
        decision = manager.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:accounts:view", client=context,
            resource_id=account_id, resource_type="account"))
    except Exception:
        return False
    return getattr(decision, "allowed", False) is True


def _client_context(permission, admin_store):
    manager = _manager()
    identity = manager.services.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "client" or not isinstance(identity.account_id, str):
        abort(403)
    access = current_app.extensions.get("47flare.client_access")
    selected = access.current_context() if access is not None else None
    account_id = selected.get("account_id") if isinstance(selected, dict) else None
    if account_id != identity.account_id or not admin_store.account_is_active(account_id):
        abort(403)
    plugin_id = "domain-watcher"
    service_key = "domain-watcher.domains"
    service_id = admin_store.resource_service_id_for_key(account_id, service_key, plugin_id)
    if (manager.states.get(plugin_id) != "enabled"
            or permission not in manager.permissions
            or not service_id
            or not admin_store.resource_service_is_active(account_id, service_id, plugin_id)
            or not admin_store.has_permission(identity.subject_id, account_id, permission)):
        abort(403)
    return identity, manager, account_id


def _client_domain_view_context(admin_store):
    """Authorize the shared domain directory through any active domain service."""
    manager = _manager()
    identity = manager.services.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "client" or not isinstance(identity.account_id, str):
        abort(403)
    access = current_app.extensions.get("47flare.client_access")
    selected = access.current_context() if access is not None else None
    account_id = selected.get("account_id") if isinstance(selected, dict) else None
    if account_id != identity.account_id or not admin_store.account_is_active(account_id):
        abort(403)
    try:
        service_rows = admin_store.resource_services_for_account(account_id)
    except Exception:
        abort(503)
    active_services = {row.get("plugin_id") for row in service_rows
                       if row.get("status") == "active"
                       and row.get("catalog_status") == "active"}
    for plugin_id in sorted(active_services):
        source = getattr(manager, "sources", {}).get(plugin_id)
        manifest = getattr(source, "manifest", None)
        if (source is None or getattr(manager, "states", {}).get(plugin_id) != "enabled"
                or not any(item.get("domain_key")
                           or item.get("id") == "domain"
                           and item.get("metadata", {}).get("fqdn") == "string"
                           for item in getattr(manifest, "resource_types", ()))):
            continue
        readable = [permission for permission in getattr(manifest, "permissions", ())
                    if permission.endswith(":read") or permission.endswith(":view")]
        if any(admin_store.has_permission(identity.subject_id, account_id, permission)
               for permission in readable):
            return identity, manager, account_id
    abort(403)


def _audit(manager, identity, event, result, account_id=None):
    sink = getattr(manager.services, "audit", None)
    emit = getattr(sink, "emit", None)
    if callable(emit):
        try:
            emit_domain_core_audit(sink, identity, event, result, account_id=account_id,
                severity="warning" if result in {"failed", "denied"} else "info")
        except Exception:
            # The domain-specific event journal is durable; never log identity,
            # domain tokens, request bodies or exception text here.
            current_app.logger.warning("core_domain_audit_sink_unavailable event=%s", event)


def _decorate_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _candidate_resources(account_id, domain, *, store, registry, manager):
    if registry is None:
        return ()
    try:
        snapshot = registry.admin_account_snapshot(account_id)
        service_rows = store.resource_services_for_account(account_id)
    except Exception:
        return ()
    service_rows = {row.get("id"): row for row in service_rows
                    if isinstance(row, dict) and row.get("status") == "active"
                    and row.get("catalog_status") == "active"}
    candidates = []
    for resource in snapshot.get("resources", ()):
        if not isinstance(resource, dict):
            continue
        plugin_id = resource.get("provider_id")
        if (resource.get("status") != "active"
                or resource.get("provider_active") is not True
                or resource.get("provider_epoch_current") is not True
                or manager.states.get(plugin_id) != "enabled"):
            continue
        source = getattr(manager, "sources", {}).get(plugin_id)
        if source is None:
            continue
        declaration = next((item for item in source.manifest.resource_types
                            if item.get("id") == resource.get("type")), None)
        if declaration is None:
            continue
        domain_key = declaration.get("domain_key")
        if (domain_key is None and declaration.get("id") == "domain"
                and declaration.get("metadata", {}).get("fqdn") == "string"):
            domain_key = "fqdn"
        if (not isinstance(domain_key, str)
                or declaration.get("metadata", {}).get(domain_key) != "string"):
            continue
        service_id = resource.get("service_id")
        service = service_rows.get(service_id)
        if (service is None or service.get("plugin_id") != plugin_id
                or store.resource_service_is_active(account_id, service_id, plugin_id) is not True):
            continue
        try:
            metadata = registry.resolve_active_resource_metadata(
                account_id=account_id, plugin_id=plugin_id, service_id=service_id,
                resource_type=resource["type"], resource_id=resource["id"],
                active_plugin=lambda value: manager.states.get(value) == "enabled",
                allowed_metadata_keys=(domain_key,))
            candidate_domain = normalize_domain(metadata.get(domain_key)) if metadata else None
        except Exception:
            continue
        if candidate_domain != domain:
            continue
        candidates.append({"resource_id": resource["id"], "type": resource["type"],
                           "plugin_id": plugin_id, "service_id": service_id,
                           "service_key": service["service_key"],
                           "service_name": service["name"]})
    return tuple(candidates)


def _account_domain_service_projection(account_id, *, identity, store, registry, manager):
    """Project active account-scoped domain services from declared Registry resources.

    The legacy domain/plugin link table remains available to older administrative
    operations, but is no longer an authority for what the customer sees as an
    active service. Registry edges and provider metadata are revalidated for this
    exact account on every read.
    """
    if registry is None:
        return {}, (), False
    # A client may have several plugin services on one account, but must only
    # see domains from services for which that identity has a read/view grant.
    # Keep provider authorization separate from the Registry's account edge:
    # account ownership alone does not grant access to every service.
    try:
        account_services = tuple(row for row in store.resource_services_for_account(account_id)
                                 if isinstance(row, dict) and row.get("status") == "active"
                                 and row.get("catalog_status") == "active")
    except Exception:
        return {}, (), False
    enabled_plugins = {row.get("plugin_id") for row in account_services
                       if isinstance(row.get("plugin_id"), str)}
    readable_plugins = set()
    for plugin_id in enabled_plugins:
        source = getattr(manager, "sources", {}).get(plugin_id)
        if (source is None or getattr(manager, "states", {}).get(plugin_id) != "enabled"):
            continue
        readable = tuple(permission for permission in
                         getattr(source.manifest, "permissions", ())
                         if isinstance(permission, str)
                         and (permission.endswith(":read") or permission.endswith(":view")))
        if any(store.has_permission(identity.subject_id, account_id, permission)
               for permission in readable):
            readable_plugins.add(plugin_id)
    domain_keys = {}
    ambiguous_types = set()
    for plugin_id, source in getattr(manager, "sources", {}).items():
        if (plugin_id not in readable_plugins
                or getattr(manager, "states", {}).get(plugin_id) != "enabled"):
            continue
        for declaration in getattr(source.manifest, "resource_types", ()):
            key = declaration.get("domain_key")
            metadata = declaration.get("metadata", {})
            if (key is None and declaration.get("id") == "domain"
                    and metadata.get("fqdn") == "string"):
                key = "fqdn"
            if isinstance(key, str) and metadata.get(key) == "string":
                resource_type = declaration["id"]
                previous = domain_keys.get(resource_type)
                if previous is not None and previous != key:
                    ambiguous_types.add(resource_type)
                else:
                    domain_keys[resource_type] = key
    for resource_type in ambiguous_types:
        domain_keys.pop(resource_type, None)
    try:
        resources = registry.client_account_domain_snapshot(
            account_id=account_id, identity=identity,
            domain_keys_by_type=domain_keys)
        service_rows = store.resource_services_for_account(account_id)
    except Exception:
        return {}, (), False
    services_by_id = {
        row.get("id"): row for row in service_rows
        if isinstance(row, dict) and row.get("status") == "active"
        and row.get("catalog_status") == "active"
    }
    projected = {}
    options = {}
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        plugin_id = resource.get("provider_id")
        if plugin_id not in readable_plugins:
            continue
        source = getattr(manager, "sources", {}).get(plugin_id)
        if getattr(manager, "states", {}).get(plugin_id) != "enabled" or source is None:
            continue
        service_id = resource.get("service_id")
        service = services_by_id.get(service_id)
        if (service is None or service.get("plugin_id") != plugin_id
                or store.resource_service_is_active(account_id, service_id, plugin_id) is not True):
            continue
        domain = normalize_domain(resource.get("domain"))
        if not domain:
            continue
        service_key = service.get("service_key")
        label = service.get("name")
        if not isinstance(service_key, str) or not service_key or not isinstance(label, str) or not label:
            continue
        item = {"key": service_key, "name": label}
        by_key = {existing["key"]: existing for existing in projected.get(domain, ())}
        by_key[service_key] = item
        projected[domain] = tuple(by_key[key] for key in sorted(by_key))
        options[service_key] = item
    return projected, tuple(options[key] for key in sorted(options)), True


def _client_domain_listing(account_id, *, identity, domain_store, administration, manager,
                           search="", state="", service="", page=1):
    if (not isinstance(search, str) or len(search) > 253
            or state not in {"", "active", "pending_verification", "expired"}
            or not isinstance(service, str) or len(service) > 128
            or type(page) is not int or not 1 <= page <= 10000):
        raise DomainOwnershipError("domain_filter_invalid")
    registry = current_app.extensions.get("47flare.resource_registry")
    projection, service_options, services_available = _account_domain_service_projection(
        account_id, identity=identity, store=administration, registry=registry, manager=manager)
    raw_rows = []
    try:
        retired = domain_store.legacy_read_source_retired()
    except Exception:
        retired = True
    if not retired:
        first = domain_store.list_for_account(account_id, page=1, page_size=100)
        raw_rows.extend(first["rows"])
        if first["total"] > 5000:
            raise DomainOwnershipError("domain_list_limit_exceeded")
        for current_page in range(2, (first["total"] + 99) // 100 + 1):
            raw_rows.extend(domain_store.list_for_account(
                account_id, page=current_page, page_size=100)["rows"])
    by_domain = {row["canonical_domain"]: dict(row) for row in raw_rows}
    for domain, services in projection.items():
        if domain not in by_domain:
            by_domain[domain] = {"id": "", "canonical_domain": domain,
                                 "account_id": account_id, "state": "active",
                                 "associated_at": None}
        if services:
            # An active Registry edge is the authoritative account/service link.
            by_domain[domain]["state"] = "active"
    rows = []
    search_key = search.casefold().strip() if isinstance(search, str) else ""
    allowed_service_keys = {item["key"] for item in service_options}
    for domain, row in by_domain.items():
        if search_key and search_key not in domain.casefold():
            continue
        if state and row.get("state") != state:
            continue
        services = projection.get(domain, ())
        if service:
            if service not in allowed_service_keys or not any(
                    item["key"] == service for item in services):
                continue
        rows.append({**row, "services": services,
                     "state_display": customer_status_label(row.get("state"), language=_language()),
                     "associated_at_display": _client_datetime(row.get("associated_at"))})
    rows.sort(key=lambda row: row["canonical_domain"])
    total, page_size = len(rows), 50
    start = (page - 1) * page_size
    listing = {"rows": tuple(rows[start:start + page_size]), "total": total,
               "page": page, "page_size": page_size}
    return listing, service_options, services_available


def register_domain_routes(app, administration, domain_store, dns_resolver):
    """Register administrative and self-service domain association routes."""

    def domainer_redirect(manager, *, account_id=None):
        if not domain_store.legacy_read_source_retired():
            return None
        source = manager.sources.get("domain-watcher")
        if (manager.states.get("domain-watcher") != "enabled" or source is None
                or "core.domain_ownership_provider" not in source.port_keys):
            abort(503)
        destination = "/domain-watcher/"
        if account_id:
            destination += "?account_id=" + quote(account_id, safe="")
        return redirect(destination, code=303)

    @app.get("/dashboard/admin/core/accounts/<account_id>/domains")
    def core_admin_domains(account_id):
        identity, manager = _admin_identity()
        if not _admin_account_access(identity, manager, administration, account_id):
            abort(404)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            listing = domain_store.list_for_account(
                account_id, search=request.args.get("q", ""),
                state=request.args.get("state", ""),
                service=request.args.get("service", ""),
                page=int(request.args.get("page", "1")))
        except (DomainOwnershipError, ValueError) as exc:
            listing = {"rows": (), "total": 0, "page": 1, "page_size": 50}
            error = exc.code if isinstance(exc, DomainOwnershipError) and exc.code in _SAFE_ERRORS else "domain_list_unavailable"
        else:
            error = request.args.get("error", "")
        registry = current_app.extensions.get("47flare.resource_registry")
        for row in listing["rows"]:
            candidates = _candidate_resources(account_id, row["canonical_domain"],
                                               store=administration, registry=registry,
                                               manager=manager)
            linked_ids = {item["resource_id"] for item in row["service_links"]}
            labels_by_id = {item["resource_id"]: item["service_name"] for item in candidates}
            row["service_links"] = tuple({**item,
                "service_name": labels_by_id.get(item["resource_id"], "Serviço"),
                "available": item["resource_id"] in {c["resource_id"] for c in candidates}}
                for item in row["service_links"])
            row["service_candidates"] = tuple(item for item in candidates
                                               if item["resource_id"] not in linked_ids)
            row["history"] = domain_store.history(row["id"], account_id)
        response = current_app.make_response(render_template(
            "core_domains_admin.html", account_id=account_id, listing=listing,
            accounts=tuple({"id": item["id"], "name": item["name"]}
                           for item in administration.snapshot().get("accounts", ())
                           if item.get("status") == "active"),
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=_language(), error=error,
            success=request.args.get("success", "")))
        return _decorate_response(response)

    @app.post("/dashboard/admin/core/accounts/<account_id>/domains")
    def core_admin_domain_add(account_id):
        identity, manager = _admin_identity()
        if not _csrf():
            abort(400)
        if not _admin_account_access(identity, manager, administration, account_id):
            abort(404)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            result = domain_store.associate_admin(
                account_id, request.form.get("domain", ""), identity.subject_id,
                request.form.get("reason", ""),
                confirmed=request.form.get("confirm_association") == "yes")
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_association_unavailable"
            _audit(manager, identity, "domain.ownership_association_failed", "failed", account_id)
            return redirect(_admin_url(account_id, error=code), code=303)
        _audit(manager, identity, "domain.ownership_association_created", "created", account_id)
        return redirect(_admin_url(account_id, success="domain_associated"), code=303)

    @app.post("/dashboard/admin/core/accounts/<account_id>/domains/<domain_id>/unlink")
    def core_admin_domain_unlink(account_id, domain_id):
        identity, manager = _admin_identity()
        if not _admin_account_access(identity, manager, administration, account_id):
            abort(404)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            domain_store.unlink_admin(domain_id, account_id, identity.subject_id,
                request.form.get("confirm_domain", ""), request.form.get("reason", ""))
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_unlink_unavailable"
            _audit(manager, identity, "domain.ownership_association_unlink_failed", "failed", account_id)
            return redirect(_admin_url(account_id, error=code), code=303)
        _audit(manager, identity, "domain.ownership_association_unlinked", "revoked", account_id)
        return redirect(_admin_url(account_id, success="domain_unlinked"), code=303)

    @app.post("/dashboard/admin/core/accounts/<account_id>/domains/<domain_id>/services")
    def core_admin_domain_link_service(account_id, domain_id):
        identity, manager = _admin_identity()
        if not _admin_account_access(identity, manager, administration, account_id):
            abort(404)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            domain = domain_store.get_for_account(domain_id, account_id)
            if domain is None:
                raise DomainOwnershipError("domain_not_found")
            candidates = _candidate_resources(account_id, domain["canonical_domain"],
                store=administration,
                registry=current_app.extensions.get("47flare.resource_registry"),
                manager=manager)
            candidate = next((item for item in candidates
                              if item["resource_id"] == request.form.get("resource_id")), None)
            if candidate is None:
                raise DomainOwnershipError("domain_service_binding_invalid")
            domain_store.link_service_resource(
                domain_id=domain_id, account_id=account_id, actor_id=identity.subject_id,
                plugin_id=candidate["plugin_id"], service_id=candidate["service_id"],
                resource_id=candidate["resource_id"], resource_type=candidate["type"])
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_service_binding_unavailable"
            _audit(manager, identity, "domain.ownership_service_link_failed", "failed", account_id)
            return redirect(_admin_url(account_id, error=code), code=303)
        _audit(manager, identity, "domain.ownership_service_linked", "created", account_id)
        return redirect(_admin_url(account_id, success="service_linked"), code=303)

    @app.post("/dashboard/admin/core/accounts/<account_id>/domains/<domain_id>/services/<link_id>/unlink")
    def core_admin_domain_unlink_service(account_id, domain_id, link_id):
        identity, manager = _admin_identity()
        if not _admin_account_access(identity, manager, administration, account_id):
            abort(404)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            domain_store.unlink_service_resource(
                link_id=link_id, domain_id=domain_id, account_id=account_id,
                actor_id=identity.subject_id)
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_service_unlink_unavailable"
            _audit(manager, identity, "domain.ownership_service_unlink_failed", "failed", account_id)
            return redirect(_admin_url(account_id, error=code), code=303)
        _audit(manager, identity, "domain.ownership_service_unlinked", "revoked", account_id)
        return redirect(_admin_url(account_id, success="service_unlinked"), code=303)

    @app.post("/dashboard/admin/core/accounts/<account_id>/domains/<domain_id>/transfer")
    def core_admin_domain_transfer(account_id, domain_id):
        identity, manager = _admin_identity()
        target_account_id = request.form.get("target_account_id", "")
        if (not _admin_account_access(identity, manager, administration, account_id)
                or not _admin_account_access(identity, manager, administration,
                                             target_account_id)):
            abort(404)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager, account_id=account_id)
        if forwarded is not None:
            return forwarded
        try:
            domain_store.transfer_admin(
                domain_id, account_id, target_account_id, identity.subject_id,
                request.form.get("confirm_domain", ""), request.form.get("reason", ""))
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_transfer_unavailable"
            _audit(manager, identity, "domain.ownership_transfer_failed", "failed", account_id)
            return redirect(_admin_url(account_id, error=code), code=303)
        _audit(manager, identity, "domain.ownership_transferred", "updated", account_id)
        return redirect(_admin_url(account_id, success="domain_transferred"), code=303)

    @app.get("/dashboard/client/domains")
    def core_client_domains():
        identity, manager, account_id = _client_domain_view_context(administration)
        try:
            listing, service_options, services_available = _client_domain_listing(
                account_id, identity=identity, domain_store=domain_store,
                administration=administration,
                manager=manager, search=request.args.get("q", ""),
                state=request.args.get("state", ""), service=request.args.get("service", ""),
                page=int(request.args.get("page", "1")))
        except (DomainOwnershipError, ValueError) as exc:
            listing = {"rows": (), "total": 0, "page": 1, "page_size": 50}
            service_options, services_available = (), False
            error = exc.code if isinstance(exc, DomainOwnershipError) and exc.code in _SAFE_ERRORS else "domain_list_unavailable"
        else:
            error = request.args.get("error", "")
        _audit(manager, identity, "domain.ownership_list_viewed", "success", account_id)
        can_add = ("domain-watcher:add" in manager.permissions
                   and administration.has_permission(identity.subject_id, account_id,
                                                     "domain-watcher:add"))
        response = current_app.make_response(render_template(
            "core_domains_client.html", listing=listing,
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=_language(), error=error,
            success=request.args.get("success", ""), can_add=can_add,
            verification=request.args.get("verification", ""),
            service_options=service_options, services_available=services_available))
        return _decorate_response(response)

    @app.post("/dashboard/client/domains/request")
    def core_client_domain_request():
        identity, manager, account_id = _client_context("domain-watcher:add", administration)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager)
        if forwarded is not None:
            return forwarded
        try:
            result = domain_store.request_client_verification(
                account_id, request.form.get("domain", ""), identity.subject_id)
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_request_unavailable"
            _audit(manager, identity, "domain.ownership_verification_request_failed", "failed", account_id)
            return redirect("/dashboard/client/domains?error=" + quote(code, safe=""), code=303)
        if result.get("state") == "active":
            _audit(manager, identity, "domain.ownership_request_existing", "recorded", account_id)
            return redirect("/dashboard/client/domains?success=domain_already_associated", code=303)
        _audit(manager, identity, "domain.ownership_verification_requested", "pending", account_id)
        listing, service_options, services_available = _client_domain_listing(
            account_id, identity=identity, domain_store=domain_store,
            administration=administration,
            manager=manager)
        response = current_app.make_response(render_template(
            "core_domains_client.html", listing=listing,
            csrf=current_app.extensions["47flare.csrf"].token(), language=_language(),
            error="", success="", can_add=True, verification=result,
            service_options=service_options, services_available=services_available))
        return _decorate_response(response)

    @app.post("/dashboard/client/domains/<domain_id>/verify")
    def core_client_domain_verify(domain_id):
        identity, manager, account_id = _client_context("domain-watcher:add", administration)
        if not _csrf():
            abort(400)
        forwarded = domainer_redirect(manager)
        if forwarded is not None:
            return forwarded
        try:
            result = domain_store.verify_client_domain(
                account_id, domain_id, request.form.get("token", ""),
                identity.subject_id, dns_resolver)
        except DomainOwnershipError as exc:
            code = exc.code if exc.code in _SAFE_ERRORS else "domain_verify_unavailable"
            _audit(manager, identity, "domain.ownership_verification_failed", "failed", account_id)
            return redirect("/dashboard/client/domains?error=" + quote(code, safe=""), code=303)
        _audit(manager, identity, "domain.ownership_verification_completed", "updated", account_id)
        return redirect("/dashboard/client/domains?success=domain_verified", code=303)


def _admin_url(account_id, *, error="", success=""):
    base = "/dashboard/admin/core/accounts/" + quote(account_id, safe="") + "/domains"
    values = []
    if error:
        values.append("error=" + quote(error, safe=""))
    if success:
        values.append("success=" + quote(success, safe=""))
    return base + ("?" + "&".join(values) if values else "")
