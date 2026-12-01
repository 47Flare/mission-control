"""Authenticated Dashboard routes for Core domain ownership associations."""
from __future__ import annotations

from flask import abort, current_app, redirect, render_template, request
from urllib.parse import quote

from .contracts import AuthorizationRequest, ClientContext
from .domain_ownership import (DomainOwnershipError, emit_domain_core_audit,
                               normalize_domain)


_SERVICE_LABELS = {
    "domain-watcher": {"pt": "Monitorização", "en": "Monitoring"},
    "maily": {"pt": "Email", "en": "Email"},
}
_RESOURCE_TYPES = {"domain-watcher": "domain", "maily": "maily.domain"}
_RESOURCE_DOMAIN_FIELDS = {"domain-watcher": "fqdn", "maily": "domain"}
_SERVICE_KEYS = {"domain-watcher": "domain-watcher.domains", "maily": "maily.email"}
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
    except Exception:
        return ()
    candidates = []
    for resource in snapshot.get("resources", ()):
        plugin_id = resource.get("provider_id")
        if (plugin_id not in _RESOURCE_TYPES
                or resource.get("type") != _RESOURCE_TYPES[plugin_id]
                or resource.get("status") != "active"
                or resource.get("provider_active") is not True
                or resource.get("provider_epoch_current") is not True
                or manager.states.get(plugin_id) != "enabled"):
            continue
        service_id = resource.get("service_id")
        if not store.resource_service_is_active(account_id, service_id, plugin_id):
            continue
        try:
            metadata = registry.resolve_active_resource_metadata(
                account_id=account_id, plugin_id=plugin_id, service_id=service_id,
                resource_type=resource["type"], resource_id=resource["id"],
                active_plugin=lambda value: manager.states.get(value) == "enabled",
                allowed_metadata_keys=(_RESOURCE_DOMAIN_FIELDS[plugin_id],))
            candidate_domain = normalize_domain(
                metadata.get(_RESOURCE_DOMAIN_FIELDS[plugin_id])) if metadata else None
        except Exception:
            continue
        if candidate_domain != domain:
            continue
        candidates.append({"resource_id": resource["id"], "type": resource["type"],
                           "plugin_id": plugin_id, "service_id": service_id,
                           "service_key": _SERVICE_KEYS[plugin_id],
                           "label_pt": _SERVICE_LABELS[plugin_id]["pt"],
                           "label_en": _SERVICE_LABELS[plugin_id]["en"]})
    return tuple(candidates)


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
            row["service_links"] = tuple({**item,
                "label_pt": _SERVICE_LABELS[item["plugin_id"]]["pt"],
                "label_en": _SERVICE_LABELS[item["plugin_id"]]["en"],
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
        identity, manager, account_id = _client_context("domain-watcher:view", administration)
        forwarded = domainer_redirect(manager)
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
        _audit(manager, identity, "domain.ownership_list_viewed", "success", account_id)
        can_add = ("domain-watcher:add" in manager.permissions
                   and administration.has_permission(identity.subject_id, account_id,
                                                     "domain-watcher:add"))
        response = current_app.make_response(render_template(
            "core_domains_client.html", listing=listing,
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=_language(), error=error,
            success=request.args.get("success", ""), can_add=can_add,
            verification=request.args.get("verification", "")))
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
        response = current_app.make_response(render_template(
            "core_domains_client.html", listing=domain_store.list_for_account(account_id),
            csrf=current_app.extensions["47flare.csrf"].token(), language=_language(),
            error="", success="", can_add=True, verification=result))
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
