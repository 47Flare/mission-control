"""Superadmin-only Dashboard for Core accounts, users and inventory."""
from flask import abort, current_app, jsonify, redirect, render_template, request
from werkzeug.exceptions import HTTPException

from .contracts import AuthorizationDecision, AuthorizationRequest


_ADMIN_MESSAGES = {
    "invalid_input": ("Revê os campos e tenta novamente.", "Check the fields and try again."),
    "email_invalid": ("Indica um endereço de email válido.", "Enter a valid email address."),
    "email_required": ("O email é obrigatório para registar um utilizador.", "Email is required to register a user."),
    "email_already_registered": ("Este email já pertence a outra identidade do Core.", "This email already belongs to another Core identity."),
    "display_name_required": ("Indica o nome para criar uma identidade nova.", "Enter a name to create a new identity."),
    "membership_already_exists": ("Este utilizador já está associado a essa conta.", "This user is already associated with that account."),
    "membership_role_unchanged": ("O papel escolhido já está atribuído a este utilizador.", "The selected role is already assigned to this user."),
    "user_recovery_required": ("Esta identidade está desativada. Recupera-a explicitamente como pendente antes de associar.", "This identity is disabled. Explicitly recover it as pending before associating it."),
    "user_recovery_not_allowed": ("Esta identidade não está num estado recuperável.", "This identity is not in a recoverable state."),
    "user_recovery_requires_review": ("A identidade tem autenticação, credenciais, permissões ou associações existentes e precisa de revisão manual.", "This identity has authentication, credentials, permissions, or memberships and needs manual review."),
    "activation_not_revocable": ("Não existe um convite ativo para revogar.", "There is no active invitation to revoke."),
    "activation_in_progress": ("O convite está a ser processado; tenta novamente depois de concluído.", "The invitation is being processed; retry after it finishes."),
    "active_membership_required": ("Associa o utilizador a uma conta ativa antes de enviar o convite.", "Associate the user with an active account before sending the invitation."),
    "user_not_pending": ("Este utilizador não está pendente de ativação.", "This user is not awaiting activation."),
    "mail_not_configured": ("O envio de email do Core ainda não está configurado. Não foi criado nem enviado um convite.", "Core email delivery is not configured. No invitation was created or sent."),
    "activation_uncertain": ("O servidor de email não confirmou o resultado. Não foi repetido automaticamente; usa o reenvio controlado para invalidar a ligação anterior.", "The mail server did not confirm the result. It was not retried automatically; use controlled resend to invalidate the previous link."),
    "activation_failed": ("O servidor de email recusou o convite. Podes tentar novamente.", "The mail server rejected the invitation. You can try again."),
    "activation_unavailable": ("O convite não está disponível. Confirma a associação e o estado do utilizador.", "The invitation is unavailable. Check the user's status and account association."),
    "conflict_or_reference_invalid": ("Não foi possível concluir. Confirma os registos selecionados e tenta novamente.", "The operation could not be completed. Check the selected records and try again."),
    "record_not_available": ("O registo selecionado já não está disponível.", "The selected record is no longer available."),
    "record_not_found": ("O registo selecionado não foi encontrado.", "The selected record was not found."),
    "role_invalid": ("O papel selecionado não é válido.", "The selected role is invalid."),
    "capability_invalid": ("A permissão selecionada não é válida.", "The selected capability is invalid."),
    "package_name_already_exists": ("Já existe um pacote com esse nome.", "A package with that name already exists."),
    "package_already_assigned": ("Este pacote já está associado a essa conta.", "This package is already assigned to that account."),
    "package_assignment_status_invalid": ("O estado da atribuição não é válido.", "The assignment status is invalid."),
    "service_not_declared": ("O serviço não está declarado por um plugin ativo.", "The service is not declared by an active plugin."),
    "service_state_invalid": ("O estado do serviço não é válido.", "The service state is invalid."),
    "membership_required": ("Associa o utilizador à conta antes de conceder permissões.", "Associate the user with the account before granting permissions."),
    "last_account_manager_required": ("A conta ativa precisa de manter pelo menos um gestor ativo. Associa outro gestor antes de remover este acesso.", "An active account must retain at least one active manager. Associate another manager before removing this access."),
    "account_manager_invalid": ("O gestor inicial tem de ser um utilizador cliente já ativo.", "The initial manager must be an already active client user."),
    "resource_not_owned": ("O recurso selecionado não pertence à conta indicada.", "The selected resource does not belong to the selected account."),
    "resource_scope_unavailable": ("Este tipo de recurso ainda não tem um resolvedor Core de propriedade.", "This resource type does not yet have a Core ownership resolver."),
    "resource_type_required": ("Indica o tipo do recurso para uma concessão específica.", "Select a resource type for a scoped grant."),
    "resource_type_invalid": ("O tipo do recurso não é válido.", "The resource type is invalid."),
    "resource_scope_invalid": ("O âmbito indicado não é válido.", "The selected scope is invalid."),
    "permission_effect_invalid": ("A decisão de acesso não é válida.", "The access decision is invalid."),
    "permission_reason_required": ("Indica o motivo da exceção de acesso.", "Provide a reason for the access exception."),
    "action_invalid": ("A operação pedida não está disponível.", "The requested operation is unavailable."),
}

_ADMIN_SUCCESSES = {
    "account_created": ("Conta criada em configuração, sem acesso de clientes até existir um gestor ativo.", "Account created in setup; client access remains unavailable until an active manager is assigned."),
    "account_created_managed": ("Conta criada com gestor ativo e pronta para acesso de clientes.", "Account created with an active manager and ready for client access."),
    "user_created": ("Utilizador pendente registado.", "Pending user registered."),
    "user_recovered_pending": ("Identidade recuperada como pendente. Associa-a a uma conta antes de enviar o convite.", "Identity recovered as pending. Associate it with an account before sending an invitation."),
    "membership_added": ("Identidade reutilizada ou criada e associada à conta. Não foram concedidas permissões.", "Identity reused or created and associated with the account. No permissions were granted."),
    "membership_role_updated": ("Papel da associação atualizado e auditado.", "Membership role updated and audited."),
    "activation_revoked": ("Convite revogado. A ligação anterior já não pode ser utilizada.", "Invitation revoked. The previous link can no longer be used."),
    "activation_sent": ("O servidor SMTP aceitou o convite; a entrega final não é confirmada por este estado.", "The SMTP server accepted the invitation; final delivery is not confirmed by this status."),
    "activation_already_sent": ("Já existe um convite válido enviado. Não foi enviado outro.", "A valid invitation has already been sent. No second message was sent."),
    "activation_in_progress": ("O convite está a ser processado. Evita repetir a submissão.", "The invitation is being processed. Do not submit it again."),
    "package_created": ("Pacote criado. A definição inicial é imutável.", "Package created. Its initial definition is immutable."),
    "package_version_created": ("Nova versão do pacote criada; atribuições existentes mantêm a versão anterior.", "New package version created; existing assignments retain the previous version."),
    "package_assigned": ("Pacote associado à conta.", "Package assigned to account."),
    "package_assignment_updated": ("Estado da atribuição atualizado.", "Assignment status updated."),
    "account_permission_updated": ("Direito da conta atualizado e auditado.", "Account right updated and audited."),
    "account_permission_cleared": ("Exceção removida; voltou a aplicar-se o pacote.", "Exception removed; package rights apply again."),
    "service_registered": ("Associação lógica registada como não provisionada; nenhum serviço externo foi alterado.", "Logical association recorded as unprovisioned; no external service was changed."),
    "service_status_updated": ("Estado da associação de serviço atualizado.", "Service association status updated."),
}


def _feedback(messages, code, language):
    pair = messages.get(code)
    if pair is None:
        return None
    return pair[1] if language == "en" else pair[0]


def register_administration_routes(app, store, client_access):
    if "47flare.standalone.root" not in app.extensions:
        raise ValueError("Core administration requires standalone host")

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

    def no_store(response):
        response = current_app.make_response(response)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def api_admin_error():
        try:
            require_admin()
        except HTTPException as exc:
            code = {401: "authentication_required", 403: "forbidden",
                    503: "authorization_unavailable"}.get(exc.code, "request_rejected")
            return no_store((jsonify(error={"code": code}), exc.code))
        return None

    @app.get("/api/v1/core/accounts")
    def core_accounts_api():
        denied = api_admin_error()
        if denied is not None:
            return denied
        if (set(request.args) - {"limit", "offset"}
                or any(len(request.args.getlist(key)) > 1 for key in ("limit", "offset"))):
            return no_store((jsonify(error={"code": "invalid_query"}), 400))
        try:
            raw_limit = request.args.get("limit", "50")
            raw_offset = request.args.get("offset", "0")
            if (not raw_limit.isascii() or not raw_limit.isdigit()
                    or not raw_offset.isascii() or not raw_offset.isdigit()):
                raise ValueError("invalid_pagination")
            limit = int(raw_limit)
            offset = int(raw_offset)
            page = store.list_accounts(limit=limit, offset=offset)
        except (TypeError, ValueError):
            return no_store((jsonify(error={"code": "invalid_pagination"}), 400))
        except Exception:
            current_app.logger.error("Core accounts API read failed")
            return no_store((jsonify(error={"code": "core_unavailable"}), 503))
        return no_store(jsonify(data=page))

    @app.get("/api/v1/core/accounts/<account_id>")
    def core_account_api(account_id):
        denied = api_admin_error()
        if denied is not None:
            return denied
        try:
            account = store.get_account(account_id)
        except ValueError:
            return no_store((jsonify(error={"code": "invalid_account_id"}), 400))
        except Exception:
            current_app.logger.error("Core account API read failed")
            return no_store((jsonify(error={"code": "core_unavailable"}), 503))
        if account is None:
            return no_store((jsonify(error={"code": "not_found"}), 404))
        return no_store(jsonify(data=account))

    def grantable_permissions():
        manager = current_app.extensions.get("47flare.plugin_manager")
        registered = getattr(manager, "permissions", ()) if manager is not None else ()
        result = {"servers:view"}
        for capability in registered:
            if (isinstance(capability, str) and ":" in capability
                    and capability != "core:authenticated"
                    and not capability.startswith(("core:", "admin:"))):
                result.add(capability)
        return tuple(sorted(result))

    def resolvable_resource_types():
        return tuple(sorted({"*", "servers", "services", *store.resource_resolvers.keys()}))

    def declared_services():
        manager = current_app.extensions.get("47flare.plugin_manager")
        rows = []
        if manager is None:
            return tuple()
        for plugin_id, source in getattr(manager, "sources", {}).items():
            if manager.states.get(plugin_id) != "enabled":
                continue
            for service_type in getattr(source.manifest, "services", ()):
                rows.append({"plugin_id": plugin_id, "service_type": service_type,
                             "key": plugin_id + "|" + service_type})
        return tuple(sorted(rows, key=lambda row: (row["plugin_id"], row["service_type"])))

    @app.get("/dashboard/admin/core", defaults={"section": "overview"})
    @app.get("/dashboard/admin/core/<section>")
    def core_administration_page(section):
        identity = require_admin()
        if section not in {"overview", "accounts", "users", "servers", "permissions", "packages", "services", "audit"}:
            abort(404)
        try:
            snapshot = store.snapshot()
            permission_catalog = grantable_permissions()
            service_catalog = declared_services()
            resource_type_catalog = resolvable_resource_types()
            package_entitlement_options = tuple(
                {"value": capability + "|" + resource_type,
                 "capability": capability, "resource_type": resource_type}
                for capability in permission_catalog
                for resource_type in resource_type_catalog)
            effective_access_rows = []
            active_users = {row["id"]: row for row in snapshot["users"]
                            if row["status"] == "active"}
            for membership in snapshot["memberships"]:
                user = active_users.get(membership["user_id"])
                if user is None:
                    continue
                allowed = [capability for capability in permission_catalog
                           if store.has_permission(user["id"], membership["account_id"], capability)]
                effective_access_rows.append({
                    "user_id": user["id"], "display_name": user["display_name"],
                    "account_id": membership["account_id"],
                    "account_name": membership["account_name"],
                    "capabilities": allowed,
                })
            account_rights_rows = store.account_rights_snapshot(
                permission_catalog, resource_type_catalog)
        except Exception:
            current_app.logger.error("Core administration read failed")
            return "Core administration is unavailable.", 503
        csrf = current_app.extensions["47flare.csrf"].token()
        requested_language = request.args.get("lang")
        language = requested_language if requested_language in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        return no_store(render_template("core_administration.html", data=snapshot,
                                        csrf=csrf,
                                        error=_feedback(_ADMIN_MESSAGES, request.args.get("error"), language),
                                        success=_feedback(_ADMIN_SUCCESSES, request.args.get("success"), language),
                                        mail_available=bool(current_app.extensions.get(
                                            "47flare.core_transactional_mailer")
                                            and current_app.extensions["47flare.core_transactional_mailer"].configured),
                                        language=language, section=section,
                                        permission_catalog=permission_catalog,
                                        resource_type_catalog=resource_type_catalog,
                                        service_catalog=service_catalog,
                                        effective_access_rows=effective_access_rows,
                                        account_rights_rows=account_rights_rows,
                                        package_entitlement_options=package_entitlement_options))

    @app.get("/dashboard/admin/core/superadmins")
    def core_superadmins_page():
        require_admin()
        try:
            snapshot = store.snapshot()
        except Exception:
            current_app.logger.error("Core superadmin read failed")
            return "Core administration is unavailable.", 503
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        return no_store(render_template("core_superadmins.html", data=snapshot, language=language,
            csrf=current_app.extensions["47flare.csrf"].token(), error=request.args.get("error"),
            google_enabled=current_app.extensions.get("47flare.google_oidc.enabled") is True,
            google_linked=request.args.get("google") == "linked"))

    @app.get("/dashboard/admin/activate")
    def superadmin_activate_page():
        return no_store(render_template("core_superadmin_activate.html",
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=request.accept_languages.best_match(["pt", "en"]) or "pt"))

    @app.post("/dashboard/admin/activate")
    def superadmin_activate_submit():
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        if request.form.get("password") != request.form.get("password_confirm"):
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=request.accept_languages.best_match(["pt", "en"]) or "pt",
                error="password_mismatch"), 400))
        try:
            ok = store.activate_superadmin_invite(request.form.get("token", ""),
                                                   request.form.get("password", ""))
        except Exception:
            current_app.logger.error("Superadmin activation failed")
            return "A ativação não está disponível.", 503
        if not ok:
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=request.accept_languages.best_match(["pt", "en"]) or "pt",
                error="invite_invalid"), 400))
        return no_store(redirect("/dashboard/login?activated=1", code=303))

    @app.post("/dashboard/admin/core")
    def core_administration_mutate():
        identity = require_admin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
        if action in {"account_permission_override", "account_permission_override_clear"}:
            capability = request.form.get("capability", "")
            if capability not in grantable_permissions():
                return no_store(redirect(
                    "/dashboard/admin/core/permissions?error=capability_invalid", code=303))
            try:
                account_id = request.form.get("account_id", "")
                resource_type = request.form.get("resource_type", "*")
                if action == "account_permission_override":
                    store.set_account_permission_override(
                        identity.subject_id, account_id, capability, resource_type,
                        request.form.get("effect", ""), request.form.get("reason", ""))
                    success = "account_permission_updated"
                else:
                    store.clear_account_permission_override(
                        identity.subject_id, account_id, capability, resource_type)
                    success = "account_permission_cleared"
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "invalid_input"
                return no_store(redirect(
                    "/dashboard/admin/core/permissions?error=" + code, code=303))
            except Exception:
                current_app.logger.error("Core account permission change failed")
                return "Core account permission change failed.", 503
            return no_store(redirect(
                "/dashboard/admin/core/permissions?success=" + success, code=303))
        if action in {"superadmin_email_change", "superadmin_promote", "superadmin_invite",
                      "superadmin_revoke", "superadmin_invite_revoke"}:
            auth_store = current_app.extensions.get("47flare.local_auth_store")
            password = request.form.get("current_password", "")
            if auth_store is None or not auth_store.verify_reauthentication(
                    identity.subject_id, password):
                return no_store(redirect("/dashboard/admin/core/superadmins?error=reauth_failed", code=303))
            try:
                if action == "superadmin_email_change":
                    email = store.set_superadmin_email(identity.subject_id,
                                                       request.form.get("email", ""))
                    auth_store.emit("auth.superadmin_email_changed", {
                        "actor_hash": identity.subject_id, "result": "changed"})
                    current_app.extensions["47flare.plugin_manager"].services.sessions.invalidate()
                    return no_store(redirect("/dashboard/login", code=303))
                if action == "superadmin_promote":
                    target = request.form.get("user_id", "")
                    if target == identity.subject_id:
                        raise ValueError("self_promotion_forbidden")
                    store.promote_superadmin(identity.subject_id, target)
                elif action == "superadmin_invite":
                    user_id, token = store.issue_superadmin_invite(identity.subject_id,
                        request.form.get("email", ""), request.form.get("display_name", ""))
                    link = request.url_root.rstrip("/") + "/dashboard/admin/activate#" + token
                    return no_store(render_template("core_superadmin_invite_issued.html", link=link,
                        language=request.accept_languages.best_match(["pt", "en"]) or "pt"))
                elif action == "superadmin_revoke":
                    store.revoke_superadmin(identity.subject_id, request.form.get("user_id", ""))
                else:
                    store.revoke_superadmin_invite(identity.subject_id,
                                                   request.form.get("user_id", ""))
            except ValueError as exc:
                return no_store(redirect("/dashboard/admin/core/superadmins?error=" + str(exc), code=303))
            except Exception:
                current_app.logger.error("Core superadmin change failed")
                return "Core superadmin change failed.", 503
            return no_store(redirect("/dashboard/admin/core/superadmins", code=303))
        if action == "auth_unlock":
            target_id = request.form.get("user_id", "")
            auth_store = current_app.extensions.get("47flare.local_auth_store")
            if (not isinstance(target_id, str) or len(target_id) > 64
                    or auth_store is None):
                abort(400)
            if not auth_store.unlock_identity(target_id, identity.subject_id):
                return no_store(redirect("/dashboard/admin/core/users?error=unlock_unavailable", code=303))
            return no_store(redirect("/dashboard/admin/core/users?unlocked=1", code=303))
        if len(action) > 40:
            abort(400)
        allowed_permissions = None
        if action == "permission_grant":
            allowed_permissions = frozenset(grantable_permissions())
        if action == "user_activation_revoke":
            try:
                store.revoke_activation_invite(request.form.get("user_id", ""),
                                               identity.subject_id)
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "activation_unavailable"
                return no_store(redirect("/dashboard/admin/core/users?error=" + code, code=303))
            except Exception:
                current_app.logger.error("Core invitation revocation failed")
                return "Core invitation revocation failed.", 503
            return no_store(redirect("/dashboard/admin/core/users?success=activation_revoked", code=303))
        if action in {"user_activation_send", "user_activation_retry"}:
            user_id = request.form.get("user_id", "")
            mailer = current_app.extensions.get("47flare.core_transactional_mailer")
            if mailer is None or not mailer.configured:
                return no_store(redirect("/dashboard/admin/core/users?error=mail_not_configured", code=303))
            try:
                reservation = store.prepare_activation_email(
                    user_id, identity.subject_id,
                    force_resend=(action == "user_activation_retry"))
            except ValueError as exc:
                code = str(exc)
                if code not in _ADMIN_MESSAGES:
                    code = "activation_unavailable"
                return no_store(redirect("/dashboard/admin/core/users?error=" + code, code=303))
            state = reservation.get("state")
            if state == "already_sent":
                return no_store(redirect("/dashboard/admin/core/users?success=activation_already_sent", code=303))
            if state == "sending":
                return no_store(redirect("/dashboard/admin/core/users?success=activation_in_progress", code=303))
            if state == "uncertain":
                return no_store(redirect("/dashboard/admin/core/users?error=activation_uncertain", code=303))
            if state == "failed":
                return no_store(redirect("/dashboard/admin/core/users?error=activation_failed", code=303))
            from .transactional_mail import MailSubmission
            try:
                result = mailer.send_activation_invite(
                    recipient=reservation["recipient"], display_name=reservation["display_name"],
                    token=reservation["token"], expires_at=reservation["expires_at"],
                    locale=request.accept_languages.best_match(["pt", "en"]) or "pt")
            except Exception:
                result = MailSubmission("uncertain", "smtp_result_uncertain")
            if result.state not in {"sent", "failed", "uncertain"}:
                result = MailSubmission("uncertain", "smtp_result_uncertain")
            store.finish_activation_email(reservation["delivery_id"], result.state,
                                          result.error_code, actor=identity.subject_id)
            target = "activation_sent" if result.state == "sent" else (
                "activation_failed" if result.state == "failed" else "activation_uncertain")
            query_key = "success" if result.state == "sent" else "error"
            return no_store(redirect(f"/dashboard/admin/core/users?{query_key}={target}", code=303))
        if action in {"package_create", "package_version", "package_assign", "package_assignment_status",
                      "service_register", "service_status"}:
            allowed = frozenset(grantable_permissions())
            try:
                submitted_entitlements = request.form.getlist("entitlement")
                if submitted_entitlements:
                    entitlements = []
                    for value in submitted_entitlements:
                        pair = value.split("|", 1)
                        if len(pair) != 2:
                            raise ValueError("package_definition_invalid")
                        entitlements.append((pair[0], pair[1]))
                    capabilities = []
                else:
                    # Compatibility with older forms and callers: a capability
                    # without a resource scope remains an account-wide right.
                    entitlements = None
                    capabilities = request.form.getlist("capability")
                if action == "package_create":
                    store.create_package(identity.subject_id, request.form.get("name", ""),
                        request.form.get("description", ""), capabilities,
                        allowed_capabilities=allowed, entitlements=entitlements,
                        allowed_resource_types=frozenset(resolvable_resource_types()))
                    success = "package_created"
                elif action == "package_version":
                    store.create_package_version(identity.subject_id, request.form.get("package_id", ""),
                        capabilities, allowed_capabilities=allowed, entitlements=entitlements,
                        allowed_resource_types=frozenset(resolvable_resource_types()))
                    success = "package_version_created"
                elif action == "package_assign":
                    store.assign_package(identity.subject_id, request.form.get("account_id", ""),
                                         request.form.get("package_id", ""))
                    success = "package_assigned"
                elif action == "package_assignment_status":
                    store.set_package_assignment_status(identity.subject_id,
                        request.form.get("assignment_id", ""), request.form.get("status", ""))
                    success = "package_assignment_updated"
                elif action == "service_register":
                    service_key = request.form.get("service_key", "").split("|", 1)
                    if len(service_key) != 2:
                        raise ValueError("service_not_declared")
                    plugin_id, service_type = service_key
                    current_service_catalog = declared_services()
                    allowed_services = frozenset((row["plugin_id"], row["service_type"])
                                                 for row in current_service_catalog)
                    store.create_account_service(identity.subject_id,
                        request.form.get("account_id", ""), request.form.get("name", ""),
                        service_type, status="unprovisioned", plugin_id=plugin_id,
                        allowed_services=allowed_services)
                    success = "service_registered"
                else:
                    store.set_account_service_status(identity.subject_id,
                        request.form.get("service_id", ""), request.form.get("status", ""))
                    success = "service_status_updated"
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "invalid_input"
                target_section = "services" if action.startswith("service_") else "packages"
                return no_store(redirect("/dashboard/admin/core/" + target_section + "?error=" + code, code=303))
            except Exception:
                current_app.logger.error("Core package administration change failed")
                return "Core package administration change failed.", 503
            target_section = "services" if action.startswith("service_") else "packages"
            return no_store(redirect("/dashboard/admin/core/" + target_section + "?success=" + success, code=303))
        try:
            store_action = action
            if action == "account_create" and request.form.get("manager_user_id", "").strip():
                store_action = "account_create_managed"
            store.mutate(identity.subject_id, store_action, request.form,
                         allowed_permissions=allowed_permissions)
        except ValueError as exc:
            code = str(exc)
            if code not in _ADMIN_MESSAGES:
                code = "conflict_or_reference_invalid" if code == "conflict_or_reference_invalid" else "invalid_input"
            if action == "user_create" and code == "invalid_input":
                code = "invalid_input"
            if action in {"user_create", "user_recover_pending", "user_activation_revoke"}:
                return no_store(redirect("/dashboard/admin/core/users?error=" + code, code=303))
            target = ("/dashboard/admin/core/accounts" if action == "membership_add_by_email"
                      else "/dashboard/admin/core?error=" + code)
            if action == "membership_add_by_email":
                return no_store(redirect(target + "?error=" + code, code=303))
            return no_store(redirect(target, code=303))
        except Exception:
            current_app.logger.error("Core administration change failed")
            return "Core administration change failed.", 503
        success = {"account_create": ("account_created_managed" if store_action == "account_create_managed"
                                       else "account_created"),
                   "user_create": "user_created",
                   "user_recover_pending": "user_recovered_pending",
                   "membership_add_by_email": "membership_added",
                   "membership_role_update": "membership_role_updated"}.get(action)
        target = ("/dashboard/admin/core/users" if action in {"user_create", "user_recover_pending"}
                  else "/dashboard/admin/core/accounts" if action == "membership_add_by_email"
                  else "/dashboard/admin/core")
        suffix = "?success=" + success if success else ""
        return no_store(redirect(target + suffix, code=303))

    if app.extensions.get("47flare.core_settings_access") is not None:
        from .configuration_routes import register_core_settings_routes
        register_core_settings_routes(app)
