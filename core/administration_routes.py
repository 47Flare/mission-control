"""Superadmin-only Dashboard for Core accounts, users and inventory."""
from flask import abort, current_app, redirect, render_template, request
from urllib.parse import quote

from .contracts import AuthorizationDecision, AuthorizationRequest


_ADMIN_MESSAGES = {
    "invalid_input": ("Revê os campos e tenta novamente.", "Check the fields and try again."),
    "email_invalid": ("Indica um endereço de email válido.", "Enter a valid email address."),
    "email_required": ("O email é obrigatório para registar um utilizador.", "Email is required to register a user."),
    "email_already_registered": ("Este email já pertence a outra identidade do Core.", "This email already belongs to another Core identity."),
    "display_name_required": ("Indica o nome para criar uma identidade nova.", "Enter a name to create a new identity."),
    "membership_already_exists": ("Este utilizador já está associado a essa conta.", "This user is already associated with that account."),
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
    "membership_required": ("Associa o utilizador à conta antes de conceder permissões.", "Associate the user with the account before granting permissions."),
    "auth_recovery_method_required": ("Não é possível remover Google: esta identidade precisa de manter outro método de acesso ou recuperação.", "Google cannot be removed: this identity must keep another sign-in or recovery method."),
    "google_identity_not_linked": ("Esta identidade não tem uma associação Google ativa.", "This identity has no active Google link."),
    "last_account_manager": ("A conta tem de manter pelo menos um administrador ativo.", "The account must retain at least one active administrator."),
    "membership_status_invalid": ("O estado da associação não é válido.", "The membership status is invalid."),
    "identity_activation_not_ready": ("A identidade só pode ser ativada quando já tem uma autenticação verificada e uma associação ativa nesta conta.", "The identity can only be activated with an already verified sign-in method and an active membership in this account."),
    "local_password_unavailable": ("Esta identidade não tem uma password local ativa para exigir alteração.", "This identity has no active local password that can be required to change."),
    "client_session_not_available": ("Esta sessão já não está disponível.", "This session is no longer available."),
    "capability_unavailable": ("A permissão selecionada não está disponível nesta instância.", "The selected permission is not available in this instance."),
    "capability_not_in_package": ("Esta capacidade não está incluída no plano ativo da conta. Não foi concedida.", "This capability is not included in the account's active package. It was not granted."),
    "service_unavailable": ("Este serviço não está ativo para a conta. Nenhuma alteração foi guardada.", "This service is not active for this account. No changes were saved."),
    "permission_denied_by_account": ("A conta tem uma restrição que impede esta permissão. Nenhuma alteração foi guardada.", "An account restriction prevents this permission. No changes were saved."),
    "permission_state_changed": ("As permissões mudaram desde que abriste esta página. Atualiza e revê novamente antes de guardar.", "Permissions changed since you opened this page. Reload and review them before saving."),
    "package_assignment_state_changed": ("O plano mudou noutra sessão. Atualiza a página e tenta novamente.", "The package changed in another session. Refresh and try again."),
    "permission_default_exceeds_package": ("A predefinição do papel excede o plano.", "The role default exceeds the package."),
    "permission_set_invalid": ("Não foi possível validar o conjunto de permissões. Atualiza a página e tenta novamente.", "The permission set could not be validated. Reload and try again."),
    "permission_effect_invalid": ("O efeito do override não é válido.", "The permission override effect is invalid."),
    "permission_reason_required": ("Indica o motivo da exceção de permissão.", "Provide a reason for the permission exception."),
    "feature_unavailable": ("A funcionalidade selecionada não está disponível nesta instância.", "The selected feature is not available in this instance."),
    "action_invalid": ("A operação pedida não está disponível.", "The requested operation is unavailable."),
    "account_classification_invalid": ("Escolhe Cliente ou Laboratório.", "Choose Client or Laboratory."),
}

_ADMIN_SUCCESSES = {
    "user_created": ("Utilizador pendente registado.", "Pending user registered."),
    "user_recovered_pending": ("Identidade recuperada como pendente. Associa-a a uma conta antes de enviar o convite.", "Identity recovered as pending. Associate it with an account before sending an invitation."),
    "membership_added": ("Identidade reutilizada ou criada e associada à conta. Não foram concedidas permissões.", "Identity reused or created and associated with the account. No permissions were granted."),
    "membership_role_updated": ("Papel da associação atualizado.", "Membership role updated."),
    "permission_granted": ("Permissão concedida e registada. O acesso efetivo continua sujeito às verificações do Core.", "Permission granted and recorded. Effective access remains subject to Core checks."),
    "permission_revoked": ("Permissão revogada e registada.", "Permission revoked and recorded."),
    "permissions_saved": ("Alterações guardadas e registadas na auditoria.", "Changes saved and recorded in the audit log."),
    "permission_adjustment_saved": ("Ajuste individual guardado. O plano mantém-se inalterado.", "Individual adjustment saved. The package is unchanged."),
    "activation_revoked": ("Convite revogado. A ligação anterior já não pode ser utilizada.", "Invitation revoked. The previous link can no longer be used."),
    "activation_sent": ("O servidor SMTP aceitou o convite; a entrega final não é confirmada por este estado.", "The SMTP server accepted the invitation; final delivery is not confirmed by this status."),
    "activation_already_sent": ("Já existe um convite válido enviado. Não foi enviado outro.", "A valid invitation has already been sent. No second message was sent."),
    "activation_in_progress": ("O convite está a ser processado. Evita repetir a submissão.", "The invitation is being processed. Do not submit it again."),
    "account_classified": ("Classificação da conta atualizada. Não altera permissões nem contratos.", "Account classification updated. This does not change permissions or contracts."),
}


def _feedback(messages, code, language):
    pair = messages.get(code)
    if pair is None:
        return None
    return pair[1] if language == "en" else pair[0]


def _render_core_permissions(store, snapshot, csrf, language, capabilities):
    """Render the account-first permissions workspace from authoritative Core state."""
    from datetime import datetime, timezone
    from .phase_b_routes import _CAPABILITY_UI

    accounts = sorted(snapshot["accounts"], key=lambda row: str(row.get("name", "")).casefold())
    account_id = request.args.get("account_id", "")
    user_id = request.args.get("user_id", "")
    selected_tab = request.args.get("tab", "permissions")
    if selected_tab not in {"permissions", "history"} or not user_id:
        selected_tab = "permissions"
    account = next((row for row in accounts if row["id"] == account_id), None) if account_id else None
    if account_id and account is None:
        abort(404)
    membership_rows = [row for row in snapshot["memberships"]
                       if account is not None and row["account_id"] == account_id]
    user = None
    if user_id:
        membership = next((row for row in membership_rows if row["user_id"] == user_id), None)
        if membership is None:
            abort(404)
        user = next((row for row in snapshot["users"] if row["id"] == user_id), None)
        if user is None:
            abort(404)

    permission_history = []
    permission_history_available = True
    if user is not None and selected_tab == "history":
        history_labels = {
            "auth.google_linked": ("Conta Google associada", "Google account linked"),
            "auth.google_unlinked": ("Associação Google removida", "Google association removed"),
            "auth.google_verified_email_linked": ("Conta Google associada após verificação", "Google account linked after verification"),
            "auth.client_sessions_revoked": ("Sessões revogadas", "Sessions revoked"),
            "auth.password_change_required": ("Foi pedida uma alteração de password", "Password change required"),
            "user.activation_email_started": ("Convite enviado", "Invitation sent"),
            "user.activation_email_sent": ("Convite entregue", "Invitation delivered"),
            "user.activation_email_failed": ("Falha no envio do convite", "Invitation delivery failed"),
            "user.activation_email_uncertain": ("Entrega do convite por confirmar", "Invitation delivery uncertain"),
            "user.activation_email_revoked": ("Convite revogado", "Invitation revoked"),
            "user.activation_issued": ("Ligação de ativação criada", "Activation link issued"),
            "user.activated": ("Utilizador ativado", "User activated"),
            "user.activated_by_admin": ("Utilizador ativado pelo administrador", "User activated by administrator"),
            "user.disabled": ("Utilizador desativado", "User disabled"),
            "user.recovered_pending": ("Acesso recuperado; ativação pendente", "Access recovered; activation pending"),
            "membership.created": ("Associação à conta criada", "Account membership created"),
            "membership.revoked": ("Associação à conta revogada", "Account membership revoked"),
            "membership.suspended": ("Associação à conta suspensa", "Account membership suspended"),
            "membership.reactivated": ("Associação à conta reativada", "Account membership reactivated"),
            "membership.role_updated": ("Papel na conta atualizado", "Account role updated"),
            "permission.granted": ("Permissão concedida", "Permission granted"),
            "permission.revoked": ("Permissão revogada", "Permission revoked"),
            "permission.adjustment_denied": ("Acesso individual reduzido", "Individual access reduced"),
            "permission.adjustment_allowed": ("Acesso individual concedido", "Individual access allowed"),
            "permission.adjustment_reset": ("Acesso reposto às predefinições do papel", "Access reset to role defaults"),
        }
        try:
            rows = store.authentication_history(user_id, account_id)
            for row in rows:
                labels = history_labels.get(row.get("event"))
                try:
                    stamp = datetime.fromisoformat(str(row.get("occurred_at", "")).replace("Z", "+00:00"))
                    if stamp.tzinfo is None:
                        stamp = stamp.replace(tzinfo=timezone.utc)
                    stamp = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                except (TypeError, ValueError):
                    stamp = "—"
                permission_history.append({
                    "occurred_at": stamp,
                    "label": (labels[1] if language == "en" else labels[0]) if labels
                             else ("Registo de acesso" if language != "en" else "Access record"),
                })
        except Exception:
            current_app.logger.error("Core permissions history read failed")
            permission_history_available = False

    catalog_by_id = {row["id"]: row for row in snapshot["service_catalog"]}
    services_by_account = {}
    for row in snapshot["account_services"]:
        services_by_account.setdefault(row["account_id"], []).append(row)
    now = datetime.now(timezone.utc)
    packages_by_account = {}
    for assignment in snapshot["account_packages"]:
        if assignment["status"] != "active":
            continue
        try:
            starts = datetime.fromisoformat(assignment["starts_at"].replace("Z", "+00:00"))
            ends = assignment.get("ends_at")
            if starts > now or (ends and datetime.fromisoformat(ends.replace("Z", "+00:00")) <= now):
                continue
        except (TypeError, ValueError):
            continue
        packages_by_account.setdefault(assignment["account_id"], []).append(assignment)

    def package_entitled(account_key, capability):
        assignments = packages_by_account.get(account_key, [])
        if not assignments:
            has_package_record = any(row["account_id"] == account_key
                                     for row in snapshot["account_packages"])
            return False if has_package_record else None
        allowed = {(row["package_id"], row["package_version"], row["capability"])
                   for row in snapshot["package_entitlements"]}
        return any((item["package_id"], item["package_version"], capability) in allowed or
                   (item["package_id"], item["package_version"], "*") in allowed
                   for item in assignments)

    def capability_view(capability):
        known = _CAPABILITY_UI.get(capability)
        plugin, _, operation = capability.partition(":")
        if known:
            group, label, help_text = known
        else:
            group_names = {
                "backup-manager": ("Backups", "Backups"), "maily": ("Email", "Email"),
                "email": ("Email", "Email"), "sftp-manager": ("SFTP", "SFTP"),
                "sql-manager": ("Bases de dados", "Databases"),
                "domain-watcher": ("Domínios", "Domains"),
                "servers-manager": ("Servidores", "Servers"), "servers": ("Servidores", "Servers"),
                "ticker": ("Suporte", "Support"),
            }
            names = group_names.get(plugin, ("Outros acessos", "Other access"))
            group = names[1] if language == "en" else names[0]
            labels = {"view": ("Consultar", "View"), "manage": ("Gerir", "Manage"),
                      "create": ("Criar", "Create"), "delete": ("Eliminar", "Delete"),
                      "sql-write": ("Alterar dados", "Write data"), "reply": ("Responder", "Reply"),
                      "add": ("Adicionar", "Add"), "revoke": ("Revogar", "Revoke"),
                      "replace-key": ("Substituir chave", "Replace key")}
            label = labels.get(operation, ("Operação adicional", "Additional operation"))[1 if language == "en" else 0]
            help_text = ("Acesso limitado às operações e recursos autorizados pelo Core."
                         if language == "pt" else "Access is limited to operations and resources authorized by Core.")
        if language == "en" and known:
            translations = {"Bases de dados": "Databases", "Domínios": "Domains",
                            "Consultar": "View", "Gerir": "Manage", "Remover": "Remove",
                            "Alterar dados": "Write data", "Adicionar": "Add",
                            "Criar": "Create", "Substituir chave": "Replace key",
                            "Suporte": "Support", "Consultar pedidos": "View tickets",
                            "Criar pedidos": "Create tickets", "Responder": "Reply"}
            group, label = translations.get(group, group), translations.get(label, label)
            help_text = {
                "sql-manager:view": "View only databases associated with this account. Core revalidates every request.",
                "sql-manager:sql-write": "Write data only in authorized databases. This does not grant access to other accounts.",
                "sftp-manager:view": "View SFTP access associated with this account.",
                "sftp-manager:create": "Create SFTP access within the account's authorized scope.",
                "email:view": "View domains and mailboxes associated with the account. No changes.",
            }.get(capability, help_text)
        return {"id": capability, "group": group, "label": label, "help": help_text}

    all_capabilities = sorted(set(capabilities))
    permission_rows = []
    if account is not None and user is not None:
        member = next(row for row in membership_rows if row["user_id"] == user_id)
        can_grant = (account["status"] == "active" and user["status"] == "active"
                     and member["membership_status"] == "active")
        grants = {}
        for grant in snapshot["grants"]:
            if grant["account_id"] == account_id and grant["user_id"] == user_id:
                grants.setdefault(grant["capability"], []).append(grant.get("resource_id", "*"))
        overrides = {(row["capability"], row["effect"])
                     for row in snapshot["permission_overrides"]
                     if row["account_id"] == account_id}
        service_plugins = {row.get("plugin_id") for row in services_by_account.get(account_id, [])
                           if row.get("status") in {"active", "unprovisioned"}
                           and row.get("catalog_service_id") in catalog_by_id
                           and catalog_by_id[row.get("catalog_service_id")].get("status") == "active"
                           and catalog_by_id[row.get("catalog_service_id")].get("plugin_id") == row.get("plugin_id")}
        associated_service_plugins = {row.get("plugin_id") for row in services_by_account.get(account_id, [])
                                      if row.get("plugin_id")
                                      and row.get("catalog_service_id") in catalog_by_id
                                      and catalog_by_id[row.get("catalog_service_id")].get("plugin_id") == row.get("plugin_id")}
        permission_details = store.permission_details_for_user(account_id, user_id, all_capabilities)
        permission_details_by_capability = {row["capability"]: row for row in permission_details}
        for capability in all_capabilities:
            view = capability_view(capability)
            scopes = sorted(set(grants.get(capability, [])))
            assigned = bool(scopes)
            entitled = package_entitled(account_id, capability)
            effective = store.has_permission(user_id, account_id, capability)
            denied = (capability, "deny") in overrides
            permission_detail = permission_details_by_capability.get(capability, {})
            plugin = capability.partition(":")[0]
            plugin = {"email": "maily"}.get(plugin, plugin)
            view.update({"explicit": assigned, "entitled": entitled,
                         "effective": effective, "denied": denied,
                         "inherited": permission_detail.get("inherited", False),
                         "user_adjustment": permission_detail.get("user_adjustment", "inherit"),
                         "grant_scopes": scopes,
                         "can_grant": can_grant,
                         "service_active": plugin in service_plugins or capability == "servers:view",
                         "member_status": member["membership_status"]})
            permission_rows.append(view)
        permission_rows.sort(key=lambda row: (row["group"], row["label"], row["id"]))

    for account_row in accounts:
        account_members = [row for row in snapshot["memberships"]
                           if row["account_id"] == account_row["id"]]
        account_row["permission_user_count"] = len(account_members)
        service_names = []
        for service in services_by_account.get(account_row["id"], []):
            catalog = catalog_by_id.get(service.get("catalog_service_id"))
            if (service.get("status") != "active" or catalog is None
                    or catalog.get("status") != "active"
                    or catalog.get("plugin_id") != service.get("plugin_id")):
                continue
            service_names.append((catalog.get("name") or service["name"]).strip())
        active_names = list(dict.fromkeys(service_names))
        account_row["permission_services"] = active_names[:3]
        account_row["permission_service_more"] = max(0, len(active_names) - 3)
        account_row["permission_has_services"] = bool(active_names)

    permission_groups = []
    permission_revision = ""
    if account is not None and user is not None:
        permission_revision = store.permission_grant_revision(user_id, account_id)
        grouped = {}
        for row in permission_rows:
            grouped.setdefault(row["group"], []).append(row)
        for group, rows in sorted(grouped.items()):
            by_id = {row["id"]: row for row in rows}
            view_row = next((row for row in rows if row["id"].endswith(":view")), None)
            manage_row = by_id.get(view_row["id"].replace(":view", ":manage")) if view_row else None
            primary_rows = [row for row in (view_row, manage_row) if row]
            extras = [row for row in rows if row not in primary_rows]
            available_extras = [row for row in extras if row["service_active"] and row["entitled"] is not False]
            view_available = bool(view_row and view_row["service_active"] and view_row["entitled"] is not False)
            manage_available = bool(manage_row and manage_row["service_active"] and manage_row["entitled"] is not False)
            available = view_available or bool(available_extras) or manage_available
            editable = bool(view_available and view_row["can_grant"])
            managed_rows = ([row for row in primary_rows if row["can_grant"] and row["service_active"]
                             and row["entitled"] is not False]
                            + [row for row in available_extras if row["can_grant"]])
            group_plugins = {row["id"].partition(":")[0] for row in rows}
            group_plugins = {"maily" if plugin == "email" else plugin for plugin in group_plugins}
            has_association = bool(group_plugins & associated_service_plugins)
            has_active_service = bool(group_plugins & service_plugins)
            if all(row["entitled"] is False for row in rows):
                contract_state = "not_in_package"
            elif has_active_service:
                contract_state = "available"
            elif has_association:
                contract_state = "unavailable"
            elif any(row["id"] == "servers:view" for row in rows):
                contract_state = "platform"
            else:
                contract_state = "not_contracted"
            scoped_only = any(
                row["grant_scopes"] and "*" not in row["grant_scopes"]
                for row in rows)
            assigned = any(row["explicit"] for row in rows)
            effective = any(row["effective"] for row in rows)
            denied = any(row["denied"] for row in rows)
            if denied:
                user_permission_state = "denied"
            elif any(row.get("user_adjustment") == "deny" for row in rows):
                user_permission_state = "user_denied"
            elif any(row.get("inherited") and row.get("effective") for row in rows):
                user_permission_state = "inherited"
            elif effective:
                user_permission_state = "effective"
            elif scoped_only:
                user_permission_state = "resource_scoped"
            elif assigned:
                user_permission_state = "assigned_ineffective"
            else:
                user_permission_state = "none"
            permission_groups.append({"name": group, "rows": rows, "view": view_row,
                "manage": manage_row, "available": available, "editable": editable,
                "manage_available": manage_available,
                "extras": extras, "available_extras": available_extras,
                "managed_rows": managed_rows,
                "view_selected": bool(view_row and view_row["effective"]),
                "manage_selected": bool(manage_row and manage_row["effective"]),
                "contract_state": contract_state,
                "user_permission_state": user_permission_state})

    active_service_names = []
    if account is not None:
        for service in services_by_account.get(account_id, []):
            catalog_row = catalog_by_id.get(service.get("catalog_service_id"))
            if (service.get("status") == "active" and catalog_row is not None
                    and catalog_row.get("status") == "active"
                    and catalog_row.get("plugin_id") == service.get("plugin_id")):
                active_service_names.append(catalog_row.get("name") or service.get("name", ""))
    active_service_names = list(dict.fromkeys(name.strip() for name in active_service_names if name.strip()))

    response = current_app.make_response(render_template("core_permissions.html", accounts=accounts,
        account=account, user=user, memberships=membership_rows, permission_rows=permission_rows,
        services=services_by_account.get(account_id, []) if account else [],
        catalog=catalog_by_id, language=language, csrf=csrf,
        classification_filter=request.args.get("classification", "all"),
        status_filter=request.args.get("status", "all"),
        permission_groups=permission_groups, permission_revision=permission_revision,
        can_manage_user=bool(account is not None and user is not None and can_grant),
        selected_tab=selected_tab, permission_history=permission_history,
        permission_history_available=permission_history_available,
        active_service_names=active_service_names,
        success=_feedback(_ADMIN_SUCCESSES, request.args.get("success"), language),
        error=_feedback(_ADMIN_MESSAGES, request.args.get("error"), language)))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; img-src 'self'; script-src 'self'; connect-src 'self'; "
        "style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    return response


def _render_core_advanced(store, snapshot, csrf, language, capabilities):
    response = current_app.make_response(render_template(
        "core_admin_advanced.html", data=snapshot, capabilities=sorted(capabilities),
        language=language, csrf=csrf,
        success=_feedback(_ADMIN_SUCCESSES, request.args.get("success"), language),
        error=_feedback(_ADMIN_MESSAGES, request.args.get("error"), language)))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; img-src 'self'; script-src 'self'; connect-src 'self'; "
        "style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    return response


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

    def dev_test_users_host_enabled():
        return current_app.extensions.get("47flare.dev_test_users.host_enabled") is True

    @app.get("/dashboard/admin/core/test-users")
    def dev_test_users_page():
        require_admin()
        if not dev_test_users_host_enabled():
            abort(404)
        try:
            data = store.snapshot()
            data["dev_test_users_enabled"] = store.dev_test_users_enabled()
        except Exception:
            current_app.logger.error("DEV test user administration read failed")
            return "Test user administration is unavailable.", 503
        eligible_accounts = []
        accounts_by_id = {account["id"]: account for account in data["accounts"]}
        memberships_by_user = {}
        for membership in data["memberships"]:
            memberships_by_user.setdefault(membership["user_id"], []).append(membership)
        resettable_test_user_ids = set()
        for user in data["users"]:
            memberships = memberships_by_user.get(user["id"], [])
            if (user["is_test"] and user["status"] == "active"
                    and user["role"] == "client" and user["has_client_credentials"]
                    and user["membership_count"] == 1 and len(memberships) == 1):
                membership = memberships[0]
                account = accounts_by_id.get(membership["account_id"])
                if (membership["role"] == "member" and account is not None
                        and account["status"] == "active" and account["is_test"]):
                    resettable_test_user_ids.add(user["id"])
        for account in data["accounts"]:
            if account["status"] == "active" and not account["is_test"]:
                try:
                    store.test_account_mark_eligible(account["id"])
                    eligible_accounts.append(account)
                except ValueError:
                    pass
        pending = []
        disabled_test_users = []
        for user in data["users"]:
            if user["is_test"] and user["status"] == "disabled" and user["membership_count"] == 1:
                disabled_test_users.append(user)
            if user["status"] == "pending":
                try:
                    store.test_user_pending_eligible(user["id"])
                    membership = next(m for m in data["memberships"] if m["user_id"] == user["id"])
                    account = next(a for a in data["accounts"] if a["id"] == membership["account_id"])
                    if account["is_test"]:
                        user = dict(user)
                        user["test_account_id"] = account["id"]
                        pending.append(user)
                except (ValueError, StopIteration):
                    continue
        return no_store(render_template("core_test_users.html", data=data,
            csrf=current_app.extensions["47flare.csrf"].token(),
            eligible_accounts=eligible_accounts, pending_users=pending,
            disabled_test_users=disabled_test_users,
            resettable_test_user_ids=resettable_test_user_ids,
            language=request.accept_languages.best_match(["pt", "en"]) or "pt"))

    @app.post("/dashboard/admin/core/test-users")
    def dev_test_users_mutate():
        identity = require_admin()
        if not dev_test_users_host_enabled():
            abort(404)
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
        try:
            if action == "enable":
                store.set_dev_test_users_enabled(identity.subject_id, True)
                return no_store(redirect("/dashboard/admin/core/test-users?success=enabled", code=303))
            if action == "disable":
                store.set_dev_test_users_enabled(identity.subject_id, False)
                return no_store(redirect("/dashboard/admin/core/test-users?success=disabled", code=303))
            if action == "mark_account":
                account_id = request.form.get("account_id", "")
                store.mark_test_account(identity.subject_id, account_id)
                return no_store(redirect("/dashboard/admin/core/test-users?success=account_marked", code=303))
            if action == "provision":
                if request.form.get("password") != request.form.get("password_confirm"):
                    return no_store(redirect("/dashboard/admin/core/test-users?error=password_mismatch", code=303))
                account_id = request.form.get("account_id", "")
                user_id = request.form.get("user_id", "").strip() or None
                if user_id:
                    db = store._connect()
                    try:
                        row = db.execute("SELECT email FROM core_users WHERE id=? AND role='client'", (user_id,)).fetchone()
                    finally:
                        db.close()
                    if row is None:
                        raise ValueError("test_user_not_eligible")
                    email = row["email"]
                else:
                    email = request.form.get("email", "")
                store.provision_dev_test_user(identity.subject_id,
                    account_id=account_id, user_id=user_id,
                    display_name=request.form.get("display_name", ""),
                    email=email, password=request.form.get("password", ""))
                return no_store(redirect("/dashboard/admin/core/test-users?success=provisioned", code=303))
            if action == "password_reset":
                password = request.form.get("password", "")
                if password != request.form.get("password_confirm", ""):
                    return no_store(redirect("/dashboard/admin/core/test-users?error=password_mismatch", code=303))
                store.reset_dev_test_user_password(identity.subject_id,
                    request.form.get("user_id", ""), password)
                return no_store(redirect("/dashboard/admin/core/test-users?success=password_reset", code=303))
            if action == "user_disable":
                store.disable_dev_test_user(identity.subject_id, request.form.get("user_id", ""))
                return no_store(redirect("/dashboard/admin/core/test-users?success=user_disabled", code=303))
        except ValueError as exc:
            code = str(exc) if str(exc) in {"password_invalid", "password_mismatch", "test_account_required",
                "test_account_mark_conflict", "account_already_test", "test_user_not_eligible",
                "test_user_membership_invalid", "test_user_not_found", "test_user_not_active",
                "dev_test_users_unavailable", "email_already_registered",
                "dev_test_user_management_required"} else "invalid_input"
            return no_store(redirect("/dashboard/admin/core/test-users?error=" + code, code=303))
        except Exception:
            current_app.logger.error("DEV test user administration change failed")
            return "Test user administration change failed.", 503
        abort(400)

    @app.get("/dashboard/admin/core", defaults={"section": "overview"})
    @app.get("/dashboard/admin/core/<section>")
    def core_administration_page(section):
        identity = require_admin()
        if section not in {"overview", "accounts", "users", "servers", "permissions", "audit", "advanced"}:
            abort(404)
        if section == "audit":
            return no_store(redirect("/dashboard/admin/logs-audit", code=303))
        try:
            snapshot = store.snapshot()
        except Exception:
            current_app.logger.error("Core administration read failed")
            return "Core administration is unavailable.", 503
        csrf = current_app.extensions["47flare.csrf"].token()
        manager = current_app.extensions.get("47flare.plugin_manager")
        capabilities = {"servers:view"}
        if manager is not None:
            capabilities.update(permission for permission in manager.permissions
                                if not permission.startswith(("admin:", "core:")))
        requested_language = request.args.get("lang")
        saved_language = request.cookies.get("47flare_lang", "")
        language = (requested_language if requested_language in {"pt", "en"} else
                    saved_language if saved_language in {"pt", "en"} else
                    request.accept_languages.best_match(["pt", "en"]) or "pt")
        if section == "permissions":
            return _render_core_permissions(store, snapshot, csrf, language, capabilities)
        if section == "advanced":
            return _render_core_advanced(store, snapshot, csrf, language, capabilities)
        return no_store(render_template("core_administration.html", data=snapshot,
                                        csrf=csrf,
                                        error=_feedback(_ADMIN_MESSAGES, request.args.get("error"), language),
                                        success=_feedback(_ADMIN_SUCCESSES, request.args.get("success"), language),
                                        test_user_admin_available=dev_test_users_host_enabled(),
                                        mail_available=bool(current_app.extensions.get(
                                            "47flare.core_transactional_mailer")
                                            and current_app.extensions["47flare.core_transactional_mailer"].configured),
                                        capabilities=sorted(capabilities),
                                        language=language, section=section))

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
        return no_store(redirect("/dashboard/login?as=superadmin&activated=1", code=303))

    @app.post("/dashboard/admin/core")
    def core_administration_mutate():
        identity = require_admin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
        if action == "account_classify":
            account_id = request.form.get("account_id", "")
            try:
                store.set_account_classification(identity.subject_id, account_id,
                                                 request.form.get("classification", ""))
            except ValueError as exc:
                code = str(exc) if str(exc) in {"record_not_found", "account_classification_invalid"} else "invalid_input"
                return no_store(redirect("/dashboard/admin/core/permissions?error=" + code, code=303))
            except Exception:
                current_app.logger.error("Core account classification change failed")
                return "Core account classification change failed.", 503
            return no_store(redirect("/dashboard/admin/core/permissions?success=account_classified", code=303))
        if action == "user_google_unlink":
            account_id, user_id = request.form.get("account_id", ""), request.form.get("user_id", "")
            account_path = f"/dashboard/admin/core/accounts/{quote(account_id, safe='')}/infrastructure"
            auth_store = current_app.extensions.get("47flare.local_auth_store")
            if auth_store is None or not auth_store.verify_reauthentication(
                    identity.subject_id, request.form.get("current_password", "")):
                return no_store(redirect(f"{account_path}?error=reauth_failed#client-access", code=303))
            contacts = store.account_access_contacts(account_id) if account_id else ()
            if not any(row["id"] == user_id for row in contacts):
                abort(404)
            try:
                store.unlink_google_identity(identity.subject_id, account_id, user_id)
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "record_not_available"
                return no_store(redirect(f"{account_path}?error={code}#client-access", code=303))
            except Exception:
                current_app.logger.error("Core Google association revocation failed")
                return "Core Google association revocation failed.", 503
            return no_store(redirect(f"{account_path}?success=google_unlinked#client-access", code=303))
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
                    return no_store(redirect("/dashboard/login?as=superadmin", code=303))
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
        if action in {"permission_grant", "permission_override"}:
            manager = current_app.extensions.get("47flare.plugin_manager")
            capability = request.form.get("capability", "")
            available = {"servers:view"} | ({permission for permission in manager.permissions
                if not permission.startswith(("admin:", "core:"))} if manager else set())
            if capability not in available:
                return no_store(redirect("/dashboard/admin/core/permissions?error=capability_unavailable", code=303))
        if action == "permission_grant":
            capability = request.form.get("capability", "")
            plugin = capability.partition(":")[0]
            if capability != "servers:view":
                plugin = "maily" if plugin == "email" else plugin
                snapshot = store.snapshot()
                catalog = {row["id"]: row for row in snapshot["service_catalog"]}
                if not any(row["account_id"] == request.form.get("account_id", "")
                           and row.get("plugin_id") == plugin and row["status"] == "active"
                           and row.get("catalog_service_id") in catalog
                           and catalog[row["catalog_service_id"]].get("status") == "active"
                           and catalog[row["catalog_service_id"]].get("plugin_id") == plugin
                           for row in snapshot["account_services"]):
                    return no_store(redirect("/dashboard/admin/core/permissions?error=service_unavailable", code=303))
        if action == "permission_set":
            account_id = request.form.get("account_id", "")
            user_id = request.form.get("user_id", "")
            back = ("/dashboard/admin/core/permissions?account_id=" + quote(account_id, safe="")
                    + "&user_id=" + quote(user_id, safe=""))
            manager = current_app.extensions.get("47flare.plugin_manager")
            declared = {"servers:view"} | ({value for value in manager.permissions
                if not value.startswith(("admin:", "core:"))} if manager else set())
            managed = request.form.getlist("managed_capabilities")
            desired = request.form.getlist("capabilities")
            if (len(managed) > 100 or len(set(managed)) != len(managed)
                    or len(set(desired)) != len(desired)
                    or not set(managed) <= declared or not set(desired) <= set(managed)):
                return no_store(redirect(back + "&error=permission_set_invalid", code=303))
            try:
                store.set_account_permission_grants(identity.subject_id, user_id, account_id,
                    managed, desired, request.form.get("expected_revision", ""))
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "permission_set_invalid"
                return no_store(redirect(back + "&error=" + quote(code, safe=""), code=303))
            except Exception:
                current_app.logger.error("Core permission set update failed")
                return "Core permission update failed.", 503
            return no_store(redirect(back + "&success=permissions_saved", code=303))
        if action == "permission_adjustment":
            account_id = request.form.get("account_id", "")
            user_id = request.form.get("user_id", "")
            back = ("/dashboard/admin/core/permissions?account_id=" + quote(account_id, safe="")
                    + "&user_id=" + quote(user_id, safe=""))
            manager = current_app.extensions.get("47flare.plugin_manager")
            available = {"servers:view"} | ({value for value in manager.permissions
                if not value.startswith(("admin:", "core:"))} if manager else set())
            capability = request.form.get("capability", "")
            if capability not in available:
                return no_store(redirect(back + "&error=capability_unavailable", code=303))
            try:
                store.set_user_permission_adjustment(identity.subject_id, user_id, account_id,
                    capability, request.form.get("effect", ""),
                    request.form.get("expected_revision", ""))
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "permission_set_invalid"
                return no_store(redirect(back + "&error=" + quote(code, safe=""), code=303))
            except Exception:
                current_app.logger.error("Core individual permission adjustment failed")
                return "Core permission adjustment failed.", 503
            return no_store(redirect(back + "&success=permission_adjustment_saved", code=303))
        if action == "permission_override":
            try:
                store.set_account_permission_override(identity.subject_id,
                    request.form.get("account_id", ""),request.form.get("capability", ""),
                    request.form.get("resource_type", "*"),request.form.get("effect", ""),
                    request.form.get("reason", ""))
            except ValueError as exc:
                code=str(exc) if str(exc) in _ADMIN_MESSAGES else "invalid_input"
                return no_store(redirect("/dashboard/admin/core/permissions?error="+code,code=303))
            except Exception:
                current_app.logger.error("Core permission override failed")
                return "Core permission override failed.",503
            return no_store(redirect("/dashboard/admin/core/advanced?success=permission_override",code=303))
        if len(action) > 40:
            abort(400)
        if action == "user_activation_revoke":
            account_id, user_id = request.form.get("account_id", ""), request.form.get("user_id", "")
            account_path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
            if request.form.get("return_to") == account_path and any(
                    row["id"] == user_id and row["user_status"] == "pending"
                    for row in store.account_access_contacts(account_id)):
                try:
                    store.revoke_activation_invite(user_id, identity.subject_id)
                except ValueError as exc:
                    code = str(exc) if str(exc) in _ADMIN_MESSAGES else "activation_unavailable"
                    return no_store(redirect(f"{account_path}?error={code}#client-access", code=303))
                except Exception:
                    current_app.logger.error("Core invitation revocation failed")
                    return "Core invitation revocation failed.", 503
                return no_store(redirect(f"{account_path}?success=activation_revoked#client-access", code=303))
            try:
                store.revoke_activation_invite(user_id, identity.subject_id)
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "activation_unavailable"
                return no_store(redirect("/dashboard/admin/core/users?error=" + code, code=303))
            except Exception:
                current_app.logger.error("Core invitation revocation failed")
                return "Core invitation revocation failed.", 503
            return no_store(redirect("/dashboard/admin/core/users?success=activation_revoked", code=303))
        if action in {"user_activation_send", "user_activation_retry"}:
            user_id = request.form.get("user_id", "")
            account_id = request.form.get("account_id", "")
            account_path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
            on_account = bool(account_id and request.form.get("return_to") == account_path
                and any(row["id"] == user_id for row in store.account_access_contacts(account_id)))
            if account_id and not on_account:
                abort(404)
            mailer = current_app.extensions.get("47flare.core_transactional_mailer")
            if mailer is None or not mailer.configured:
                target = account_path if on_account else "/dashboard/admin/core/users"
                return no_store(redirect(target + "?error=mail_not_configured", code=303))
            try:
                reservation = store.prepare_activation_email(
                    user_id, identity.subject_id,
                    force_resend=(action == "user_activation_retry"))
            except ValueError as exc:
                code = str(exc)
                if code not in _ADMIN_MESSAGES:
                    code = "activation_unavailable"
                target = account_path if on_account else "/dashboard/admin/core/users"
                return no_store(redirect(target + "?error=" + code, code=303))
            state = reservation.get("state")
            account_id = request.form.get("account_id", "")
            account_path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
            on_account = request.form.get("return_to") == account_path and any(
                row["id"] == user_id for row in store.account_access_contacts(account_id))
            def activation_redirect(kind, message):
                target = account_path if on_account else "/dashboard/admin/core/users"
                return no_store(redirect(f"{target}?{kind}={message}", code=303))
            if state == "already_sent":
                return activation_redirect("success", "activation_already_sent")
            if state == "sending":
                return activation_redirect("success", "activation_in_progress")
            if state == "uncertain":
                return activation_redirect("error", "activation_uncertain")
            if state == "failed":
                return activation_redirect("error", "activation_failed")
            from .transactional_mail import MailSubmission
            try:
                result = mailer.send_activation_invite(
                    recipient=reservation["recipient"], display_name=reservation["display_name"],
                    token=reservation["token"], expires_at=reservation["expires_at"],
                    language=(store.account_email_language(account_id) if account_id else
                              store.account_email_language_for_user(user_id) or
                              (request.accept_languages.best_match(["pt", "en"]) or "pt")),
                    resend=(action == "user_activation_retry"))
            except Exception:
                result = MailSubmission("uncertain", "smtp_result_uncertain")
            if result.state not in {"sent", "failed", "uncertain"}:
                result = MailSubmission("uncertain", "smtp_result_uncertain")
            store.finish_activation_email(reservation["delivery_id"], result.state,
                                          result.error_code, actor=identity.subject_id)
            target = "activation_sent" if result.state == "sent" else (
                "activation_failed" if result.state == "failed" else "activation_uncertain")
            query_key = "success" if result.state == "sent" else "error"
            if on_account:
                return no_store(redirect(f"{account_path}?{query_key}={target}", code=303))
            return no_store(redirect(f"/dashboard/admin/core/users?{query_key}={target}", code=303))
        if action == "user_password_recovery_send":
            account_id, user_id = request.form.get("account_id", ""), request.form.get("user_id", "")
            account_path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
            contacts = store.account_access_contacts(account_id) if account_id else ()
            contact = next((row for row in contacts if row["id"] == user_id), None)
            recovery = current_app.extensions.get("47flare.password_recovery.store")
            public_origin = current_app.extensions.get("47flare.password_recovery.public_origin")
            mailer = current_app.extensions.get("47flare.core_transactional_mailer")
            result_code = "password_recovery_unavailable"
            issued = None
            if (contact and contact["has_local_password"] and recovery is not None
                    and public_origin
                    and current_app.extensions.get("47flare.password_recovery.enabled")
                    and mailer is not None and mailer.configured):
                try:
                    issued = recovery.begin(contact["email"], request.remote_addr,
                                            actor=identity.subject_id)
                    if issued is not None:
                        reset_url = public_origin + "/dashboard/reset-password#token=" + quote(issued.token, safe="")
                        submission = mailer.send_password_reset(recipient=issued.recipient,
                                                                reset_url=reset_url,
                                                                language=store.account_email_language(account_id))
                        if getattr(submission, "state", None) == "sent":
                            result_code = "password_recovery_sent"
                        else:
                            recovery.cancel(issued.token)
                            result_code = "password_recovery_unavailable"
                except Exception:
                    if issued is not None:
                        try:
                            recovery.cancel(issued.token)
                        except Exception:
                            current_app.logger.error("account password recovery token cancellation failed")
                    current_app.logger.error("account password recovery delivery failed")
                    result_code = "password_recovery_unavailable"
            target = request.form.get("return_to", "")
            suffix = "success=" if result_code == "password_recovery_sent" else "error="
            if target == account_path and contact:
                return no_store(redirect(f"{account_path}?{suffix}{result_code}", code=303))
            return no_store(redirect(f"/dashboard/admin/core/accounts?error={result_code}", code=303))
        if action == "client_sessions_revoke":
            account_id, user_id = request.form.get("account_id", ""), request.form.get("user_id", "")
            try:
                store.revoke_client_sessions(identity.subject_id, account_id, user_id)
                suffix = "success=sessions_revoked"
            except ValueError as exc:
                suffix = "error=" + (str(exc) if str(exc) in _ADMIN_MESSAGES else "record_not_available")
            except Exception:
                current_app.logger.error("Core client session revocation failed")
                return "Core client session revocation failed.", 503
            account_path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
            contacts = store.account_access_contacts(account_id) if account_id else ()
            if request.form.get("return_to") == account_path and any(
                    row["id"] == user_id for row in contacts):
                return no_store(redirect(f"{account_path}?{suffix}", code=303))
            return no_store(redirect("/dashboard/admin/core/accounts?error=record_not_available", code=303))
        if action in {"client_session_revoke", "membership_status_update"}:
            account_id, user_id = request.form.get("account_id", ""), request.form.get("user_id", "")
            account_path = f"/dashboard/admin/core/accounts/{quote(account_id, safe='')}/infrastructure"
            if not any(row["id"] == user_id for row in store.account_access_contacts(account_id)):
                abort(404)
            try:
                if action == "client_session_revoke":
                    store.revoke_client_session(identity.subject_id, account_id, user_id,
                                                request.form.get("session_hash", ""))
                    result = "session_revoked"
                else:
                    store.set_membership_status(identity.subject_id, account_id, user_id,
                                                 request.form.get("status", ""))
                    result = "membership_updated"
            except ValueError as exc:
                code = str(exc) if str(exc) in _ADMIN_MESSAGES else "record_not_available"
                return no_store(redirect(f"{account_path}?error={code}#client-access", code=303))
            except Exception:
                current_app.logger.error("Core customer access operation failed")
                return "Core customer access operation failed.", 503
            return no_store(redirect(f"{account_path}?success={result}#client-access", code=303))
        try:
            store.mutate(identity.subject_id, action, request.form)
        except ValueError as exc:
            code = str(exc)
            if code not in _ADMIN_MESSAGES:
                code = "conflict_or_reference_invalid" if code == "conflict_or_reference_invalid" else "invalid_input"
            if action == "user_create" and code == "invalid_input":
                code = "invalid_input"
            if action in {"user_password_recovery_send", "client_sessions_revoke"}:
                return no_store(redirect("/dashboard/admin/core/accounts?error=" + code, code=303))
            if action in {"user_create", "user_recover_pending", "user_activation_revoke"}:
                return no_store(redirect("/dashboard/admin/core/users?error=" + code, code=303))
            if action in {"permission_set", "permission_grant", "permission_revoke"} and request.form.get("return_to") == "permissions":
                account_id = quote(request.form.get("account_id", ""), safe="")
                user_id = quote(request.form.get("user_id", ""), safe="")
                if account_id and user_id:
                    return no_store(redirect(
                        f"/dashboard/admin/core/permissions?account_id={account_id}&user_id={user_id}&error={code}",
                        code=303))
            account_id = request.form.get("account_id", "") or (
                request.form.get("id", "") if action == "account_update" else "")
            target = (f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
                      if account_id and action in {"account_update", "membership_add_by_email",
                                                   "user_activate", "user_password_change_require",
                                                   "membership_role_update", "membership_remove",
                                                   "permission_grant", "permission_revoke"} else
                      "/dashboard/admin/core/accounts" if action == "membership_add_by_email"
                      else "/dashboard/admin/core?error=" + code)
            if account_id and action in {"account_update", "membership_add_by_email",
                                         "user_activate", "user_password_change_require",
                                         "membership_role_update", "membership_remove",
                                         "permission_grant", "permission_revoke"}:
                return no_store(redirect(target + "?error=" + code, code=303))
            return no_store(redirect(target, code=303))
        except Exception:
            current_app.logger.error("Core administration change failed")
            return "Core administration change failed.", 503
        success = {"user_create": "user_created",
                   "user_recover_pending": "user_recovered_pending",
                   "membership_add_by_email": "membership_added",
                   "user_activate": "identity_activated",
                   "user_password_change_require": "password_change_required",
                   "membership_role_update": "membership_role_updated",
                   "permission_grant": "permission_granted",
                   "permission_revoke": "permission_revoked",
                   "permission_override": "permission_override"}.get(action)
        account_id = request.form.get("account_id", "") or (
            request.form.get("id", "") if action == "account_update" else "")
        target = ("/dashboard/admin/core/users" if action in {"user_create", "user_recover_pending"}
                  else f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
                  if action == "membership_add_by_email" and account_id
                  else (f"/dashboard/admin/core/permissions?account_id={quote(account_id, safe='')}&user_id={quote(request.form.get('user_id', ''), safe='')}"
                        if action in {"permission_grant", "permission_revoke"} and account_id
                        and request.form.get("user_id") else "/dashboard/admin/core/permissions")
                  if action in {"permission_grant", "permission_revoke"} and request.form.get("return_to") == "permissions"
                  else "/dashboard/admin/core/accounts" if action == "membership_add_by_email"
                  else f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
                  if account_id and action in {"account_update", "user_activate",
                                               "user_password_change_require", "membership_role_update",
                                               "membership_remove", "permission_grant",
                                               "permission_revoke"}
                  else "/dashboard/admin/core")
        suffix = "?success=" + success if success else ""
        return no_store(redirect(target + suffix, code=303))
