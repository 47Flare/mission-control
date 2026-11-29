"""Superadmin-only Dashboard for Core accounts, users and inventory."""
from .user_preferences import current_request_language, resolve_email_language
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
    "permission_effect_invalid": ("O efeito do override não é válido.", "The permission override effect is invalid."),
    "permission_reason_required": ("Indica o motivo da exceção de permissão.", "Provide a reason for the permission exception."),
    "feature_unavailable": ("A funcionalidade selecionada não está disponível nesta instância.", "The selected feature is not available in this instance."),
    "action_invalid": ("A operação pedida não está disponível.", "The requested operation is unavailable."),
}

_ADMIN_SUCCESSES = {
    "user_created": ("Utilizador pendente registado.", "Pending user registered."),
    "user_recovered_pending": ("Identidade recuperada como pendente. Associa-a a uma conta antes de enviar o convite.", "Identity recovered as pending. Associate it with an account before sending an invitation."),
    "membership_added": ("Identidade reutilizada ou criada e associada à conta. Não foram concedidas permissões.", "Identity reused or created and associated with the account. No permissions were granted."),
    "membership_role_updated": ("Papel da associação atualizado.", "Membership role updated."),
    "activation_revoked": ("Convite revogado. A ligação anterior já não pode ser utilizada.", "Invitation revoked. The previous link can no longer be used."),
    "activation_sent": ("O servidor SMTP aceitou o convite; a entrega final não é confirmada por este estado.", "The SMTP server accepted the invitation; final delivery is not confirmed by this status."),
    "activation_already_sent": ("Já existe um convite válido enviado. Não foi enviado outro.", "A valid invitation has already been sent. No second message was sent."),
    "activation_in_progress": ("O convite está a ser processado. Evita repetir a submissão.", "The invitation is being processed. Do not submit it again."),
}


def _email_language(store, user_id, account_id=None):
    preferences = current_app.extensions.get("47flare.user_preferences")
    account_language = None
    try:
        account_language = (store.account_email_language(account_id) if account_id else
                            store.account_email_language_for_user(user_id))
    except Exception:
        pass
    return resolve_email_language(
        preferences, user_id, account_language=account_language,
        accept_language=request.headers.get("Accept-Language", ""))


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
            language=current_request_language()))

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
        if section not in {"overview", "accounts", "users", "servers", "permissions", "audit"}:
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
        language = requested_language if requested_language in {"pt", "en"} else (
            current_request_language())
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
        language = current_request_language()
        return no_store(render_template("core_superadmins.html", data=snapshot, language=language,
            csrf=current_app.extensions["47flare.csrf"].token(), error=request.args.get("error"),
            google_enabled=current_app.extensions.get("47flare.google_oidc.enabled") is True,
            google_linked=request.args.get("google") == "linked"))

    @app.get("/dashboard/admin/activate")
    def superadmin_activate_page():
        return no_store(render_template("core_superadmin_activate.html",
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=current_request_language()))

    @app.post("/dashboard/admin/activate")
    def superadmin_activate_submit():
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        if request.form.get("password") != request.form.get("password_confirm"):
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=current_request_language(),
                error="password_mismatch"), 400))
        try:
            ok = store.activate_superadmin_invite(request.form.get("token", ""),
                                                   request.form.get("password", ""))
        except Exception:
            current_app.logger.error("Superadmin activation failed")
            return "A ativação não está disponível.", 503
        if not ok:
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=current_request_language(),
                error="invite_invalid"), 400))
        return no_store(redirect("/dashboard/login?as=superadmin&activated=1", code=303))

    @app.post("/dashboard/admin/core")
    def core_administration_mutate():
        identity = require_admin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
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
                        language=current_request_language()))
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
            return no_store(redirect("/dashboard/admin/core/permissions?success=permission_override",code=303))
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
                    language=_email_language(store, user_id, account_id or None),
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
                                                                language=_email_language(store, user_id, account_id))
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
                  else "/dashboard/admin/core/accounts" if action == "membership_add_by_email"
                  else f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
                  if account_id and action in {"account_update", "user_activate",
                                               "user_password_change_require", "membership_role_update",
                                               "membership_remove", "permission_grant",
                                               "permission_revoke"}
                  else "/dashboard/admin/core")
        suffix = "?success=" + success if success else ""
        return no_store(redirect(target + suffix, code=303))
