"""Standalone client activation, login, account context and scoped resources."""
from __future__ import annotations
from .user_preferences import current_request_language, resolve_email_language

import secrets
from pathlib import Path

from flask import (Blueprint, abort, current_app, redirect, render_template,
                   request, send_from_directory, session)

from .contracts import AuthorizationDecision, AuthorizationRequest, Identity


def _recipient_email_language(app, store, user_id, account_id, accept_language):
    preferences = app.extensions.get("47flare.user_preferences")
    try:
        account_language = store.account_email_language(account_id)
    except Exception:
        account_language = None
    return resolve_email_language(
        preferences, user_id, account_language=account_language,
        accept_language=accept_language)


class StandaloneClientAccess:
    def __init__(self, store, auth_store, rate_limit_key):
        self.store, self.auth_store, self.rate_limit_key = store, auth_store, rate_limit_key

    def establish_identity(self, user_id, *, expected_session_version=None,
                           auth_method="unknown"):
        """Start a normal client session after an official credential check.

        The current user status, synthetic-user gate and session epoch are
        revalidated before a signed Core session is created.
        """
        db = self.store._connect()
        try:
            test_enabled = 1 if self.store.dev_test_users_enabled() else 0
            row = db.execute("SELECT c.session_version FROM core_users u "
                "JOIN core_client_credentials c ON c.user_id=u.id "
                "WHERE u.id=? AND u.role='client' AND u.status='active' "
                "AND (u.is_test=0 OR ?=1)", (user_id, test_enabled)).fetchone()
        finally:
            db.close()
        if (row is None or (expected_session_version is not None
                            and row["session_version"] != expected_session_version)):
            return False
        old_binding = session.get("standalone_gateway_binding")
        host = current_app.extensions.get("47flare.application_gateway.host")
        if host is not None:
            host.revoke_binding(old_binding)
        session.clear()
        session.permanent = True
        session["standalone_client_id"] = user_id
        session["standalone_client_version"] = int(row["session_version"])
        session_id = secrets.token_urlsafe(32)
        self.store.register_client_session(user_id, session_id,
                                            int(row["session_version"]), auth_method)
        session["standalone_client_session_id"] = session_id
        session["standalone_gateway_binding"] = secrets.token_urlsafe(32)
        host = current_app.extensions.get("47flare.application_gateway.host")
        if host is not None:
            host.activate_binding(session_binding=session["standalone_gateway_binding"],
                                  subject_id=user_id, role="client",
                                  session_version=int(row["session_version"]))
        return True

    def establish_google_identity(self, user_id):
        """Compatibility entry point for a previously resolved Google identity."""
        return self.establish_identity(user_id, auth_method="google")

    def current_identity(self):
        admin_id = session.get("standalone_admin_id")
        version = session.get("standalone_session_version")
        if isinstance(admin_id, str) and type(version) is int:
            row = self.auth_store.get_active_admin(admin_id)
            if row and row["session_version"] == version:
                return Identity(str(row["admin_id"]), None, "superadmin", True)
            return None
        user_id = session.get("standalone_client_id")
        version = session.get("standalone_client_version")
        account_id = session.get("standalone_client_account_id")
        if not isinstance(user_id, str) or type(version) is not int:
            return None
        try:
            live_id = self.store.client_identity(user_id, version, account_id)
            session_id = session.get("standalone_client_session_id")
            if isinstance(session_id, str):
                lifetime = current_app.permanent_session_lifetime.total_seconds()
                if not self.store.validate_client_session(
                        user_id, version, session_id, max_age_seconds=lifetime):
                    return None
            else:
                # Adopt valid cookies created before the session ledger existed.
                session_id = secrets.token_urlsafe(32)
                self.store.adopt_legacy_client_session(user_id, version, session_id)
                session["standalone_client_session_id"] = session_id
        except Exception:
            current_app.logger.error("standalone client identity store unavailable")
            return None
        if live_id is None:
            return None
        if account_id is not None and not self.store.select_client_account(user_id, account_id):
            session.pop("standalone_client_account_id", None)
            return Identity(live_id, None, "client", True)
        return Identity(live_id, account_id, "client", True)

    def contexts(self):
        identity = self.current_identity()
        return self.store.client_contexts(identity.subject_id) if identity and identity.role == "client" else []

    def current_context(self):
        identity = self.current_identity()
        if not identity or identity.role != "client" or not identity.account_id:
            return None
        item = self.store.select_client_account(identity.subject_id, identity.account_id)
        return ({"account_id": item["account_id"], "name": item["name"],
                 "client": {"id": item["account_id"]},
                 "access_client_id": item["account_id"]} if item else None)

    def select(self, account_id):
        identity = self.current_identity()
        if not identity or identity.role != "client":
            abort(403)
        item = self.store.select_client_account(identity.subject_id, account_id)
        if not item:
            abort(403)
        host = current_app.extensions.get("47flare.application_gateway.host")
        binding = session.get("standalone_gateway_binding")
        if host is not None and isinstance(binding, str):
            host.change_binding_account(binding, item["account_id"])
        session["standalone_client_account_id"] = item["account_id"]
        return dict(item)

    def password_change_required(self):
        identity = self.current_identity()
        return bool(identity and identity.role == "client"
                    and self.store.client_password_change_required(identity.subject_id))

    def authorize(self, request_: AuthorizationRequest):
        identity = self.current_identity()
        supplied = request_.identity
        if identity is None or not isinstance(supplied, Identity) or identity != supplied:
            return AuthorizationDecision(False, "identity_not_current")
        if identity.role == "superadmin":
            return AuthorizationDecision(bool(request_.permission.startswith("admin:")), "admin_only")
        if identity.role != "client" or not identity.account_id:
            return AuthorizationDecision(False, "permission_denied")
        if request_.permission == "core:authenticated":
            allowed = bool(self.store.select_client_account(identity.subject_id,
                                                            identity.account_id))
            return AuthorizationDecision(allowed, "authenticated" if allowed else "permission_denied")
        manager = current_app.extensions.get("47flare.plugin_manager")
        if (request_.permission != "servers:view"
                and (manager is None or request_.permission not in manager.permissions)):
            return AuthorizationDecision(False, "plugin_permission_unavailable")
        allowed = self.store.has_permission(identity.subject_id, identity.account_id,
                                            request_.permission, request_.resource_id)
        return AuthorizationDecision(allowed, "granted" if allowed else "permission_denied")

    def issue_activation(self, user_id, actor):
        return self.store.issue_activation(user_id, actor)

    def blueprint(self, csrf):
        bp = Blueprint("standalone_client_access", __name__)

        def require_account_manager():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                abort(401)
            context = self.current_context()
            if not context or context.get("account_id") != identity.account_id:
                abort(403)
            role = self.store.account_membership_role(identity.subject_id, context["account_id"])
            if role != "manager":
                abort(403)
            permissions = self.store.account_manager_permissions(
                identity.subject_id, context["account_id"])
            if permissions is None:
                abort(403)
            return identity, context, set(permissions)

        @bp.get("/dashboard/client/account/users")
        def account_users_page():
            identity, context, permissions = require_account_manager()
            contacts = self.store.account_access_contacts(context["account_id"])
            snapshot = self.store.snapshot()
            grants = [row for row in snapshot.get("grants", ())
                      if row.get("account_id") == context["account_id"]]
            manager = current_app.extensions.get("47flare.plugin_manager")
            from .phase_b_routes import CORE_CAPABILITIES
            declared = set(getattr(manager, "permissions", ())) if manager else set()
            declared.update(CORE_CAPABILITIES)
            editable = sorted(permissions & declared)
            language = current_request_language()
            from .phase_b_routes import capability_presentation
            response = current_app.make_response(render_template(
                "standalone_account_users.html", account=context,
                contacts=contacts, grants_by_user={
                    user_id: [row for row in grants if row["user_id"] == user_id]
                    for user_id in {row["user_id"] for row in grants}},
                editable_capabilities=editable, csrf=csrf.token(),
                capability_labels={cap: capability_presentation(cap, language)
                                   for cap in (set(editable) | {row["capability"] for row in grants})},
                language=language,
                success=request.args.get("success"), error=request.args.get("error")))
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        @bp.post("/dashboard/client/account/users")
        def account_users_mutate():
            identity, context, permissions = require_account_manager()
            if csrf.validate_current_request() is not True:
                abort(400)
            account_id = context["account_id"]
            user_id = request.form.get("user_id", "")
            action = request.form.get("action", "")
            try:
                if action == "invite":
                    mailer = current_app.extensions.get("47flare.core_transactional_mailer")
                    if mailer is None or not mailer.configured:
                        raise ValueError("mail_not_configured")
                    email = request.form.get("email", "").strip().casefold()
                    contact = next((row for row in self.store.account_access_contacts(account_id)
                                    if row["email"].casefold() == email), None)
                    if contact is not None and contact["user_status"] != "pending":
                        raise ValueError("membership_already_exists")
                    existing_pending = contact is not None
                    user_id = contact["id"] if contact else self.store.mutate(
                        identity.subject_id, "membership_add_by_email", {
                            "account_id": account_id, "email": email,
                            "display_name": request.form.get("display_name", ""), "role": "member"})
                    contact = next((row for row in self.store.account_access_contacts(account_id)
                                    if row["id"] == user_id), None)
                    if contact and contact["user_status"] == "pending":
                        reservation = self.store.prepare_activation_email(
                            user_id, identity.subject_id, force_resend=existing_pending)
                        if reservation.get("state") == "queued":
                            from .transactional_mail import MailSubmission
                            try:
                                sent = mailer.send_activation_invite(
                                    recipient=reservation["recipient"],
                                    display_name=reservation["display_name"],
                                    token=reservation["token"],
                                    expires_at=reservation["expires_at"],
                                    language=_recipient_email_language(
                                        current_app, self.store, user_id, account_id,
                                        request.headers.get("Accept-Language", "")))
                            except Exception:
                                sent = MailSubmission("uncertain", "smtp_result_uncertain")
                            state = getattr(sent, "state", "uncertain")
                            if state not in {"sent", "failed", "uncertain"}:
                                state = "uncertain"
                            self.store.finish_activation_email(
                                reservation["delivery_id"], state,
                                getattr(sent, "error_code", None), actor=identity.subject_id)
                            if state != "sent":
                                raise ValueError("activation_failed")
                        elif reservation.get("state") not in {"already_sent", "sending"}:
                            raise ValueError("activation_unavailable")
                    return redirect("/dashboard/client/account/users?success=invite_sent", code=303)
                if action in {"remove", "role"}:
                    if not any(row["id"] == user_id for row in self.store.account_access_contacts(account_id)):
                        abort(404)
                    if action == "remove":
                        self.store.mutate(identity.subject_id, "membership_remove", {
                            "account_id": account_id, "user_id": user_id})
                    else:
                        role = request.form.get("role", "")
                        if role not in {"member", "manager"}:
                            raise ValueError("role_invalid")
                        self.store.mutate(identity.subject_id, "membership_role_update", {
                            "account_id": account_id, "user_id": user_id, "role": role})
                    return redirect("/dashboard/client/account/users?success=updated", code=303)
                if action in {"grant", "revoke"}:
                    capability = request.form.get("capability", "")
                    if capability not in permissions:
                        abort(403)
                    if not any(row["id"] == user_id for row in self.store.account_access_contacts(account_id)):
                        abort(404)
                    self.store.mutate(identity.subject_id,
                        "permission_grant" if action == "grant" else "permission_revoke", {
                            "account_id": account_id, "user_id": user_id,
                            "capability": capability, "resource_id": "*"})
                    return redirect("/dashboard/client/account/users?success=updated", code=303)
                if action == "invite_revoke":
                    if not any(row["id"] == user_id and row["user_status"] == "pending"
                               for row in self.store.account_access_contacts(account_id)):
                        abort(404)
                    self.store.revoke_activation_invite(user_id, identity.subject_id)
                    return redirect("/dashboard/client/account/users?success=invite_revoked", code=303)
                raise ValueError("action_invalid")
            except ValueError as exc:
                allowed = {"email_invalid", "email_required", "display_name_required",
                           "membership_already_exists", "user_recovery_required",
                           "mail_not_configured", "activation_failed", "activation_unavailable",
                           "activation_in_progress", "activation_not_revocable",
                           "last_account_manager", "role_invalid", "membership_required"}
                code = str(exc) if str(exc) in allowed else "operation_unavailable"
                return redirect("/dashboard/client/account/users?error=" + code, code=303)

        @bp.before_app_request
        def require_temporary_password_rotation():
            if (self.password_change_required()
                    and request.path not in {"/dashboard/client/password", "/dashboard/client/login",
                                             "/dashboard/login",
                                             "/dashboard/logout", "/dashboard/client-activation.js"}):
                return redirect("/dashboard/client/password", code=303)

        @bp.get("/dashboard/activate")
        def activate_page():
            token = request.args.get("token", "")
            if len(token) > 256:
                abort(400)
            response = current_app.make_response(render_template(
                "standalone_client_activate.html", token=token,
                csrf=csrf.token(), error=None,
                google_enabled=current_app.extensions.get("47flare.google_oidc.enabled", False)))
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        @bp.get("/dashboard/client-activation.js")
        def activation_script():
            asset_root = Path(__file__).resolve().parents[1] / "static"
            return send_from_directory(asset_root, "client-activation.js",
                                       mimetype="application/javascript")

        @bp.post("/dashboard/activate")
        def activate_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirm", "")
            token = request.form.get("token", "")
            if password != confirmation or len(password) < 14:
                return render_template("standalone_client_activate.html", token=token,
                                       csrf=csrf.token(), error="password_invalid"), 400
            if not self.store.activate_client(token, password):
                return render_template("standalone_client_activate.html", token="",
                                       csrf=csrf.token(), error="activation_invalid"), 400
            return redirect("/dashboard/login?activated=1", code=303)

        @bp.get("/dashboard/client/login")
        def client_login_page():
            identity = self.current_identity()
            if identity and identity.role == "client":
                if self.password_change_required():
                    return redirect("/dashboard/client/password", code=303)
                return redirect("/dashboard/select-account", code=303)
            query = ""
            if request.args.get("activated") == "1":
                query = "?activated=1"
            return redirect("/dashboard/login" + query, code=303)

        @bp.get("/dashboard/select-account")
        def account_select_page():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                abort(401)
            if self.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            contexts = self.contexts()
            if not contexts:
                abort(403)
            return render_template("client_select_account.html", contexts=[{
                "context_client_id": item["account_id"],
                "access_client_id": item["account_id"],
                "name": item["name"], "delegated": False,
                "access_name": item["name"]} for item in contexts],
                selected=self.current_context(), csrf=csrf.token())

        @bp.post("/dashboard/select-account")
        def account_select_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            if self.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            self.select(request.form.get("context_client_id", ""))
            return redirect("/dashboard/client/", code=303)

        @bp.get("/dashboard/client/password")
        def client_password_page():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                return redirect("/dashboard/login", code=303)
            if not self.password_change_required():
                return redirect("/dashboard/select-account", code=303)
            response = current_app.make_response(render_template(
                "standalone_client_password_change.html", csrf=csrf.token(), error=None))
            response.headers["Cache-Control"] = "no-store"
            return response

        @bp.post("/dashboard/client/password")
        def client_password_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            identity = self.current_identity()
            if identity is None or identity.role != "client" or not self.password_change_required():
                abort(403)
            current_password = request.form.get("current_password", "")
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirm", "")
            if password != confirmation:
                return render_template("standalone_client_password_change.html",
                                       csrf=csrf.token(), error="password_mismatch"), 400
            try:
                self.store.change_client_password(identity.subject_id, current_password, password)
            except ValueError as exc:
                code = str(exc) if str(exc) in {"password_invalid", "password_change_unavailable"} else "password_change_unavailable"
                return render_template("standalone_client_password_change.html",
                                       csrf=csrf.token(), error=code), 400
            except Exception:
                current_app.logger.error("standalone client password rotation failed")
                return "A alteração da password não está disponível.", 503
            session.clear()
            return redirect("/dashboard/login?password_changed=1", code=303)

        @bp.get("/dashboard/client/resources")
        def client_resources():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                return redirect("/dashboard/login", code=303)
            decision = self.authorize(AuthorizationRequest(identity, "servers:view"))
            if not decision.allowed:
                abort(403)
            rows = self.store.client_servers(identity.subject_id, identity.account_id)
            return render_template("standalone_client_resources.html", rows=rows)

        @bp.get("/dashboard/client/resources/<resource_id>")
        def client_resource(resource_id):
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                abort(401)
            decision = self.authorize(AuthorizationRequest(
                identity, "servers:view", resource_id=resource_id))
            if not decision.allowed:
                abort(403)
            row = self.store.client_servers(identity.subject_id, identity.account_id,
                                            resource_id)
            if row is None:
                abort(404)
            return render_template("standalone_client_resources.html", rows=[row])

        return bp

