"""Authenticated Core APIs for inbox preferences and notification operations."""
from __future__ import annotations

from pathlib import Path
from uuid import uuid4
from flask import abort, jsonify, render_template, request, send_from_directory

from .contracts import AuthorizationRequest
from .notifications import (NOTIFICATION_TEMPLATE_VERSION,
                            _render_notification_html,
                            _render_notification_summary,
                            notification_variables_valid)


def register_notification_routes(app, store, dispatcher, administration,
                                client_access, identity_service, authorization,
                                csrf, plugin_manager):
    def current_identity():
        identity = identity_service.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(401)
        return identity

    def client_scope():
        identity = current_identity()
        if identity.role != "client" or not identity.account_id or client_access is None:
            abort(403)
        context = client_access.current_context()
        if not context or context.get("account_id") != identity.account_id:
            abort(403)
        return identity, identity.account_id

    def require_admin(permission):
        identity = current_identity()
        if identity.role != "superadmin":
            abort(403)
        decision = authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission))
        if getattr(decision, "allowed", False) is not True:
            abort(403)
        return identity

    def require_csrf():
        if csrf is None or csrf.validate_current_request() is not True:
            abort(403)

    def declared_policy(plugin_id, event_type):
        source = plugin_manager.sources.get(plugin_id)
        if source is None or plugin_manager.states.get(plugin_id) != "enabled":
            return None
        return next((dict(item) for item in source.manifest.notification_events
                     if item.get("event") == event_type), None)

    def notification_template_catalog():
        templates = []
        for plugin_id, source in plugin_manager.sources.items():
            if plugin_manager.states.get(plugin_id) != "enabled":
                continue
            for policy in source.manifest.notification_events:
                templates.append({
                    "plugin_id": plugin_id, "event_type": policy["event"],
                    "severity": policy["severity"], "title": dict(policy["title"]),
                    "variables": [{"name": name,
                                   "type": policy.get("body_field_types", {}).get(name, "scalar"),
                                   "required": name in policy.get("required_body_fields", ())}
                                  for name in policy["body_fields"]],
                    "channels": list(policy["channels"]),
                    "version": NOTIFICATION_TEMPLATE_VERSION,
                })
        return templates

    def notification_preview(policy, language, variables):
        if (not isinstance(language, str) or language not in {"pt", "en"}
                or not notification_variables_valid(policy, variables)):
            abort(400)
        title = policy["title"][language]
        text = _render_notification_summary({**policy, "_render_language": language}, variables)
        return {"language": language, "title": title, "text": text,
                "html": _render_notification_html(title, text),
                "version": NOTIFICATION_TEMPLATE_VERSION}

    def admin_status():
        data = store.admin_status()
        data["transport"] = {
            "configured": bool(getattr(dispatcher.mailer, "configured", False)),
            "email_enabled": data["email_enabled"],
        }
        return data

    @app.get("/dashboard/core-notification-admin.js")
    def notification_admin_script():
        current_identity()
        return send_from_directory(Path(__file__).resolve().parents[1] / "static",
                                   "core_notification_admin.js",
                                   mimetype="application/javascript", max_age=0)

    def client_preferences(identity, account_id):
        rows = []
        for plugin_id, source in plugin_manager.sources.items():
            if plugin_manager.states.get(plugin_id) != "enabled":
                continue
            for policy in source.manifest.notification_events:
                if not administration.has_permission(identity.subject_id, account_id,
                                                     policy["permission"]):
                    continue
                if not administration.notification_service_active(
                        account_id, plugin_id, policy["service_key"]):
                    continue
                for channel in policy["channels"]:
                    enabled, language = store.preference(identity.subject_id, account_id,
                                                          plugin_id, policy["event"], channel)
                    rows.append({"plugin_id": plugin_id, "event_type": policy["event"],
                                 "title": policy["title"], "channel": channel,
                                 "enabled": enabled, "language": language})
        return rows

    def admin_preferences(identity):
        rows = []
        for plugin_id, source in plugin_manager.sources.items():
            if plugin_manager.states.get(plugin_id) != "enabled":
                continue
            for policy in source.manifest.notification_events:
                for channel in policy["channels"]:
                    enabled, language = store.preference(identity.subject_id, "*", plugin_id,
                                                          policy["event"], channel)
                    rows.append({"plugin_id": plugin_id, "event_type": policy["event"],
                                 "title": policy["title"], "channel": channel,
                                 "enabled": enabled, "language": language})
        return rows

    @app.get("/dashboard/notifications")
    def notification_inbox_page():
        identity = current_identity()
        if identity.role == "superadmin":
            return render_template("core_notifications.html",
                notifications=store.list_for_admin(identity.subject_id),
                account_id="Todas as contas", csrf=csrf.token(), admin=True)
        identity, account_id = client_scope()
        return render_template("core_notifications.html",
            notifications=store.list_for_user(identity.subject_id, account_id),
            account_id=account_id, csrf=csrf.token(), admin=False)

    @app.post("/dashboard/notifications/<notification_id>/read")
    def notification_mark_read_page(notification_id):
        require_csrf()
        identity = current_identity()
        if identity.role == "superadmin":
            require_admin("admin:notifications:view")
            changed = store.mark_read_for_admin(identity.subject_id, notification_id)
        else:
            identity, account_id = client_scope()
            changed = store.mark_read(identity.subject_id, account_id, notification_id)
        if not changed:
            abort(404)
        return jsonify({"read": True})

    @app.get("/dashboard/notifications/preferences")
    def notification_preferences_page():
        identity, account_id = client_scope()
        return render_template("core_notification_preferences.html",
            preferences=client_preferences(identity, account_id), csrf=csrf.token())

    @app.post("/dashboard/notifications/preferences")
    def notification_preferences_page_update():
        require_csrf()
        identity, account_id = client_scope()
        plugin_id, event_type = request.form.get("plugin_id"), request.form.get("event_type")
        channel = request.form.get("channel")
        policy = declared_policy(plugin_id, event_type) if plugin_id and event_type else None
        if (policy is None or channel not in policy["channels"]
                or not administration.has_permission(identity.subject_id, account_id,
                                                     policy["permission"])
                or not administration.notification_service_active(account_id, plugin_id,
                                                                  policy["service_key"])):
            abort(403)
        store.set_preference(identity.subject_id, account_id, plugin_id, event_type,
                             channel, request.form.get("enabled") == "1",
                             request.form.get("language", "pt"))
        return render_template("core_notification_preferences.html",
            preferences=client_preferences(identity, account_id), csrf=csrf.token(), saved=True)

    @app.get("/dashboard/admin/core/notifications")
    def notification_admin_page():
        identity = require_admin("admin:notifications:view")
        return render_template("core_notification_admin.html", data=admin_status(),
                               csrf=csrf.token(),
                               inbox=store.list_for_admin(identity.subject_id),
                               preferences=admin_preferences(identity),
                               templates=notification_template_catalog())

    @app.post("/dashboard/admin/core/notifications/<notification_id>/read")
    def notification_admin_mark_read_page(notification_id):
        require_csrf()
        identity = require_admin("admin:notifications:view")
        store.mark_read_for_admin(identity.subject_id, notification_id)
        return render_template("core_notification_admin.html", data=store.admin_status(),
                               csrf=csrf.token(),
                               inbox=store.list_for_admin(identity.subject_id),
                               preferences=admin_preferences(identity), saved=True)

    @app.get("/api/v1/core/notifications")
    def notification_inbox():
        identity, account_id = client_scope()
        rows = store.list_for_user(identity.subject_id, account_id)
        return jsonify({"notifications": rows})

    @app.post("/api/v1/core/notifications/<notification_id>/read")
    def notification_mark_read(notification_id):
        require_csrf()
        identity, account_id = client_scope()
        if not store.mark_read(identity.subject_id, account_id, notification_id):
            abort(404)
        return jsonify({"read": True})

    @app.get("/api/v1/core/notifications/preferences")
    def notification_preferences():
        identity, account_id = client_scope()
        declarations = []
        for plugin_id, source in plugin_manager.sources.items():
            if plugin_manager.states.get(plugin_id) != "enabled":
                continue
            for policy in source.manifest.notification_events:
                if not administration.has_permission(identity.subject_id, account_id,
                                                     policy["permission"]):
                    continue
                if not administration.notification_service_active(
                        account_id, plugin_id, policy["service_key"]):
                    continue
                for channel in policy["channels"]:
                    enabled, language = store.preference(identity.subject_id, account_id,
                                                          plugin_id, policy["event"], channel)
                    declarations.append({"plugin_id": plugin_id, "event_type": policy["event"],
                                         "channel": channel, "enabled": enabled,
                                         "language": language})
        return jsonify({"preferences": declarations})

    @app.put("/api/v1/core/notifications/preferences")
    def notification_preference_update():
        require_csrf()
        identity, account_id = client_scope()
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            abort(400)
        plugin_id, event_type = payload.get("plugin_id"), payload.get("event_type")
        channel, enabled = payload.get("channel"), payload.get("enabled")
        language = payload.get("language", "pt")
        policy = declared_policy(plugin_id, event_type) if isinstance(plugin_id, str) and isinstance(event_type, str) else None
        if (policy is None or channel not in policy["channels"]
                or not administration.has_permission(identity.subject_id, account_id,
                                                     policy["permission"])
                or not administration.notification_service_active(account_id, plugin_id,
                                                                  policy["service_key"])):
            abort(403)
        try:
            store.set_preference(identity.subject_id, account_id, plugin_id,
                                 event_type, channel, enabled, language)
        except (TypeError, ValueError):
            abort(400)
        return jsonify({"updated": True})

    @app.get("/api/v1/core/admin/notifications")
    def notification_admin_status():
        require_admin("admin:notifications:view")
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            abort(400)
        if not 1 <= limit <= 200:
            abort(400)
        data = store.admin_status(limit=limit)
        data["transport"] = {
            "configured": bool(getattr(dispatcher.mailer, "configured", False)),
            "email_enabled": data["email_enabled"],
        }
        return jsonify(data)

    @app.get("/api/v1/core/admin/notifications/templates")
    def notification_admin_templates():
        require_admin("admin:notifications:view")
        return jsonify({"templates": notification_template_catalog()})

    @app.post("/api/v1/core/admin/notifications/templates/preview")
    def notification_admin_template_preview():
        require_csrf()
        require_admin("admin:notifications:view")
        payload = request.get_json(silent=True)
        if (not isinstance(payload, dict)
                or set(payload) != {"plugin_id", "event_type", "language", "variables"}
                or not isinstance(payload["plugin_id"], str)
                or not isinstance(payload["event_type"], str)):
            abort(400)
        policy = declared_policy(payload["plugin_id"], payload["event_type"])
        if policy is None:
            abort(404)
        return jsonify(notification_preview(policy, payload["language"], payload["variables"]))

    @app.post("/api/v1/core/admin/notifications/test-send")
    def notification_admin_test_send():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        payload = request.get_json(silent=True)
        expected = {"account_id", "plugin_id", "event_type", "language", "variables", "recipient_id"}
        if (not isinstance(payload, dict) or set(payload) != expected
                or any(not isinstance(payload[key], str) or not payload[key]
                       for key in ("account_id", "plugin_id", "event_type", "recipient_id"))):
            abort(400)
        if not store.email_enabled() or not bool(getattr(dispatcher.mailer, "configured", False)):
            return jsonify({"state": "unavailable", "error_code": "email_transport_unavailable"}), 409
        account_id = payload["account_id"]
        policy = declared_policy(payload["plugin_id"], payload["event_type"])
        if (policy is None or "email" not in policy["channels"]
                or not administration.account_is_active(account_id)
                or not administration.notification_service_active(
                    account_id, payload["plugin_id"], policy["service_key"])):
            abort(404)
        if not notification_variables_valid(policy, payload["variables"]):
            abort(400)
        recipients = administration.notification_recipients(account_id, policy["permission"])
        recipient = next((row for row in recipients
                          if row.get("id") == payload["recipient_id"]
                          and row.get("status") == "active"), None)
        email = recipient.get("email") if recipient else None
        # Test delivery is deliberately restricted to the reserved non-routable
        # example.test domain; no arbitrary or customer mailbox is accepted.
        if (not isinstance(email, str) or "@" not in email
                or email.rsplit("@", 1)[1].lower() != "example.test"):
            abort(403)
        if not store.consume_test_send_slot(identity.subject_id):
            return jsonify({"state": "rate_limited", "error_code": "test_send_rate_limited"}), 429
        preview = notification_preview(policy, payload["language"], payload["variables"])
        result = dispatcher.mailer.send_notification(
            recipient=email, title=preview["title"], summary=preview["text"],
            html_body=preview["html"], notification_id=uuid4().hex)
        state = getattr(result, "state", "uncertain")
        raw_error = getattr(result, "error_code", None)
        error = raw_error if isinstance(raw_error, str) and raw_error in {
            "smtp_not_configured", "smtp_auth_rejected", "smtp_recipient_rejected",
            "smtp_temporary", "smtp_rejected", "smtp_result_uncertain", "message_invalid"
        } else None
        if state not in {"accepted", "temporary", "permanent", "unavailable", "uncertain"}:
            state = "uncertain"
        store.audit_delivery(identity.subject_id, "notification.test_send." +
                             state, account_id, "synthetic-test", error,
                             language=preview["language"], template_version=preview["version"])
        return jsonify({"state": state, "error_code": error if isinstance(error, str) else None})

    @app.get("/api/v1/core/admin/notifications/inbox")
    def notification_admin_inbox():
        identity = require_admin("admin:notifications:view")
        return jsonify({"notifications": store.list_for_admin(identity.subject_id)})

    @app.post("/api/v1/core/admin/notifications/<notification_id>/read")
    def notification_admin_mark_read(notification_id):
        require_csrf()
        identity = require_admin("admin:notifications:view")
        if not store.mark_read_for_admin(identity.subject_id, notification_id):
            abort(404)
        return jsonify({"read": True})

    @app.get("/api/v1/core/admin/notifications/preferences")
    def notification_admin_preferences():
        identity = require_admin("admin:notifications:view")
        preferences = []
        for plugin_id, source in plugin_manager.sources.items():
            if plugin_manager.states.get(plugin_id) != "enabled":
                continue
            for policy in source.manifest.notification_events:
                for channel in policy["channels"]:
                    enabled, language = store.preference(identity.subject_id, "*", plugin_id,
                                                          policy["event"], channel)
                    preferences.append({"plugin_id": plugin_id, "event_type": policy["event"],
                                        "channel": channel, "enabled": enabled,
                                        "language": language})
        return jsonify({"preferences": preferences})

    @app.put("/api/v1/core/admin/notifications/preferences")
    def notification_admin_preference_update():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            abort(400)
        plugin_id, event_type = payload.get("plugin_id"), payload.get("event_type")
        policy = declared_policy(plugin_id, event_type) if isinstance(plugin_id, str) and isinstance(event_type, str) else None
        channel, enabled = payload.get("channel"), payload.get("enabled")
        if policy is None or channel not in policy["channels"]:
            abort(404)
        try:
            store.set_preference(identity.subject_id, "*", plugin_id, event_type,
                                 channel, enabled, payload.get("language", "pt"))
        except (TypeError, ValueError):
            abort(400)
        return jsonify({"updated": True})

    @app.post("/dashboard/admin/core/notifications/preferences")
    def notification_admin_preference_page_update():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        plugin_id, event_type = request.form.get("plugin_id"), request.form.get("event_type")
        channel = request.form.get("channel")
        policy = declared_policy(plugin_id, event_type) if plugin_id and event_type else None
        if policy is None or channel not in policy["channels"]:
            abort(404)
        store.set_preference(identity.subject_id, "*", plugin_id, event_type,
                             channel, request.form.get("enabled") == "1",
                             request.form.get("language", "pt"))
        return render_template("core_notification_admin.html", data=store.admin_status(),
                               csrf=csrf.token(), inbox=store.list_for_admin(identity.subject_id),
                               preferences=admin_preferences(identity), saved=True)

    @app.put("/api/v1/core/admin/notifications/email")
    def notification_admin_email_channel():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        payload = request.get_json(silent=True)
        enabled = (payload.get("enabled") if isinstance(payload, dict)
                   else request.form.get("enabled") == "1")
        if type(enabled) is not bool:
            abort(400)
        store.set_email_enabled(identity.subject_id, enabled)
        return jsonify({"email_enabled": store.email_enabled()})

    @app.post("/dashboard/admin/core/notifications/email")
    def notification_admin_email_channel_page():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        store.set_email_enabled(identity.subject_id, request.form.get("enabled") == "1")
        return render_template("core_notification_admin.html", data=store.admin_status(),
                               csrf=csrf.token(), saved=True)

    @app.post("/api/v1/core/admin/notifications/mutes")
    def notification_admin_mute():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            abort(400)
        account_id = payload.get("account_id", "*")
        plugin_id = payload.get("plugin_id", "*")
        event_type = payload.get("event_type", "*")
        resource_id = payload.get("resource_id", "*")
        channel = payload.get("channel", "*")
        if account_id != "*" and not administration.account_is_active(account_id):
            abort(404)
        if plugin_id != "*":
            policy = declared_policy(plugin_id, event_type) if event_type != "*" else None
            if not policy:
                abort(404)
        try:
            store.set_mute(identity.subject_id, account_id, plugin_id,
                           event_type, resource_id, channel)
        except (TypeError, ValueError):
            abort(400)
        return jsonify({"muted": True})

    @app.post("/dashboard/admin/core/notifications/mutes")
    def notification_admin_mute_page():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        account_id = request.form.get("account_id", "*")
        plugin_id = request.form.get("plugin_id", "*")
        event_type = request.form.get("event_type", "*")
        resource_id = request.form.get("resource_id", "*")
        channel = request.form.get("channel", "*")
        if account_id != "*" and not administration.account_is_active(account_id):
            abort(404)
        if plugin_id != "*" and not declared_policy(plugin_id, event_type):
            abort(404)
        store.set_mute(identity.subject_id, account_id, plugin_id,
                       event_type, resource_id, channel)
        return render_template("core_notification_admin.html", data=store.admin_status(),
                               csrf=csrf.token(), saved=True)

    @app.delete("/api/v1/core/admin/notifications/mutes")
    def notification_admin_unmute():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            abort(400)
        changed = store.clear_mute(identity.subject_id, payload.get("account_id"),
                                   payload.get("plugin_id"), payload.get("event_type"),
                                   payload.get("resource_id"), payload.get("channel"))
        if not changed:
            abort(404)
        return jsonify({"unmuted": True})

    @app.post("/dashboard/admin/core/notifications/mutes/remove")
    def notification_admin_unmute_page():
        require_csrf()
        identity = require_admin("admin:notifications:manage")
        store.clear_mute(identity.subject_id, request.form.get("account_id"),
                         request.form.get("plugin_id"), request.form.get("event_type"),
                         request.form.get("resource_id"), request.form.get("channel"))
        return render_template("core_notification_admin.html", data=store.admin_status(),
                               csrf=csrf.token(), inbox=store.list_for_admin(identity.subject_id),
                               preferences=admin_preferences(identity), saved=True)
