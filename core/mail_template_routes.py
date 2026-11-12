"""Opt-in Superadmin UI for versioned Core mail templates."""
from __future__ import annotations

import json

from flask import abort, current_app, redirect, render_template, request, url_for

from .contracts import AuthorizationDecision, AuthorizationRequest
from .mail_templates import (CoreMailTemplateRegistry, MailTemplate,
                             MailTemplateError, MailTemplateLocale,
                             core_mail_templates)


def register_core_mail_template_routes(app, store=None):
    """Register template administration only when the host injects its store."""
    if store is not None:
        existing = app.extensions.get("47flare.core_mail_template_store")
        if existing is not None and existing is not store:
            raise ValueError("a different Core mail template store is already installed")
        app.extensions["47flare.core_mail_template_store"] = store
    store = app.extensions.get("47flare.core_mail_template_store")
    if store is None:
        return False
    if (app.config.get("FLAREBO_LAB") != "1"
            and "47flare.standalone.root" not in app.extensions):
        raise ValueError("Core mail template routes require lab or standalone host")
    if "core_mail_templates_admin" in app.view_functions:
        raise ValueError("Core mail template routes already registered")
    csrf = app.extensions.get("47flare.csrf")
    if csrf is None or not callable(getattr(csrf, "validate_current_request", None)):
        raise ValueError("Core mail template routes require host CSRF protection")

    builtins = core_mail_templates()
    template_ids = tuple(sorted({template_id for template_id, _version
                                 in builtins._templates}))

    def require_admin():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        try:
            identity = manager.services.identity.current_identity()
        except Exception:
            abort(403)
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

    def selected_template(template_id):
        if template_id not in template_ids:
            abort(404)
        try:
            store.verify_schema()
            versions = store.versions(template_id)
            audit = store.audit(template_id)
        except Exception:
            current_app.logger.error("Core mail template administration unavailable")
            abort(503)
        active = next((item for item in versions if item["active"]), None)
        default = builtins._templates[(template_id, 1)]
        source = active or {
            "version": 0,
            "variables": list(default.variables),
            "locales": {locale: {"subject": content.subject, "text": content.text}
                        for locale, content in default.locales.items()},
        }
        return versions, audit, source

    def definition_from_form():
        template_id = request.form.get("template_id", "")
        if template_id not in template_ids:
            raise MailTemplateError("invalid template ID")
        raw_variables = request.form.get("variables", "")
        variables = tuple(item.strip() for item in raw_variables.split(",") if item.strip())
        locales = {}
        for locale in ("pt", "en"):
            locales[locale] = MailTemplateLocale(
                request.form.get(f"subject_{locale}", ""),
                request.form.get(f"body_{locale}", ""))
        return MailTemplate(template_id, 1, variables, locales)

    def render_page(template_id, *, error=None, preview=None, form_data=None,
                    success=None):
        versions, audit, source = selected_template(template_id)
        defaults = {name: ("https://example.invalid/example" if "url" in name else "Exemplo")
                    for name in source["variables"]}
        language = request.args.get("lang")
        if language not in {"pt", "en"}:
            language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        return no_store(render_template("core_mail_templates.html",
            template_id=template_id, template_ids=template_ids, versions=versions,
            audit=audit, source=source, language=language,
            csrf=csrf.token(), error=error, preview=preview, form_data=form_data,
            success=success, example_values=json.dumps(defaults, ensure_ascii=False)))

    @app.get("/dashboard/admin/core/mail-templates", endpoint="core_mail_templates_admin")
    def core_mail_templates_admin():
        require_admin()
        template_id = request.args.get("template", template_ids[0])
        return render_page(template_id, error=request.args.get("error"),
                           success=request.args.get("success"))

    @app.post("/dashboard/admin/core/mail-templates/preview",
              endpoint="core_mail_templates_preview")
    def core_mail_templates_preview():
        if csrf.validate_current_request() is not True:
            abort(400)
        require_admin()
        template_id = request.form.get("template_id", "")
        try:
            template = definition_from_form()
            raw_examples = request.form.get("example_values", "{}")
            examples = json.loads(raw_examples)
            if not isinstance(examples, dict):
                raise MailTemplateError("preview values must be an object")
            rendered = CoreMailTemplateRegistry((template,))
            preview = {
                locale: rendered.render(template.template_id, version=1,
                    locale=locale, variables=examples)
                for locale in ("pt", "en")
            }
        except (MailTemplateError, TypeError, ValueError, json.JSONDecodeError):
            return render_page(template_id, error="invalid_template",
                               form_data=request.form.to_dict()), 400
        return render_page(template_id, preview=preview,
                           form_data=request.form.to_dict())

    @app.post("/dashboard/admin/core/mail-templates/publish",
              endpoint="core_mail_templates_publish")
    def core_mail_templates_publish():
        if csrf.validate_current_request() is not True:
            abort(400)
        identity = require_admin()
        template_id = request.form.get("template_id", "")
        expected = request.form.get("expected_active_version", "")
        if not expected.isdecimal():
            return render_page(template_id, error="invalid_template",
                               form_data=request.form.to_dict()), 400
        try:
            template = definition_from_form()
            store.publish(template.template_id, variables=template.variables,
                locales=template.locales, actor_ref=identity.subject_id,
                expected_active_version=int(expected))
        except MailTemplateError as exc:
            error = "version_conflict" if "changed" in str(exc) else "invalid_template"
            return render_page(template_id, error=error,
                               form_data=request.form.to_dict()), 409 if error == "version_conflict" else 400
        except Exception:
            current_app.logger.error("Core mail template publication failed")
            abort(503)
        return no_store(redirect(url_for("core_mail_templates_admin",
            template=template_id, success="published"), code=303))

    @app.post("/dashboard/admin/core/mail-templates/restore",
              endpoint="core_mail_templates_restore")
    def core_mail_templates_restore():
        if csrf.validate_current_request() is not True:
            abort(400)
        identity = require_admin()
        template_id = request.form.get("template_id", "")
        version = request.form.get("version", "")
        expected = request.form.get("expected_active_version", "")
        if not version.isdecimal() or not expected.isdecimal():
            return render_page(template_id, error="invalid_template"), 400
        try:
            store.restore(template_id, int(version), actor_ref=identity.subject_id,
                          expected_active_version=int(expected))
        except MailTemplateError:
            return render_page(template_id, error="version_conflict"), 409
        except Exception:
            current_app.logger.error("Core mail template restore failed")
            abort(503)
        return no_store(redirect(url_for("core_mail_templates_admin",
            template=template_id, success="restored"), code=303))

    app.jinja_env.globals["core_mail_templates_enabled"] = True
    app.extensions["47flare.core_mail_templates_routes.enabled"] = True
    return True
