"""Core-served screens for the standalone password-recovery contract."""
from flask import Blueprint, make_response, render_template, request


def register_password_recovery_pages(app, *, csrf):
    bp = Blueprint("standalone_password_recovery_pages", __name__)

    def render_private(template, *, include_csrf=False):
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        response = make_response(render_template(
            template, language=language, csrf=csrf.token() if include_csrf else None))
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @bp.get("/dashboard/forgot-password")
    def password_recovery_request_page():
        return render_private("standalone_password_recovery_request.html", include_csrf=True)

    @bp.get("/dashboard/reset-password")
    def password_reset_page():
        return render_private("standalone_password_reset.html")

    app.register_blueprint(bp)
    return bp
