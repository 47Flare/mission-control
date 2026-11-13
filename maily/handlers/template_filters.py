"""Template filters owned by the Maily presentation layer."""
from datetime import datetime
from zoneinfo import ZoneInfo
from flask import request


def local_time(value):
    if not value:
        return "—"
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            return value
        return date.astimezone(ZoneInfo("Europe/Lisbon")).strftime("%d/%m/%Y %H:%M:%S %Z")
    except (ValueError, AttributeError, TypeError):
        return value


def resolve_language():
    requested = request.args.get("lang", "").lower()
    if requested in {"pt", "en"}:
        return requested
    saved = request.cookies.get("47flare_lang", "").lower()
    if saved in {"pt", "en"}:
        return saved
    return request.accept_languages.best_match(["pt", "en"]) or "pt"


def install_template_filters(blueprint):
    blueprint.add_app_template_filter(local_time, "maily_local_time")
    @blueprint.app_template_global("maily_language")
    def maily_language():
        return resolve_language()

    @blueprint.app_template_global("maily_language_url")
    def maily_language_url(language):
        from urllib.parse import urlencode
        values = request.args.to_dict(flat=True)
        values["lang"] = language
        return request.path + ("?" + urlencode(values) if values else "")

    @blueprint.after_app_request
    def remember_maily_language(response):
        language = request.args.get("lang", "").lower()
        if language in {"pt", "en"}:
            response.set_cookie("47flare_lang", language, max_age=31536000,
                                secure=request.is_secure, httponly=True, samesite="Lax", path="/")
        return response
