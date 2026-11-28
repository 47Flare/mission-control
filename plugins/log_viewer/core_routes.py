"""Responsive Core plugin routes; no filesystem selector is accepted."""

from __future__ import annotations

from flask import Blueprint, abort, jsonify, make_response, render_template, request, url_for

from .service import LogViewerUnavailable
from .security import MAX_LINES, bounded_int


def create_blueprint(service, identity_provider, context_provider, accounts_provider=lambda: ()):
    bp = Blueprint("log_viewer", __name__, template_folder="templates", static_folder="static")

    @bp.get("/")
    def index():
        identity = identity_provider()
        if identity is None:
            abort(401)
        account = context_provider()
        accounts = accounts_provider()
        try:
            if getattr(identity, "role", None) == "superadmin" and account is None:
                sites = ()
            else:
                sites = service.list_sites(identity=identity, account_context=account)
        except PermissionError:
            abort(403)
        except LogViewerUnavailable as exc:
            language = request.args.get("lang") if request.args.get("lang") in {"pt", "en"} else (
                request.accept_languages.best_match(["pt", "en"]) or "pt")
            return render_template("index.html", sites=(), selected=None, page=None,
                                   accounts=accounts, message=_message(str(exc)), language=language), 503
        site_id = request.args.get("site", "")
        source_id = request.args.get("source", "")
        selected = next((item for item in sites if getattr(item, "id", None) == site_id), None)
        page = None
        message = None
        next_url = None
        sources = ()
        if selected:
            try:
                sources = service.list_sources(identity=identity, resource_id=site_id,
                                               account_context=account)
            except PermissionError:
                abort(403)
            except LogViewerUnavailable as exc:
                message = _message(str(exc))
        selected_view = ({"id": selected.id, "name": getattr(selected, "name", selected.id),
                          "server_label": getattr(selected, "server_label", "—"),
                          "sources": sources} if selected else None)
        if selected and source_id:
            try:
                page = service.read_site(
                    identity=identity, resource_id=site_id, source_id=source_id,
                    limit=bounded_int(request.args.get("limit"), 100, 1, MAX_LINES),
                    cursor=request.args.get("cursor"),
                    account_context=account,
                    filters={"severity": request.args.get("severity", ""),
                             "status_code": request.args.get("status", ""),
                             "since": request.args.get("since", ""),
                             "until": request.args.get("until", ""),
                             "query": request.args.get("q", "")},
                )
            except PermissionError:
                abort(403)
            except LogViewerUnavailable as exc:
                message = _message(str(exc))
            if (page and page.get("has_more") and isinstance(page.get("next_cursor"), str)
                    and len(page["next_cursor"]) <= 512):
                query = request.args.to_dict(flat=True)
                query["cursor"] = page["next_cursor"]
                next_url = url_for("log_viewer.index", **query)
        language = request.args.get("lang") if request.args.get("lang") in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        response = make_response(render_template("index.html", sites=sites, selected=selected_view,
                                                 page=page, message=message, language=language,
                                                 accounts=accounts, next_url=next_url))
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
        return response

    @bp.get("/api/sites/<resource_id>/sources/<source_id>")
    def read_api(resource_id, source_id):
        identity = identity_provider()
        if identity is None:
            abort(401)
        if len(source_id) > 96:
            abort(400)
        try:
            page = service.read_site(identity=identity, resource_id=resource_id, source_id=source_id,
                                     limit=bounded_int(request.args.get("limit"), 100, 1, MAX_LINES),
                                     cursor=request.args.get("cursor"), account_context=context_provider(),
                                     filters={"severity": request.args.get("severity", ""),
                                              "status_code": request.args.get("status", ""),
                                              "since": request.args.get("since", ""),
                                              "until": request.args.get("until", ""),
                                              "query": request.args.get("q", "")})
        except PermissionError:
            abort(403)
        except LogViewerUnavailable as exc:
            response = jsonify(error=_message(str(exc)))
            response.headers["Cache-Control"] = "no-store, private"
            return response, 503
        response = jsonify(page)
        response.headers["Cache-Control"] = "no-store, private"
        return response

    @bp.get("/api/sites/<resource_id>/sources")
    def sources_api(resource_id):
        identity = identity_provider()
        if identity is None:
            abort(401)
        try:
            sources = service.list_sources(identity=identity, resource_id=resource_id,
                                            account_context=context_provider())
        except PermissionError:
            abort(403)
        except LogViewerUnavailable as exc:
            response = jsonify(error=_message(str(exc)))
            response.headers["Cache-Control"] = "no-store, private"
            return response, 503
        response = jsonify({"sources": list(sources)})
        response.headers["Cache-Control"] = "no-store, private"
        return response

    return bp


def _message(code):
    language = request.args.get("lang") if request.args.get("lang") in {"pt", "en"} else (
        request.accept_languages.best_match(["pt", "en"]) or "pt")
    if language == "en":
        return {"integration_not_configured": "Log collection is not configured for this site.",
                "audit_unavailable": "The audit service is unavailable; logs were withheld.",
                "log_source_unavailable": "The log source is temporarily unavailable.",
                "history_limit_unavailable": "A history limit is not configured for this service."}.get(code, "Log Viewer is temporarily unavailable.")
    return {"integration_not_configured": "A recolha de logs ainda não está configurada para este site.",
            "audit_unavailable": "A auditoria está indisponível; os logs não foram apresentados.",
            "log_source_unavailable": "A fonte de logs está temporariamente indisponível.",
            "history_limit_unavailable": "Não está configurado um limite de histórico para este serviço."}.get(code, "O Log Viewer está temporariamente indisponível.")
