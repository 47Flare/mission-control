"""Core plugin lifecycle and Superadmin routes."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from flask import Blueprint, abort, jsonify, render_template, request

from .models import DEFAULT_PRODUCTS
from .repository import SecurityWatcherRepository


PERMISSION = "admin:security-watcher"
SOURCE_IDS = ("cve-program", "nvd", "cisa-kev", "first-epss", "debian", "debian-dsa", "debian-dla", "ubuntu", "ubuntu-usn", "freebsd", "freebsd-vuxml", "nginx", "apache-httpd", "caddy", "opnsense", "stalwart", "openssl", "openssh", "php", "mariadb", "linux-kernel", "proxmox-ve")


def load_manifest():
    return json.loads((Path(__file__).parent / "manifest.json").read_text(encoding="utf-8"))


@dataclass(frozen=True)
class PluginStatus:
    state: str
    reason: str = ""


class SecurityWatcherPlugin:
    def __init__(self):
        self._status = PluginStatus("created")
        self._context = None
        self._repository = None
        self._sync_service = None

    @property
    def status(self):
        return self._status

    def register(self, context):
        if context.name != "security-watcher":
            raise ValueError("Core manifest name does not match Security Watcher id")
        ports = getattr(context.services, "plugin_ports", {})
        scoped = ports.get("core.plugin_storage") if hasattr(ports, "get") else None
        if scoped is None or not callable(getattr(scoped, "migrate", None)):
            raise RuntimeError("security_watcher_storage_port_unavailable")
        self._context = context
        self._repository = SecurityWatcherRepository(scoped)

        from .sync import SecurityWatcherSyncService
        self._sync_service = SecurityWatcherSyncService(
            repository=self._repository,
            configuration=context.settings,
        )

        bp = Blueprint("security_watcher", __name__, template_folder="templates",
                       static_folder="static", static_url_path="/security-watcher/static")
        bp.add_url_rule("/", "index", self.index, methods=["GET"])
        bp.add_url_rule("/api/advisories", "advisories", self.advisories, methods=["GET"])
        bp.add_url_rule("/api/sources", "sources", self.sources, methods=["GET"])
        bp.add_url_rule("/api/products", "products", self.products, methods=["GET"])
        bp.add_url_rule("/api/products/<product_id>/mapping", "product_mapping",
                        self.product_mapping, methods=["POST"])
        bp.add_url_rule("/sync", "request_sync", self.request_sync, methods=["POST"])
        bp.add_url_rule("/api/advisories/<advisory_id>/state", "save_state",
                        self.save_state, methods=["POST"])
        context.add_permission(PERMISSION)
        context.add_blueprint(bp, url_prefix="/dashboard/security-watcher",
                              permission=PERMISSION)
        context.add_menu_item({
            "key": "security-watcher.home",
            "label": {"pt": "Security Watcher", "en": "Security Watcher"},
            "endpoint": "security_watcher.index",
            "permission": PERMISSION,
            "roles": ["superadmin"],
        })
        context.register_periodic_task("sync", self.sync_once)
        self._status = PluginStatus("registered")

    def initialize(self, _context):
        if self._repository is None:
            raise RuntimeError("security_watcher_not_registered")
        self._repository.migrate()
        self._repository.seed_products(DEFAULT_PRODUCTS)
        self._status = PluginStatus("ready")

    def shutdown(self, _context):
        self._sync_service = None
        self._repository = None
        self._context = None
        self._status = PluginStatus("stopped")

    def _identity(self):
        services = self._context.services
        identity = services.identity.current_identity()
        if identity is None or identity.authenticated is not True or identity.role != "superadmin":
            abort(403)
        return identity

    def index(self):
        self._identity()
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        return render_template("security_watcher/index.html", language=language)

    def advisories(self):
        identity = self._identity()
        try:
            limit = min(100, max(1, int(request.args.get("limit", "50"))))
            offset = max(0, min(1_000_000, int(request.args.get("offset", "0"))))
        except (TypeError, ValueError):
            abort(400)
        search = request.args.get("q", "").strip()
        if len(search) > 160:
            abort(400)
        state_filter = request.args.get("state", "active")
        if state_filter not in {"active", "all", "favorite", "unread", "archived"}:
            abort(400)
        rows = self._repository.list_advisories(limit=limit, offset=offset,
                                                search=search, subject_id=identity.subject_id,
                                                state_filter=state_filter)
        details = self._repository.advisory_risk_details(
            [row["advisory_id"] for row in rows])
        for row in rows:
            row.update(details.get(row["advisory_id"], {}))
        response = jsonify({"items": rows, "limit": limit, "offset": offset})
        response.headers["Cache-Control"] = "no-store"
        return response

    def sources(self):
        self._identity()
        response = jsonify({"sources": self._repository.list_source_health(SOURCE_IDS)})
        response.headers["Cache-Control"] = "no-store"
        return response

    def products(self):
        self._identity()
        response = jsonify({"products": self._repository.list_products()})
        response.headers["Cache-Control"] = "no-store"
        return response

    def product_mapping(self, product_id):
        self._identity()
        if request.content_length is not None and request.content_length > 200_000:
            abort(413)
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"aliases", "packages", "identifiers"}:
            abort(400)
        try:
            self._repository.update_product_mapping(product_id, **data)
        except LookupError:
            abort(404)
        except (TypeError, ValueError):
            abort(400)
        response = jsonify({"saved": True})
        response.headers["Cache-Control"] = "no-store"
        return response

    def request_sync(self):
        self._identity()
        self._repository.request_sync(SOURCE_IDS)
        response = jsonify({"queued": True, "sources": list(SOURCE_IDS)})
        response.headers["Cache-Control"] = "no-store"
        return response, 202

    def save_state(self, advisory_id):
        identity = self._identity()
        if request.content_length is not None and request.content_length > 50_000:
            abort(413)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        try:
            self._repository.save_user_state(identity.subject_id, advisory_id, data)
        except LookupError:
            abort(404)
        except (TypeError, ValueError):
            abort(400)
        response = jsonify({"saved": True})
        response.headers["Cache-Control"] = "no-store"
        return response

    def sync_once(self):
        if self._sync_service is None:
            raise RuntimeError("security_watcher_sync_not_registered")
        return self._sync_service.sync_due_sources()


def create_plugin():
    return SecurityWatcherPlugin()
