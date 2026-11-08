"""Package-owned Activity routes; data access and authorization stay host-owned."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from zoneinfo import ZoneInfo

from flask import Blueprint, abort, render_template, request, session

from .contracts import ActivityReadPort

PAGE_SIZE = 25
KINDS = frozenset({"all", "hosting", "server", "permission"})


class ActivityPlugin:
    def __init__(self):
        self._read_service: ActivityReadPort | None = None
        self._page_size = PAGE_SIZE

    def register(self, context):
        service = context.services.plugin_ports.get("legacy-activity")
        if service is None or not callable(getattr(service, "read_page", None)):
            raise RuntimeError("activity_read_port_unavailable")
        page_size = context.config.get("page_size", PAGE_SIZE)
        if type(page_size) is not int or not 1 <= page_size <= 100:
            raise ValueError("activity_page_size_invalid")
        self._read_service = service
        self._page_size = page_size
        blueprint = Blueprint(
            "activity", __name__, template_folder="templates"
        )

        @blueprint.app_template_filter("activity_local_time")
        def activity_local_time(value):
            if not value:
                return "—"
            try:
                date = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if date.tzinfo is None:
                    return value
                return date.astimezone(ZoneInfo("Europe/Lisbon")).strftime(
                    "%d/%m/%Y %H:%M:%S %Z"
                )
            except (ValueError, AttributeError):
                return value

        @blueprint.get("/dashboard/activity")
        def index():
            kind = request.args.get("kind", "all")
            raw_page = request.args.get("page", "1")
            if (kind not in KINDS or not raw_page.isascii()
                    or not raw_page.isdecimal() or len(raw_page) > 5
                    or int(raw_page) < 1):
                abort(400)
            page = int(raw_page)
            rows, total = self._read_service.read_page(kind, page, self._page_size)
            if not isinstance(total, int) or total < 0:
                abort(503)
            page_count = max(1, (total + self._page_size - 1) // self._page_size)
            if page > page_count:
                abort(404)
            if not isinstance(rows, (list, tuple)) or any(
                    not isinstance(row, Mapping) for row in rows):
                abort(503)
            return render_template(
                "activity_plugin/activity.html", rows=rows, kind=kind,
                page=page, has_next=page < page_count,
                csrf=session.get("csrf", ""),
            )

        context.add_blueprint(
            blueprint, policies={"index": {"GET": "admin:view"}}
        )
        context.add_menu_item({
            "key": "legacy-activity.main",
            "label": {"pt": "Atividade registada", "en": "Recorded activity"},
            "endpoint": "activity.index",
            "permission": "admin:view",
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        self._read_service = None
        self._page_size = PAGE_SIZE


def create_plugin():
    return ActivityPlugin()
