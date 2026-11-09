"""Optional read-only monitoring views backed by a required host port.

No monitor command, transport, or provider default lives in this module.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import re
from typing import Any, Protocol
from zoneinfo import ZoneInfo

from flask import Blueprint, abort, current_app, render_template, session

from ..contracts import CORE_API_VERSION, PluginManifest
from ..plugins import PluginSource


MONITORING_PORT = "legacy-monitoring-monitor"
INCIDENT_ID = re.compile(r"[0-9a-f]{32}\Z")


class MonitoringReadPort(Protocol):
    """Required host-supplied read capability; implementations may be synthetic."""

    def get_status(self) -> Mapping[str, Any]: ...
    def get_history(self) -> list[Mapping[str, Any]]: ...
    def get_domain_context(self) -> tuple[Any, Mapping[str, Any]]: ...
    def get_incident(self, incident_id: str) -> Mapping[str, Any]: ...


class MonitoringUnavailable(RuntimeError):
    """The configured monitoring reader has no current data."""


def _checked_at(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _local_time(value):
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return value
        return parsed.astimezone(ZoneInfo("Europe/Lisbon")).strftime(
            "%d/%m/%Y %H:%M:%S %Z")
    except (ValueError, AttributeError):
        return value


class _MonitoringPlugin:
    def register(self, context):
        provider = context.services.plugin_ports.get(MONITORING_PORT)
        required = ("get_status", "get_history", "get_domain_context", "get_incident")
        if provider is None or any(not callable(getattr(provider, name, None))
                                   for name in required):
            raise ValueError("legacy monitoring requires the host read provider")
        self.provider = provider
        self.blueprint = Blueprint("legacy_monitoring", __name__)
        # Reuse a host filter when available; modular hosts without auth.py
        # still need the existing domains template's local_time requirement.
        self.blueprint.record_once(
            lambda state: state.app.jinja_env.filters.setdefault("local_time", _local_time))

        @self.blueprint.get("/dashboard/domains", endpoint="domains")
        def domains():
            """Render existing domains template in the read-only host mode.

            Template consumers must honor ``read_only=True`` and hide all
            mutation controls; this source intentionally mounts GET only.
            """
            csrf = _csrf_token()
            try:
                status = self.provider.get_status()
                if not isinstance(status, Mapping):
                    raise MonitoringUnavailable("invalid status response")
                checked_at = _checked_at(status.get("checked_at"))
                age = ((datetime.now(timezone.utc) - checked_at).total_seconds()
                       if checked_at else None)
                checks = status.get("checks")
                if (age is None or age < -60 or age > 180
                        or not isinstance(checks, (list, tuple))):
                    raise MonitoringUnavailable("monitor status is stale or malformed")
                history = self.provider.get_history()
                customers, assigned = self.provider.get_domain_context()
                if not isinstance(history, (list, tuple)) or not isinstance(assigned, Mapping):
                    raise MonitoringUnavailable("invalid monitoring context")
                return render_template(
                    "domains.html", checks=checks, csrf=csrf, error=False,
                    history=history, customers=customers, assigned=assigned,
                    read_only=True)
            except Exception:
                return render_template(
                    "domains.html", checks=[], csrf=csrf, error=True,
                    history=[], customers=[], assigned={}, read_only=True), 503

        @self.blueprint.get("/dashboard/incidents/<incident_id>", endpoint="incident")
        def incident(incident_id):
            if not INCIDENT_ID.fullmatch(incident_id):
                abort(404)
            try:
                data = self.provider.get_incident(incident_id)
            except Exception:
                abort(404)
            if not isinstance(data, Mapping) or data.get("id") != incident_id:
                abort(404)
            return render_template("incident.html", incident=data,
                                   csrf=_csrf_token())

        context.add_blueprint(self.blueprint, policies={
            # Monitoring data is global. The generic monitoring permission is
            # client-grantable in the legacy adapter, so reserve this surface
            # explicitly to Superadmin through LegacyAuthorization's admin:*.
            "domains": {"GET": "admin:monitoring-view"},
            "incident": {"GET": "admin:monitoring-view"},
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    """Return the plugin; registration fails closed without the host port."""
    return _MonitoringPlugin()


def _csrf_token():
    protector = current_app.extensions.get("47flare.csrf")
    token = getattr(protector, "token", None)
    if callable(token):
        return token()
    return session.get("csrf", "")


def monitoring_source(*, initialize_on_startup=True):
    """Create a fixed Core source whose provider is injected by host services."""
    return PluginSource(
        manifest=PluginManifest(
            name="legacy-monitoring", version="1.0.0",
            entrypoint="core.legacy_modules.monitoring:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
        ),
        loader=create_plugin,
        port_keys=(MONITORING_PORT,),
        initialize_on_startup=initialize_on_startup,
    )
