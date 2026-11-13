"""Template filters owned by the Maily presentation layer."""
from datetime import datetime
from zoneinfo import ZoneInfo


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


def install_template_filters(blueprint):
    blueprint.add_app_template_filter(local_time, "maily_local_time")
