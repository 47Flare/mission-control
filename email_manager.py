"""Temporary legacy facade for the Maily-owned Email Manager handlers.

The plugin imports ``maily.handlers.email_manager`` directly. This facade only
supports the historic Dashboard imports while Maily is installed; if the
optional plugin package is absent, Core can still import and initialize with
an inert, empty compatibility surface.
"""
from __future__ import annotations

import sys

try:
    from maily.compatibility import email_manager_module
    _implementation = email_manager_module()
except ModuleNotFoundError as exc:
    if exc.name not in {"maily", "maily.handlers", "maily.handlers.email_manager"}:
        raise
    from flask import Blueprint

    bp = Blueprint("email_manager", __name__)

    def initialise():
        return None

    def client_domains(_client_id):
        return [], []
else:
    # Keep old imports and monkeypatch-based integrations bound to the same
    # module object, rather than creating a second implementation layer.
    sys.modules[__name__] = _implementation
