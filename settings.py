"""Temporary legacy facade for Maily-owned infrastructure Settings handlers."""
from __future__ import annotations

import sys

try:
    from maily.compatibility import settings_module
    _implementation = settings_module()
except ModuleNotFoundError as exc:
    if exc.name not in {"maily", "maily.handlers", "maily.handlers.settings"}:
        raise
    from flask import Blueprint

    bp = Blueprint("settings", __name__)

    def initialise():
        return None
else:
    sys.modules[__name__] = _implementation
