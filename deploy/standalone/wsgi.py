"""WSGI entry point for the standalone release package."""
from __future__ import annotations

import os

from core.standalone import create_standalone_app
from core.standalone_proxy import create_profile_app


app = create_profile_app(create_standalone_app, os.environ)
