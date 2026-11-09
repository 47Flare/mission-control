"""Emit a sanitized snapshot of the guarded local legacy/modular runner."""
from __future__ import annotations

import json
import os
from html.parser import HTMLParser
from pathlib import Path
import runpy
import sys

root = Path(__file__).resolve().parents[1]
if os.environ.get("FLAREBO_LAB") != "1":
    raise SystemExit("Set FLAREBO_LAB=1; this snapshot only uses synthetic fixtures.")
sys.path[:0] = [str(root / "tests"), str(root)]
namespace = runpy.run_path(str(root / "dev" / "run_local.py"),
                           run_name="g45_composition_snapshot")
app = namespace["app"]


class _DashboardLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.paths = set()

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href", "")
        if isinstance(href, str) and href.startswith("/dashboard/"):
            self.paths.add(href)


navigation = {}
for role in ("admin", "client"):
    try:
        client = app.test_client()
        response = client.get(f"/__fixture/{role}", follow_redirects=True)
        parser = _DashboardLinks()
        if response.status_code == 200:
            parser.feed(response.get_data(as_text=True))
        navigation[role] = sorted(parser.paths)
    except Exception as exc:
        navigation[role] = {"error_type": type(exc).__name__}

from core.composition_parity import snapshot_composition

snapshot = snapshot_composition(app, navigation=navigation)
snapshot["bootstrap"] = app.extensions.get(
    "47flare.dashboard.bootstrap", os.environ.get("FLAREBO_BOOTSTRAP", "legacy"))
print(json.dumps(snapshot, ensure_ascii=False, sort_keys=True))
