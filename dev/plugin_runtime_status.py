"""Read-only standalone plugin composition summary for CT 47000."""
from __future__ import annotations

import importlib.metadata
import json
import sqlite3
from pathlib import Path


ROOT = Path("/opt/47flare-core-standalone/instance")
DB = ROOT / "plugin-state.sqlite"


def main() -> None:
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as connection:
        rows = connection.execute("""
            SELECT a.plugin_id, a.enabled, d.enabled, a.composition_id
            FROM plugin_applied_state AS a
            LEFT JOIN plugin_desired_state AS d ON d.plugin_id = a.plugin_id
            ORDER BY a.plugin_id
        """).fetchall()
    catalog = json.loads((ROOT / "plugins.json").read_text(encoding="utf-8"))
    distributions = {item["name"]: item["distribution_name"] for item in catalog["plugins"]}
    distributions.update({"maily": "47flare-maily-plugin", "ticker": "47flare-ticker-plugin"})
    result = []
    for plugin, applied, desired, composition in rows:
        try:
            version = importlib.metadata.version(distributions[plugin])
        except (KeyError, importlib.metadata.PackageNotFoundError):
            version = None
        result.append({"plugin": plugin, "desired": bool(desired) if desired is not None else None,
                       "applied": bool(applied), "version": version,
                       "composition_prefix": composition[:12]})
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
