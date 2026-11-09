"""Prepare an external source copy of the independent demo for lifecycle tests."""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: set_independent_demo_version.py STAGING_ROOT VERSION")
    root = Path(sys.argv[1]).resolve(strict=True)
    version = sys.argv[2]
    if re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", version) is None:
        raise SystemExit("invalid numeric plugin version")
    pyproject = root / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'(?m)^version = "[^"]+"$',
        f'version = "{version}"',
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit("expected exactly one project version")
    pyproject.write_text(updated, encoding="utf-8", newline="\n")
    manifest = root / "flare_independent_plugin" / "manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("name") != "independent-demo"
            or data.get("version") is None):
        raise SystemExit("independent demo manifest is invalid")
    data["version"] = version
    manifest.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
