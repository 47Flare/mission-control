"""Prove package update/rollback with source snapshots and a synthetic host.

Materialize trusted package snapshots with ``git archive`` first. This helper
does not call Git, install packages, or access services. It loads Activity and
Ticker code from each supplied snapshot in a fresh Flask composition and
restricts network, subprocess, and SQLite access to a temporary directory.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
from datetime import datetime
from zoneinfo import ZoneInfo

from flask import Flask


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import legacy_dashboard_composition  # noqa: E402


def _guard_factory(sandbox: Path):
    resolved = sandbox.resolve()

    def guard(event, args):
        if event.startswith("socket.") and event != "socket.__new__":
            raise OSError("G40 update lab blocks network")
        if event in {"subprocess.Popen", "os.system", "os.startfile", "os.exec"}:
            raise OSError("G40 update lab blocks external processes")
        if event == "sqlite3.connect":
            target = os.fsdecode(args[0])
            if target != ":memory:" and not target.startswith("file:ticker_lab_"):
                path = Path(target).resolve()
                if not path.is_relative_to(resolved):
                    raise OSError("G40 update lab blocks external SQLite")

    return guard


def _clear_package(name: str) -> None:
    for module in list(sys.modules):
        if module == name or module.startswith(name + "."):
            del sys.modules[module]


def _legacy_time(value):
    """Synthetic host version of auth.py's existing template filter."""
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


def _activity(package_root: Path, version: str, phase: str, sandbox: Path):
    _clear_package("activity_plugin")
    sys.path.insert(0, str(package_root))
    try:
        manifest = json.loads(
            (package_root / "activity_plugin" / "manifest.json").read_text("utf-8")
        )
        if manifest.get("version") != version:
            raise AssertionError(f"Activity manifest mismatch in {phase}")
        app = Flask("g40_update_lab", template_folder=str(ROOT / "templates"))
        app.secret_key = "synthetic-g40-key-with-more-than-32-bytes"
        app.config.update(
            CLIENTS_DB=str(sandbox / f"activity-{phase}.sqlite"),
            FLAREBO_LAB="1",
            LEGACY_DASHBOARD_MODULES=(
                "legacy-activity,legacy-hosting,legacy-servers"
            ),
            TESTING=True,
        )
        if version == "1.0.0":
            # G39's host supplied this filter globally. Updated Activity owns
            # its filter and must render without this legacy host capability.
            app.add_template_filter(_legacy_time, "local_time")
        manager = legacy_dashboard_composition.mount_legacy_dashboard(
            app, _package_root=package_root
        )
        if manager.states.get("legacy-activity") != "enabled":
            raise AssertionError("Activity did not start in synthetic host")
        client = app.test_client()
        with client.session_transaction() as session:
            session["admin_sub"] = "synthetic-admin"
        page_status = client.get("/dashboard/activity").status_code
        overflow_status = client.get("/dashboard/activity?page=999").status_code
        if page_status != 200:
            raise AssertionError(f"Activity render failed in {phase}: {page_status}")
        expected_overflow = 404 if version != "1.0.0" else 200
        if overflow_status != expected_overflow:
            raise AssertionError(f"Activity behavior mismatch in {phase}")
        return {
            "version": version,
            "normal_page_http": page_status,
            "page_999_http": overflow_status,
        }
    finally:
        sys.path.remove(str(package_root))
        _clear_package("activity_plugin")


def _ticker(package_root: Path, version: str, phase: str):
    _clear_package("ticker_gateway")
    sys.path.insert(0, str(package_root))
    try:
        manifest = json.loads(
            (package_root / "ticker_gateway" / "manifest.json").read_text("utf-8")
        )
        if manifest.get("version") != version:
            raise AssertionError(f"Ticker manifest mismatch in {phase}")
        plugin = importlib.import_module("ticker_gateway").TickerPlugin()
        status = plugin._admin_status()
        has_transport = "inbound_transport" in status.get("missing_dependencies", [])
        expected = version != "1.0.0"
        if has_transport != expected:
            raise AssertionError(f"Ticker behavior mismatch in {phase}")
        return {
            "version": version,
            "missing_inbound_transport_reported": has_transport,
        }
    finally:
        sys.path.remove(str(package_root))
        _clear_package("ticker_gateway")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--old-root", required=True, type=Path)
    parser.add_argument("--new-root", required=True, type=Path)
    args = parser.parse_args()
    old_root, new_root = args.old_root.resolve(), args.new_root.resolve()
    for root in (old_root, new_root):
        if not (root / "activity_plugin" / "manifest.json").is_file():
            parser.error(f"Activity snapshot is incomplete: {root}")
        if not (root / "ticker_gateway" / "manifest.json").is_file():
            parser.error(f"Ticker snapshot is incomplete: {root}")

    with tempfile.TemporaryDirectory(
        prefix="g40-update-lab-", dir=ROOT / ".venv"
    ) as directory:
        sandbox = Path(directory).resolve()
        sys.addaudithook(_guard_factory(sandbox))
        results = {
            "activity_before": _activity(old_root, "1.0.0", "before", sandbox),
            "ticker_before": _ticker(old_root, "1.0.0", "before"),
            "activity_updated": _activity(new_root, "1.0.2", "updated", sandbox),
            "ticker_updated": _ticker(new_root, "1.0.1", "updated"),
            "activity_rollback": _activity(old_root, "1.0.0", "rollback", sandbox),
            "ticker_rollback": _ticker(old_root, "1.0.0", "rollback"),
        }
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
