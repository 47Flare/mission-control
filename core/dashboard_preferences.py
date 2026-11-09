"""Adapters for the Dashboard's existing account-scoped pin preference tables."""
from __future__ import annotations

from hashlib import sha256

from flask import current_app


def _scope(identity):
    if identity.role == "superadmin":
        return ("admin:" + sha256(identity.subject_id.encode("utf-8")).hexdigest(),
                "admin", "admin")
    import clients
    user = clients.current_user()
    context = clients.current_account_context(required=True)
    return (str(user["id"]), str(context["client"]["id"]),
            str(context["access_client_id"]))


def _available(db):
    names = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name IN ('dashboard_pins','dashboard_pin_preferences')")}
    return names == {"dashboard_pins", "dashboard_pin_preferences"}


def read_pins(identity, tools):
    import clients
    if identity.role != "superadmin" and not clients.current_account_context(required=False):
        return []
    scope = _scope(identity)
    with clients.connect() as db:
        if not _available(db):
            return []
        configured = db.execute(
            "SELECT 1 FROM dashboard_pin_preferences "
            "WHERE principal=? AND context_id=? AND access_id=?", scope).fetchone()
        if configured:
            saved = [row[0] for row in db.execute(
                "SELECT tool_path FROM dashboard_pins "
                "WHERE principal=? AND context_id=? AND access_id=? "
                "ORDER BY position,tool_path", scope)]
        else:
            saved = [tool["path"] for tool in tools[:4]]
    visible = {tool["path"] for tool in tools}
    return [path for path in saved if path in visible]


def update_pin(identity, path, action, tools):
    import clients
    if action not in {"pin", "unpin"}:
        raise ValueError("invalid_pin_action")
    allowed = {tool["path"] for tool in tools}
    if path not in allowed:
        raise PermissionError("tool_not_authorized")
    scope = _scope(identity)
    with clients.connect() as db:
        if not _available(db):
            raise RuntimeError("dashboard_preferences_unavailable")
        db.execute("BEGIN IMMEDIATE")
        exists = db.execute(
            "SELECT 1 FROM dashboard_pin_preferences "
            "WHERE principal=? AND context_id=? AND access_id=?", scope).fetchone()
        if not exists:
            db.execute("INSERT INTO dashboard_pin_preferences VALUES(?,?,?)", scope)
            db.executemany(
                "INSERT INTO dashboard_pins VALUES(?,?,?,?,?)",
                [(*scope, tool["path"], index) for index, tool in enumerate(tools[:4])],
            )
        if action == "pin":
            db.execute(
                "INSERT OR IGNORE INTO dashboard_pins "
                "VALUES(?,?,?,?,COALESCE((SELECT MAX(position)+1 FROM dashboard_pins "
                "WHERE principal=? AND context_id=? AND access_id=?),0))",
                (*scope, path, *scope),
            )
        else:
            db.execute(
                "DELETE FROM dashboard_pins WHERE principal=? AND context_id=? "
                "AND access_id=? AND tool_path=?", (*scope, path))


def enabled():
    import clients
    try:
        with clients.connect() as db:
            return _available(db)
    except Exception:
        return False
