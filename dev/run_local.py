"""Local-only synthetic Dashboard preview. Never deploy this runner."""
import atexit
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise SystemExit("Set FLAREBO_LAB=1 to start the isolated preview.")

root = Path(__file__).resolve().parents[1]
bootstrap = os.environ.get("FLAREBO_BOOTSTRAP", "legacy").strip().lower()
if bootstrap not in {"legacy", "modular"}:
    raise SystemExit("FLAREBO_BOOTSTRAP must be legacy or modular.")
sys.path[:0] = [str(root / "tests"), str(root)]
os.environ["FLAREBO_ADMIN_EMAIL"] = "admin@example.test"


def _blocked(*_args, **_kwargs):
    raise OSError("External connections disabled in the lab")


socket.create_connection = _blocked
socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked


class _BlockedPopen(subprocess.Popen):
    def __init__(self, *_args, **_kwargs):
        _blocked()


subprocess.Popen = _BlockedPopen


def _proxy_header(app):
    original = app.wsgi_app

    def proxy(environ, start_response):
        environ["HTTP_X_FLAREBO_PROXY"] = "fixture-proxy"
        return original(environ, start_response)

    app.wsgi_app = proxy


def _legacy_app():
    import test_panel as fixture
    import databases
    import email_manager
    from flask import redirect, session, send_from_directory, Response

    fixture.hosting.inventory = lambda: fixture.SNAP
    app = fixture.app
    # The legacy fixture deliberately replaces OAuth and operational probes.
    app.view_functions["login"] = lambda: (
        '<p>Laboratório: <a href="/__fixture/admin">entrar como administrador fictício</a></p>')
    app.view_functions["client_login"] = lambda: (
        '<p>Laboratório: <a href="/__fixture/client">entrar como cliente fictício</a></p>')
    app.view_functions["callback"] = lambda: ("OAuth real desativado no laboratório.", 403)
    app.view_functions["preferences_js"] = lambda: send_from_directory(
        str(root / "static"), "preferences.js", mimetype="application/javascript")

    @app.get("/favicon.svg")
    def fixture_logo():
        return Response(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<circle cx="16" cy="16" r="13" fill="#16b8a4"/></svg>',
            mimetype="image/svg+xml")

    fixture.prepare()
    app.config["MAIL_LAB_UI"] = True
    with app.app_context():
        app.config["EMAIL_ADAPTER"] = email_manager.SimulatedStalwartAdapter()
        with fixture.clients.connect() as db:
            db.execute("INSERT INTO assignments VALUES(?,?,?)",
                       ("mail.example.test", fixture.CA, "local"))
            db.execute("INSERT INTO assignment_services VALUES(?,'email')",
                       ("mail.example.test",))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1073741824,0,?)",
                       ("mail.example.test", fixture.CA, fixture.NOW))
            db.execute(
                "INSERT INTO email_accounts VALUES(?,?,?,?,'active',104857600,123456,?)",
                ("c" * 32, "info@mail.example.test", "mail.example.test", fixture.CA,
                 fixture.NOW))
        fixture.set_client_permission(fixture.CA, "email", True, True)
        import mail_lab_engine
        mail_lab_engine.set_limits(fixture.CA, 2, 10, 1073741824)
        databases.import_metadata(fixture.servers.SHARED, {
            "observed_at": fixture.NOW,
            "databases": [{"name": "example_store", "engine": "MariaDB",
                           "version": "10.11", "size_bytes": 123456,
                           "technical_user": None}],
        })
        with fixture.clients.connect() as db:
            ident = db.execute("SELECT id FROM database_catalog").fetchone()["id"]
            db.execute("INSERT INTO database_hostings VALUES(?,?,1)",
                       (ident, fixture.ONE))

    @app.get("/__fixture/<role>")
    def fixture_login(role):
        session.clear()
        if role == "admin":
            session.update({"admin_sub": "synthetic-admin", "csrf": "fixture-csrf"})
            return redirect("/bo/")
        if role == "client":
            session.update({"client_id": fixture.CA, "client_sub": "subject-a",
                            "client_version": 1, "csrf": "fixture-csrf"})
            return redirect("/bo/client/")
        return "not found", 404

    _proxy_header(app)
    return app


def _modular_app():
    from datetime import datetime, timezone
    from flask import Flask, Response, redirect, send_from_directory
    import clients
    import support
    from core.audit_sqlite_lab import SQLiteLabAuditSink
    from core.dashboard_lab import create_modular_dashboard_lab_app

    synthetic_root = root / "devdata"
    configured_lab_root = os.environ.get("FLAREBO_LAB_ROOT")
    if configured_lab_root:
        candidate_root = Path(configured_lab_root)
        if (not candidate_root.is_absolute() or not candidate_root.is_dir()
                or candidate_root.is_symlink() or str(candidate_root).startswith("\\\\")):
            raise SystemExit("FLAREBO_LAB_ROOT tem de ser um diretório local existente.")
        synthetic_root = candidate_root.resolve()
    else:
        synthetic_root.mkdir(exist_ok=True)
    temp = tempfile.TemporaryDirectory(
        prefix="47flare-modular-lab-", dir=str(synthetic_root))
    atexit.register(temp.cleanup)
    database = str(Path(temp.name) / "clients.sqlite")
    audit_sink = SQLiteLabAuditSink("core-audit.sqlite", lab_root=temp.name)
    setup = Flask("47flare_modular_lab_setup")
    setup.config.update(CLIENTS_DB=database, FLAREBO_LAB="1")
    now = datetime.now(timezone.utc).isoformat()
    client_id = "a" * 32
    client_b_id = "b" * 32
    delegate_client_id = "d" * 32
    with setup.app_context():
        # Explicit synthetic-only schema preparation, separate from Core startup.
        clients.initialise()
        support.initialise()
        with clients.connect() as db:
            for synthetic_client in (
                    (client_id, "Conta A sintética", "client-a@example.test",
                     "synthetic-client-subject"),
                    (client_b_id, "Conta B sintética", "client-b@example.test",
                     "synthetic-client-b-subject"),
                    (delegate_client_id, "Conta delegada sintética",
                     "delegate@example.test", "synthetic-delegate-subject")):
                db.execute(
                    "INSERT INTO clients(id,name,email,google_sub,active,session_version,created_at) "
                    "VALUES(?,?,?,?,1,1,?)", (*synthetic_client, now))
        clients.migrate_user_accounts()
        with clients.connect() as db:
            for subject, assigned_client in (
                    ("synthetic-client-subject", client_id),
                    ("synthetic-client-b-subject", client_b_id),
                    ("synthetic-delegate-subject", delegate_client_id)):
                user = db.execute(
                    "SELECT user_id FROM user_identities WHERE provider='google' AND subject=?",
                    (subject,),
                ).fetchone()
                db.execute(
                    "INSERT INTO user_client_ticket_permissions "
                    "(user_id,client_id,can_view,can_manage,updated_at,updated_by) "
                    "VALUES(?,?,1,1,?,'synthetic-fixture')",
                    (user["user_id"], assigned_client, now),
                )
            db.execute(
                "INSERT INTO client_ticket_delegations "
                "(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by) "
                "VALUES(?,?,1,0,?,'synthetic-fixture')",
                (client_id, delegate_client_id, now),
            )
            db.execute(
                "INSERT INTO tickets "
                "(id,owner_client_id,subject,service,priority,status,created_by_admin,created_at,updated_at) "
                "VALUES(?,?,?,'other','normal','open',1,?,?)",
                ("e" * 32, client_id, "Pedido sintético de teste", now, now),
            )

    app = create_modular_dashboard_lab_app(
        secret_key="synthetic-modular-dashboard-key-32-bytes",
        clients_db=database,
        template_folder=str((root / "templates").resolve()),
        enabled_plugins={"legacy-support"},
        audit_sink=audit_sink,
        enable_synthetic_auth=True,
        initialize_dashboard_preferences=True,
        synthetic_auth_fixtures={
            "admin": "synthetic-admin",
            "client": "synthetic-client-subject",
            "client-a": "synthetic-client-subject",
            "client-b": "synthetic-client-b-subject",
            "delegate": "synthetic-delegate-subject",
        },
    )
    app.config["TESTING"] = True
    app.add_url_rule(
        "/login", "login",
        lambda: '<p>Laboratório: <a href="/__fixture/admin">entrar como administrador fictício</a></p>')
    app.add_url_rule(
        "/client/login", "client_login",
        lambda: '<p>Laboratório: <a href="/__fixture/client">entrar como cliente fictício</a></p>')
    app.add_url_rule("/auth/google/callback", "callback",
                     lambda: ("OAuth real desativado no laboratório.", 403))
    app.add_url_rule(
        "/preferences.js", "preferences_js",
        lambda: send_from_directory(str(root / "static"), "preferences.js",
                                    mimetype="application/javascript"))
    app.add_url_rule(
        "/favicon.svg", "fixture_logo",
        lambda: Response(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<circle cx="16" cy="16" r="13" fill="#16b8a4"/></svg>',
            mimetype="image/svg+xml"))

    @app.get("/__fixture/<role>")
    def fixture_login(role):
        if role not in {"admin", "client", "client-a", "client-b", "delegate"}:
            return "not found", 404
        return redirect("/__lab/login/" + role, code=303)

    _proxy_header(app)
    return app


app = _legacy_app() if bootstrap == "legacy" else _modular_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=18769, debug=False, use_reloader=False)
