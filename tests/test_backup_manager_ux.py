import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, render_template
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "plugins"))

from backup_manager.plugin import BackupManagerPlugin
from core.contracts import ClientContext, Identity


class HistoryStore:
    def __init__(self, rows):
        self.rows = rows

    def list_metadata(self, *, account_id):
        assert account_id == "synthetic-account"
        return self.rows

    @staticmethod
    def file_usage_bytes(record):
        return record["size_bytes"]


class BackupManagerUXTests(unittest.TestCase):
    def test_history_lists_type_sites_state_size_date_and_expiry(self):
        timestamp = int(datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc).timestamp())
        rows = [
            {"id": "i" * 32, "site_id": "site-one", "service_id": "svc-one",
             "database_ids": json.dumps(["db-one"]), "bundle_json": None,
             "size_bytes": 1536, "created_at": timestamp, "expires_at": timestamp + 3600},
            {"id": "b" * 32, "site_id": "bundle", "service_id": "svc-one",
             "database_ids": json.dumps(["db-one", "db-two"]),
             "bundle_json": json.dumps([
                 {"site_id": "site-one", "service_id": "svc-one", "server_id": "server-one",
                  "database_ids": ["db-one"], "domain": "one.example.test"},
                 {"site_id": "site-two", "service_id": "svc-one", "server_id": "server-one",
                  "database_ids": ["db-two"], "domain": "two.example.test"},
             ]), "size_bytes": 4096, "created_at": timestamp, "expires_at": timestamp + 1800},
        ]
        identity = Identity("synthetic-client", "synthetic-account", "client", True)
        client = ClientContext("synthetic-account", "synthetic-account")
        audit = SimpleNamespace(emit=lambda *_args, **_kwargs: None)
        settings = SimpleNamespace(get=lambda _key: None, get_secret=lambda _key: None)
        services = SimpleNamespace(identity=SimpleNamespace(current_identity=lambda: identity),
                                   client_context=lambda: client, audit=audit)
        app = Flask(__name__)
        app.secret_key = "synthetic-test-key"
        app.jinja_env.globals["core_csrf_token"] = lambda: "synthetic-csrf"
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(str(ROOT / "plugins" / "backup_manager" / "templates")),
            DictLoader({"client_base.html": "<html lang='en'><head>{% block title %}{% endblock %}</head><body>{% block content %}{% endblock %}</body></html>"}),
        ])
        plugin = BackupManagerPlugin(store=HistoryStore(rows))
        context = SimpleNamespace(services=services, settings=settings,
            add_blueprint=lambda blueprint, policies: app.register_blueprint(blueprint),
            add_menu_item=lambda _item: None, add_permission=lambda _permission: None,
            register_periodic_task=lambda *_args: None)
        plugin.register(context)
        plugin._eligible_sites = lambda _context: []

        def resolve(_context, site_id, **_kwargs):
            site = SimpleNamespace(id=site_id, service_id="svc-one",
                                   metadata={"name": f"{site_id}.example.test"})
            return site, (), SimpleNamespace(id="server-one")

        plugin._resolve_site = resolve
        response = app.test_client().get("/dashboard/client/backups")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        html = response.get_data(as_text=True)
        for expected in ("Backup individual", "Backup completo", "Available", "one.example.test",
                         "two.example.test", "Tamanho", "1.5 kB", "2026-11-28 12:00 UTC",
                         "2026-11-28 13:00 UTC", "Backups gerados"):
            self.assertIn(expected, html)

    def test_error_page_is_localized_and_explains_quota_and_access(self):
        app = Flask(__name__)
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(str(ROOT / "plugins" / "backup_manager" / "templates")),
            DictLoader({"client_base.html": "<html><head>{% block title %}{% endblock %}</head><body>{% block content %}{% endblock %}</body></html>"}),
        ])
        cases = ((429, "A quota de backups foi atingida.", "Backup quota reached."),
                 (403, "A conta não está autorizada.", "The account is not authorized."),
                 (410, "Este backup expirou.", "This backup has expired."),
                 (404, "Este backup não está disponível.", "This backup is unavailable."))
        with app.test_request_context("/"):
            for status, portuguese, english in cases:
                html = render_template("backup_manager/error.html", status=status,
                                       message_pt=portuguese, message_en=english)
                self.assertIn(portuguese, html)
                self.assertIn(english, html)
                self.assertIn(f"HTTP {status}", html)
                self.assertIn('role="alert"', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
