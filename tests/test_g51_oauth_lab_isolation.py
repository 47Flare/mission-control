"""HTTP-boundary proofs for synthetic Core OAuth state isolation."""
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlsplit

from core.dashboard_lab import create_modular_dashboard_lab_app


class _UnavailableStore:
    def store(self, *_args, **_kwargs):
        raise OSError("synthetic unavailable")

    def consume(self, *_args, **_kwargs):
        raise OSError("synthetic unavailable")

    def discard(self, *_args, **_kwargs):
        raise OSError("synthetic unavailable")


class G51OAuthLabIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_panel import app, prepare
        prepare()
        cls.database = app.config["CLIENTS_DB"]
        cls.templates = str((Path(app.root_path) / app.template_folder).resolve())

    def make_app(self):
        return create_modular_dashboard_lab_app(
            secret_key="g51-synthetic-dashboard-secret-key",
            clients_db=self.database, template_folder=self.templates,
            enabled_plugins={"legacy-support"}, enable_synthetic_auth=True,
            synthetic_auth_fixtures={"admin": "synthetic-admin"})

    @staticmethod
    def start(client):
        response = client.get("/__lab/login/admin", base_url="https://localhost")
        return response, urlsplit(response.location)

    def callback(self, client, parsed):
        query = parse_qs(parsed.query)
        return client.get(parsed.path + "?" + parsed.query,
                          base_url="https://localhost")

    def test_two_states_in_one_session_each_callback_once(self):
        client = self.make_app().test_client()
        first, url_a = self.start(client)
        second, url_b = self.start(client)
        self.assertEqual((first.status_code, second.status_code), (303, 303))
        self.assertNotEqual(parse_qs(url_a.query)["state"], parse_qs(url_b.query)["state"])
        self.assertEqual(self.callback(client, url_a).status_code, 303)
        self.assertEqual(self.callback(client, url_b).status_code, 303)
        self.assertEqual(self.callback(client, url_a).status_code, 400)

    def test_callback_from_another_session_is_rejected(self):
        app = self.make_app()
        first = app.test_client()
        other = app.test_client()
        started, parsed = self.start(first)
        self.assertEqual(started.status_code, 303)
        self.assertEqual(self.callback(other, parsed).status_code, 400)
        self.assertEqual(self.callback(first, parsed).status_code, 303)

    def test_unavailable_store_fails_closed_over_https(self):
        app = self.make_app()
        flow = app.extensions["47flare.lab.oauth_flow"]
        flow.state_store = _UnavailableStore()
        response = app.test_client().get("/__lab/login/admin",
                                         base_url="https://localhost")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json, {"error": "state_store_unavailable"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
