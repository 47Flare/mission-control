"""HTTP checks for the modular Dashboard catalog and its real destinations."""
import os
from html.parser import HTMLParser
from pathlib import Path
import runpy
import unittest


class _DashboardLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href", "")
        if href.startswith("/dashboard"):
            self.hrefs.append(href)


class G47DashboardRoutesHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        root = Path(__file__).resolve().parents[1]
        cls.previous_bootstrap = os.environ.get("FLAREBO_BOOTSTRAP")
        os.environ["FLAREBO_BOOTSTRAP"] = "modular"
        try:
            runner = runpy.run_path(str(root / "dev" / "run_local.py"),
                                    run_name="g47_dashboard_routes_runner")
            cls.app = runner["app"]
            cls.app.config["TESTING"] = True
        finally:
            if cls.previous_bootstrap is None:
                os.environ.pop("FLAREBO_BOOTSTRAP", None)
            else:
                os.environ["FLAREBO_BOOTSTRAP"] = cls.previous_bootstrap

    def browser(self, role):
        browser = self.app.test_client()
        response = browser.get("/__fixture/" + role, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        return browser

    def assert_dashboard_links_resolve(self, body):
        links = _DashboardLinks()
        links.feed(body)
        self.assertTrue(links.hrefs)
        adapter = self.app.url_map.bind("localhost")
        for path in sorted(set(links.hrefs)):
            with self.subTest(path=path):
                adapter.match(path, method="GET")
        return links.hrefs

    def test_superadmin_catalog_links_resolve_and_admin_pages_have_content(self):
        browser = self.browser("admin")
        dashboard = browser.get("/dashboard/")
        self.assertEqual(dashboard.status_code, 200)
        body = dashboard.get_data(as_text=True)
        links = self.assert_dashboard_links_resolve(body)
        self.assertIn('class="command-en">/ Administration</span>', body)
        self.assertIn('class="command-pt">/ Administração</span>', body)

        self.assertIn("/dashboard/clients", links)
        clients_page = browser.get("/dashboard/clients")
        self.assertEqual(clients_page.status_code, 200)
        self.assertIn("Conta A sintética", clients_page.get_data(as_text=True))

        tickets_page = browser.get("/dashboard/tickets")
        self.assertEqual(tickets_page.status_code, 200)
        self.assertIn("Pedido sintético de teste",
                      tickets_page.get_data(as_text=True))

    def test_monitoring_admin_handlers_remain_absent_from_modular_catalog(self):
        browser = self.browser("admin")
        dashboard = browser.get("/dashboard/")
        self.assertEqual(dashboard.status_code, 200)
        body = dashboard.get_data(as_text=True)
        self.assertNotIn('href="/dashboard/domains"', body)
        self.assertNotIn('href="/dashboard/incidents/', body)
        self.assertEqual(browser.get("/dashboard/domains").status_code, 404)
        self.assertEqual(browser.get(
            "/dashboard/incidents/" + "a" * 32).status_code, 404)

    def test_client_and_delegate_shells_stay_in_their_authorized_context(self):
        for role in ("client", "delegate"):
            with self.subTest(role=role):
                browser = self.browser(role)
                response = browser.get("/dashboard/")
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assert_dashboard_links_resolve(body)
                self.assertNotIn('href="/dashboard/clients"', body)
                self.assertNotIn('href="/dashboard/activity"', body)
                self.assertNotIn('class="command-en">/ Administration</span>', body)
                self.assertIn('class="command-en">/ Client area</span>', body)


if __name__ == "__main__":
    unittest.main()
