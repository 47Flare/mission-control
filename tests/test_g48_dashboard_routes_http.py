"""Dashboard navigation checks while the safe monitoring port is pending."""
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


class G48DashboardRoutesHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        root = Path(__file__).resolve().parents[1]
        cls.previous_bootstrap = os.environ.get("FLAREBO_BOOTSTRAP")
        os.environ["FLAREBO_BOOTSTRAP"] = "modular"
        try:
            runner = runpy.run_path(str(root / "dev" / "run_local.py"),
                                    run_name="g48_dashboard_routes_runner")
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

    def test_superadmin_catalog_has_real_domain_settings_but_no_legacy_monitor(self):
        browser = self.browser("admin")
        response = browser.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        links = _DashboardLinks()
        links.feed(body)
        self.assertIn("/dashboard/domain-config", links.hrefs)
        self.assertNotIn('href="/dashboard/domains"', body)
        self.assertNotIn('href="/dashboard/incidents/', body)

        adapter = self.app.url_map.bind("localhost")
        for path in sorted(set(links.hrefs)):
            with self.subTest(path=path):
                adapter.match(path, method="GET")

        self.assertEqual(browser.get("/dashboard/domains").status_code, 404)
        self.assertEqual(browser.get(
            "/dashboard/incidents/" + "a" * 32).status_code, 404)

    def test_client_monitoring_link_requires_existing_account_resources(self):
        browser = self.browser("client")
        response = browser.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertNotIn('href="/dashboard/client/history"', body)
        self.assertNotIn('href="/dashboard/client/incidents/', body)
        self.assertNotIn('href="/dashboard/domain-config"', body)


if __name__ == "__main__":
    unittest.main()
