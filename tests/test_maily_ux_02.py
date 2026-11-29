"""Regression coverage for Maily's compact admin lists and Core preferences."""
import unittest
from pathlib import Path
from types import SimpleNamespace

from flask import Blueprint, Flask

from maily.handlers.template_filters import install_template_filters
from maily.services.admin_inventory import build_admin_lists, filter_admin_lists


class MailyAdminInventoryTests(unittest.TestCase):
    def setUp(self):
        self.accounts = [
            {"id": "A", "name": "Customer A"},
            {"id": "B", "name": "Customer B"},
        ]
        self.services = [
            {"account_id": account, "service_id": "svc-" + account,
             "service_name": "Email", "mailbox_limit": 3,
             "storage_limit": 3 * 1024**3}
            for account in ("A", "B")
        ]
        self.domain_links = [
            {"domain": domain, "account_id": account,
             "service_id": "svc-" + account, "state": "active",
             "registry_state": "active"}
            for account, domain in (("A", "a.test"), ("B", "b.test"))
        ]
        self.mailbox_links = [
            {"domain": domain, "remote_id": remote_id, "address": address,
             "account_id": account, "service_id": "svc-" + account,
             "state": "active", "registry_state": "active"}
            for account, domain, remote_id, address in (
                ("A", "a.test", "pa", "one@a.test"),
                ("B", "b.test", "pb", "one@b.test"),
            )
        ]
        self.remote_domains = [{"name": "a.test", "enable": True},
                               {"name": "b.test", "enable": False},
                               {"name": "unlinked.test"}]
        self.remote_mailboxes = [
            {"domain": "a.test", "principal_id": "pa", "address": "one@a.test",
             "state": "active", "quota": 1000, "usedQuota": 0},
            {"domain": "b.test", "principal_id": "pb", "address": "one@b.test",
             "state": "suspended", "quota": 2000, "usedQuota": 500},
            {"domain": "unlinked.test", "principal_id": "pu",
             "address": "stray@unlinked.test", "state": "active",
             "quota": 9000, "usedQuota": 6000},
        ]

    def build(self):
        return build_admin_lists(
            accounts=self.accounts, services=self.services,
            domain_links=self.domain_links, mailbox_links=self.mailbox_links,
            remote_domains=self.remote_domains,
            remote_mailboxes=self.remote_mailboxes)

    def test_customer_domain_mailbox_views_keep_a_b_isolated(self):
        clients, domains, mailboxes = self.build()
        _, a_clients = filter_admin_lists(view="clients", clients=clients,
            domains=domains, mailboxes=mailboxes, account_id="A")
        _, a_domains = filter_admin_lists(view="domains", clients=clients,
            domains=domains, mailboxes=mailboxes, account_id="A", service_id="svc-A")
        _, b_mailboxes = filter_admin_lists(view="mailboxes", clients=clients,
            domains=domains, mailboxes=mailboxes, account_id="B")
        self.assertEqual([item["client_name"] for item in a_clients], ["Customer A"])
        self.assertEqual([item["domain"] for item in a_domains], ["a.test"])
        self.assertEqual([item["address"] for item in b_mailboxes], ["one@b.test"])
        self.assertEqual(b_mailboxes[0]["state"], "suspended")
        b_domain = next(item for item in domains if item["domain"] == "b.test")
        self.assertEqual(b_domain["remote_state"], "suspended")

    def test_usage_zero_is_real_but_unlinked_data_never_enters_customer_totals(self):
        clients, domains, mailboxes = self.build()
        customer_a = next(item for item in clients if item["account_id"] == "A")
        mailbox_a = next(item for item in mailboxes if item["address"] == "one@a.test")
        unlinked = next(item for item in mailboxes if item["address"].startswith("stray"))
        self.assertEqual(customer_a["used_bytes"], 0)
        self.assertEqual(mailbox_a["used_bytes"], 0)
        self.assertFalse(unlinked["account_id"])
        self.assertEqual(unlinked["used_bytes"], 6000)
        self.assertEqual(customer_a["mailbox_count"], 1)
        customer_b = next(item for item in clients if item["account_id"] == "B")
        self.assertEqual(customer_b["used_bytes"], 500)
        self.assertEqual(next(item for item in domains if item["domain"] == "unlinked.test")["state"], "unassigned")

    def test_registry_revocation_and_missing_measurements_fail_closed(self):
        self.mailbox_links[0]["registry_state"] = "revoked"
        self.remote_mailboxes[0].pop("usedQuota")
        clients, _domains, mailboxes = self.build()
        row = next(item for item in mailboxes if item["address"] == "one@a.test")
        self.assertEqual(row["association_state"], "unassigned")
        self.assertFalse(row["account_id"])
        self.assertIsNone(row["used_bytes"])
        customer_a = next(item for item in clients if item["account_id"] == "A")
        self.assertEqual(customer_a["mailbox_count"], 0)
        self.assertIsNone(customer_a["used_bytes"])

    def test_contracted_limits_surface_as_alerts_without_changing_them(self):
        self.services[0]["mailbox_limit"] = 0
        self.services[0]["storage_limit"] = 999
        clients, _domains, _mailboxes = self.build()
        customer_a = next(item for item in clients if item["account_id"] == "A")
        self.assertEqual(customer_a["alerts"], ["mailboxes_over_limit", "storage_over_limit"])
        self.assertEqual(self.services[0]["mailbox_limit"], 0)
        self.assertEqual(self.services[0]["storage_limit"], 999)


class MailyCorePreferencesTests(unittest.TestCase):
    def test_server_rendered_language_uses_core_preferences_over_query_and_header(self):
        app = Flask(__name__)
        provider = SimpleNamespace(current=lambda: SimpleNamespace(
            language_preference="pt-PT", language="pt-PT", theme="dark"))
        blueprint = Blueprint("preferences_probe", __name__)
        install_template_filters(blueprint, provider)

        @blueprint.get("/probe")
        def probe():
            from flask import render_template_string
            return render_template_string("{{ maily_text('Português', 'English') }}")

        app.register_blueprint(blueprint)
        response = app.test_client().get("/probe?lang=en",
                                         headers={"Accept-Language": "en"})
        self.assertEqual(response.get_data(as_text=True), "Português")
        self.assertFalse(any(cookie.startswith("47flare_lang=")
                             for cookie in response.headers.getlist("Set-Cookie")))

    def test_admin_templates_keep_shell_preferences_and_compact_mobile_layout(self):
        root = Path(__file__).resolve().parents[1]
        email = (root / "maily/templates/maily/email.html").read_text(encoding="utf-8")
        detail = (root / "maily/templates/maily/email_domain.html").read_text(encoding="utf-8")
        self.assertIn("{% extends 'client_base.html' %}", email)
        self.assertIn("@media(max-width:480px)", email)
        self.assertIn("overflow-x:auto", email)
        self.assertIn("<details><summary>{{ maily_text('Gerir caixa'", detail)
        self.assertIn("overflow-wrap: anywhere", detail)
        self.assertIn("main.shell > * { min-width: 0; max-width: 100%; }", detail)
        self.assertNotIn("name=\"password\"", email)


if __name__ == "__main__":
    unittest.main()
