"""Atlas-native Maily isolation, entitlement and read-only integration tests."""
import unittest
from types import SimpleNamespace

from flask import Flask

from core.contracts import ClientContext
from maily.core_limits import MailyServiceUnavailable
from maily.handlers.email_manager import _mail_service_live_usage, adapter
from maily.errors import EmailProviderError, safe_provider_error_code
from maily.migrations import MIGRATIONS
from maily_core_test_host import MemoryPluginStorage


class _Resources:
    def __init__(self, service_id="svc-a"):
        self.service_id = service_id

    def resolve_service_id(self, _key, *, permission, context=None):
        return self.service_id

    def own_services(self, *, permission=None, context=None):
        return ({"id": self.service_id},) if self.service_id else ()


class _Entitlements:
    def limits_for_service(self, _key, *, permission, context=None):
        return {
            "mailboxes": {"value": 8, "unit": "count"},
            "storage": {"value": 1_000_000, "unit": "bytes"},
        }


class _Inventory:
    def read_only_inventory(self):
        return {
            "domains": [{"id": "domain-a", "name": "a.example"},
                        {"id": "domain-b", "name": "b.example"}],
            "accounts": [{"id": "mail-a", "name": "user@a.example",
                          "domain": "a.example", "quota": 100, "used": 30},
                         {"id": "mail-b", "name": "user@b.example",
                          "domain": "b.example", "quota": 200, "used": 50}],
            "counts": {"domains": 2, "accounts": 2},
            "capabilities": ["urn:stalwart:jmap"],
        }


class MailyCoreM3Tests(unittest.TestCase):
    def setUp(self):
        self.storage = MemoryPluginStorage()
        self.storage.migrate(MIGRATIONS)
        with self.storage.transaction() as db:
            db.executemany("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,created_at) VALUES(?,?,?,?)""",
                [("a.example", "account-a", "svc-a", "now"),
                 ("b.example", "account-b", "svc-b", "now")])
        self.resources = _Resources()
        self.services = SimpleNamespace(
            resource_context=self.resources, entitlements=_Entitlements(),
            plugin_storage=self.storage)
        self.app = Flask(__name__)
        self.app.extensions["maily.core"] = self.services
        self.context = ClientContext("account-a", "account-a", False)

    def test_client_inventory_is_filtered_by_selected_account_and_live_service(self):
        with self.app.app_context():
            _snapshot, view = _mail_service_live_usage(_Inventory(), context=self.context)
        self.assertEqual([item["name"] for item in view["domains"]], ["a.example"])
        self.assertEqual([item["name"] for item in view["accounts"]], ["user@a.example"])

    def test_recreated_service_association_does_not_reactivate_old_domain_link(self):
        self.resources.service_id = "svc-new"
        with self.app.app_context():
            _snapshot, view = _mail_service_live_usage(_Inventory(), context=self.context)
        self.assertEqual(view["domains"], [])
        self.assertEqual(view["accounts"], [])

    def test_revoked_service_stops_client_inventory(self):
        self.resources.service_id = None
        with self.app.app_context(), self.assertRaises(MailyServiceUnavailable):
            _mail_service_live_usage(_Inventory(), context=self.context)

    def test_missing_stalwart_key_keeps_reads_offline(self):
        self.services.configuration = SimpleNamespace(
            get_secret=lambda _key, *_: "", get=lambda _key, default=None: default)
        with self.app.app_context(), self.assertRaisesRegex(EmailProviderError, "Não configurado"):
            adapter()

    def test_provider_errors_map_to_safe_diagnostic_codes(self):
        self.assertEqual(safe_provider_error_code(
            EmailProviderError("Autenticação ou autorização Stalwart recusada")),
            "authentication_or_authorization_denied")
        self.assertEqual(safe_provider_error_code(
            EmailProviderError("Tempo limite ao consultar Stalwart")),
            "stalwart_timeout")
        self.assertEqual(safe_provider_error_code(
            EmailProviderError("sensitive or unknown response")),
            "provider_error_unspecified")

