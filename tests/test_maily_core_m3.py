"""Atlas-native Maily isolation, entitlement and read-only integration tests."""
import unittest
from types import SimpleNamespace

from flask import Flask

from core.contracts import ClientContext
from maily.core_limits import MailyServiceUnavailable
from maily.handlers.email_manager import _mail_service_live_usage, adapter, inventory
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


class _DomainProvider:
    def list_principals(self, kind):
        if kind == 'domain':
            return [{'id': 'domain-a', 'name': 'a.example'}]
        return [{'id': 'mail-a', 'name': 'user@a.example',
                 'emails': ['user@a.example'], 'quota': 100, 'usedQuota': 30}]

    def list_dns_records(self, _domain):
        return [{'type': 'ZONE', 'name': 'a.example', 'content':
                 '$ORIGIN a.example.\n@ IN MX 10 mx.a.example.\n'}]

    def list_dkim_signatures(self, domain_id):
        self.last_dkim_domain = domain_id
        return [{'id': 'sig-a', 'domainId': domain_id, 'selector': 's1',
                 '@type': 'Dkim1Ed25519Sha256', 'publicKey': 'public-only',
                 'stage': 'active'}]

    def list_mailing_lists(self, _domain_id):
        return []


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

    def test_inventory_uses_capability_checked_read_only_snapshot(self):
        class Provider:
            def read_only_inventory(self):
                return {
                    'domains': [{'id': 'domain-a', 'name': 'a.example'}],
                    'accounts': [{'id': 'mail-a', 'name': 'user@a.example',
                                  'emails': ['user@a.example'], 'quota': 100,
                                  'usedQuota': 30}],
                }
            def list_principals(self, _kind):
                raise AssertionError('inventory bypassed the capability-checked adapter')

        snapshot = inventory(Provider())
        self.assertEqual([row['name'] for row in snapshot['domains']], ['a.example'])
        self.assertEqual(snapshot['accounts_by_domain']['a.example'][0]['quota'], 100)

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

    def test_core_admin_domain_renders_native_detail_and_safe_dkim(self):
        from maily.handlers import email_manager
        from unittest.mock import patch

        class ActiveResources(_Resources):
            def own_services(self, *, permission=None, context=None):
                return ({'id': 'svc-a', 'service_key': 'maily.email',
                         'name': 'Email'},)

        self.services.resource_context = ActiveResources()
        self.services.configuration = SimpleNamespace(get_secret=lambda _key: 'synthetic-secret')
        self.services.account_context = lambda account_id: ClientContext(
            account_id, account_id, False)
        self.services.account_directory = SimpleNamespace(list_active=lambda: [
            {'id': 'account-a', 'name': 'Conta A'}])
        self.services.identity = SimpleNamespace(csrf_token=lambda: 'fixture-csrf')
        self.services.authorization = SimpleNamespace(require_superadmin=lambda: None)
        app = Flask(__name__, template_folder='../templates')
        app.testing = True
        app.jinja_env.globals['dashboard_shell_tools'] = []
        app.extensions['maily.core'] = self.services
        read, manage = email_manager.create_plugin_blueprints()
        app.register_blueprint(read)
        app.register_blueprint(manage)
        provider = _DomainProvider()
        with patch.object(email_manager, 'adapter', return_value=provider):
            response = app.test_client().get('/dashboard/email/a.example')
        self.assertEqual(response.status_code, 200)
        self.assertIn('Assinaturas DKIM'.encode(), response.data)
        self.assertIn(b's1', response.data)
        self.assertIn('Diagnóstico DNS público'.encode(), response.data)
        self.assertIn(b'Conta A', response.data)
        self.assertNotIn(b'privateKey', response.data)
        self.assertIn(b'command-search', response.data)
        self.assertNotIn(b'synthetic-secret', response.data)

