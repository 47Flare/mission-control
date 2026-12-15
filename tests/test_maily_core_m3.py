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
        self.last_admin_registration = None
        self.last_admin_invalidation = None

    def resolve_service_id(self, _key, *, permission, context=None):
        return self.service_id

    def own_services(self, *, permission=None, context=None):
        return ({"id": self.service_id, "service_key": "maily.email",
                 "name": "Email"},) if self.service_id else ()

    def register(self, _account_id, service_id, resource_type, external_ref, metadata):
        self.last_registration = (service_id, resource_type, external_ref, metadata)
        return SimpleNamespace(id="resource-" + external_ref[:8], revision=1)

    def invalidate(self, resource_id, *, expected_revision):
        self.last_invalidation = (resource_id, expected_revision)

    def register_admin(self, account_id, service_id, resource_type, external_ref,
                       metadata, *, permission, context):
        self.last_admin_registration = (account_id, service_id, resource_type,
                                        external_ref, metadata, permission,
                                        context.access_account_id)
        return SimpleNamespace(id="resource-" + external_ref[:8], revision=1)

    def invalidate_admin(self, resource_id, *, expected_revision, permission, context):
        self.last_admin_invalidation = (resource_id, expected_revision, permission,
                                        context.access_account_id)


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
    def read_only_inventory(self):
        return {
            "domains": [{"id": "domain-a", "name": "a.example"}],
            "accounts": [{"id": "mail-a", "name": "user@a.example",
                          "domain": "a.example", "quota": 100, "usedQuota": 30,
                          "emails": ["user@a.example"]}],
        }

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
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,state,created_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ("1" * 32, "a.example", "mail-a", "user@a.example",
                 "account-a", "svc-a", "active", "now"))
        self.resources = _Resources()
        self.audit_events = []
        self.services = SimpleNamespace(
            resource_context=self.resources, entitlements=_Entitlements(),
            plugin_storage=self.storage,
            audit=SimpleNamespace(record=lambda *event: self.audit_events.append(event)))
        self.app = Flask(__name__)
        self.app.extensions["maily.core"] = self.services
        self.context = ClientContext("account-a", "account-a", False)

    def test_client_inventory_is_filtered_by_selected_account_and_live_service(self):
        with self.app.app_context():
            _snapshot, view = _mail_service_live_usage(_Inventory(), context=self.context)
        self.assertEqual([item["name"] for item in view["domains"]], ["a.example"])
        self.assertEqual([item["name"] for item in view["accounts"]], ["user@a.example"])

    def test_client_inventory_excludes_mailboxes_without_explicit_link(self):
        with self.storage.transaction() as db:
            db.execute("UPDATE maily_mailbox_service_links SET state='revoked'")
        with self.app.app_context():
            _snapshot, view = _mail_service_live_usage(_Inventory(), context=self.context)
        self.assertEqual([item["name"] for item in view["domains"]], ["a.example"])
        self.assertEqual(view["accounts"], [])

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
        self.assertEqual(snapshot['accounts'][0]['id'], 'mail-a')
        self.assertEqual(snapshot['accounts'][0]['domain'], 'a.example')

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
        class LabDomainProvider(_DomainProvider):
            def read_only_inventory(self):
                address = "user@a.example"
                return {
                    "domains": [{"id": "domain-a", "name": "a.example"}],
                    "accounts": [{
                        "id": "mail-a", "type": "individual", "name": address,
                        "emails": [address], "quota": 512 * 1024**2,
                        "usedQuota": 0, "suspension_state": "not_determined",
                    }],
                }

        self.services.entitlements = SimpleNamespace(limits_for_service=lambda *_a, **_k: {
            "mailboxes": {"value": 3, "unit": "count"},
            "storage": {"value": 3 * 1024**3, "unit": "bytes"},
        })
        provider = LabDomainProvider()
        with patch.object(email_manager, 'adapter', return_value=provider):
            response = app.test_client().get('/dashboard/email/a.example')
        self.assertEqual(response.status_code, 200)
        self.assertIn('Assinaturas DKIM'.encode(), response.data)
        self.assertIn(b's1', response.data)
        self.assertIn('Diagnóstico DNS público'.encode(), response.data)
        self.assertIn(b'Conta A', response.data)
        self.assertIn("1 / 3 caixas associadas / máximo do pacote".encode(), response.data)
        self.assertIn("512 MiB / 3 GiB quota atribuída / armazenamento contratado".encode(), response.data)
        self.assertIn("2,5 GiB".encode(), response.data)
        self.assertIn("Conta A · associada".encode(), response.data)
        self.assertNotIn("sem associação a cliente".encode(), response.data)
        self.assertIn("Não determinado".encode(), response.data)
        self.assertNotIn(b'privateKey', response.data)
        self.assertIn(b'command-search', response.data)
        self.assertNotIn(b'synthetic-secret', response.data)

        # A pending Core revocation must not consume an active mailbox or
        # storage entitlement, even while its registry record still exists.
        with self.storage.transaction() as db:
            db.execute("UPDATE maily_mailbox_service_links SET state='revoked'")
        with patch.object(email_manager, 'adapter', return_value=provider):
            response = app.test_client().get('/dashboard/email/a.example')
        self.assertIn("0 / 3 caixas associadas / máximo do pacote".encode(), response.data)
        self.assertIn("0 B / 3 GiB quota atribuída / armazenamento contratado".encode(), response.data)
        self.assertIn("disponível: 3 GiB".encode(), response.data)

    def test_superadmin_customer_view_scopes_domains_mailboxes_and_contract_totals(self):
        from unittest.mock import patch
        from maily.handlers import email_manager

        class CustomerResources:
            def own_services(self, *, permission=None, context=None):
                return ({'id': 'svc-a', 'service_key': 'maily.email', 'name': 'Email A'},) \
                    if context.access_account_id == 'account-a' else (
                        ({'id': 'svc-b', 'service_key': 'maily.email', 'name': 'Email B'},)
                        if context.access_account_id == 'account-b' else ())

        class CustomerEntitlements:
            def limits_for_service(self, _key, *, permission, context=None):
                return {'mailboxes': {'value': 3, 'unit': 'count'},
                        'storage': {'value': 3 * 1024**3, 'unit': 'bytes'}}

        self.services.resource_context = CustomerResources()
        self.services.entitlements = CustomerEntitlements()
        self.services.configuration = SimpleNamespace(
            get_secret=lambda _key: 'fixture-only', get=lambda _key, default=None: default)
        self.services.account_context = lambda account_id: ClientContext(
            account_id, account_id, False)
        self.services.account_directory = SimpleNamespace(list_active=lambda: [
            {'id': 'account-a', 'name': 'Cliente A'},
            {'id': 'account-b', 'name': 'Cliente B'},
            {'id': 'account-c', 'name': 'Cliente sem email'},
        ])
        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,created_at,state)
                VALUES(?,?,?,?, 'active')""",
                ('a2.example', 'account-a', 'svc-a', 'now'))
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,state,created_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ('2' * 32, 'a2.example', 'mail-a2', 'second@a2.example',
                 'account-a', 'svc-a', 'active', 'now'))
        self.services.identity = SimpleNamespace(csrf_token=lambda: 'fixture-csrf')
        self.services.authorization = SimpleNamespace(require_superadmin=lambda: None)
        app = Flask(__name__, template_folder='../templates')
        app.testing = True
        app.jinja_env.globals['dashboard_shell_tools'] = []
        app.extensions['maily.core'] = self.services
        read, manage = email_manager.create_plugin_blueprints()
        app.register_blueprint(read)
        app.register_blueprint(manage)

        class CustomerInventory:
            def read_only_inventory(self):
                return {
                    'domains': [{'id': 'domain-a', 'name': 'a.example'},
                                {'id': 'domain-a2', 'name': 'a2.example'},
                                {'id': 'domain-b', 'name': 'b.example'}],
                    'accounts': [
                        {'id': 'mail-a', 'name': 'user@a.example',
                         'emails': ['user@a.example'], 'quota': 512 * 1024**2,
                         'usedQuota': 64 * 1024**2},
                        {'id': 'mail-b', 'name': 'other@b.example',
                         'emails': ['other@b.example'], 'quota': 256 * 1024**2,
                         'usedQuota': 32 * 1024**2},
                        {'id': 'mail-a2', 'name': 'second@a2.example',
                         'emails': ['second@a2.example'], 'quota': 256 * 1024**2,
                         'usedQuota': 32 * 1024**2},
                    ],
                }

        with patch.object(email_manager, 'adapter', return_value=CustomerInventory()):
            client = app.test_client()
            response = client.get('/dashboard/email?account_id=account-a')
            no_service = client.get('/dashboard/email?account_id=account-c')
            wrong_service = client.get(
                '/dashboard/email?account_id=account-a&service_id=svc-b')

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Cliente A', response.data)
        self.assertIn(b'a.example', response.data)
        self.assertIn(b'a2.example', response.data)
        self.assertIn(b'user@a.example', response.data)
        self.assertIn(b'second@a2.example', response.data)
        self.assertNotIn(b'b.example', response.data)
        self.assertNotIn(b'other@b.example', response.data)
        self.assertIn('2 / 3'.encode(), response.data)
        self.assertIn('768 MiB / 3 GiB'.encode(), response.data)
        self.assertIn('96 MiB / 2,3 GiB'.encode(), response.data)
        self.assertIn(b'command-search', response.data)
        self.assertEqual(no_service.status_code, 200)
        self.assertIn('não tem um serviço maily.email ativo'.encode(), no_service.data)
        self.assertEqual(wrong_service.status_code, 404)

    def test_customer_view_never_shows_unlinked_mailboxes_for_assigned_domain(self):
        from unittest.mock import patch
        from maily.handlers import email_manager

        class CustomerResources:
            def own_services(self, *, permission=None, context=None):
                return ({'id': 'svc-a', 'service_key': 'maily.email', 'name': 'Email A'},)

        self.services.resource_context = CustomerResources()
        self.services.entitlements = SimpleNamespace(limits_for_service=lambda *_a, **_k: {
            'mailboxes': {'value': 3, 'unit': 'count'},
            'storage': {'value': 3 * 1024**3, 'unit': 'bytes'},
        })
        self.services.configuration = SimpleNamespace(
            get_secret=lambda _key: 'fixture-only', get=lambda _key, default=None: default)
        self.services.account_context = lambda account_id: ClientContext(
            account_id, account_id, False)
        self.services.account_directory = SimpleNamespace(list_active=lambda: [
            {'id': 'account-a', 'name': 'Cliente A'}])
        self.services.identity = SimpleNamespace(csrf_token=lambda: 'fixture-csrf')
        self.services.authorization = SimpleNamespace(require_superadmin=lambda: None)
        app = Flask(__name__, template_folder='../templates')
        app.testing = True
        app.jinja_env.globals['dashboard_shell_tools'] = []
        app.extensions['maily.core'] = self.services
        read, manage = email_manager.create_plugin_blueprints()
        app.register_blueprint(read)
        app.register_blueprint(manage)

        class CustomerInventory:
            def read_only_inventory(self):
                return {
                    'domains': [{'id': 'domain-a', 'name': 'a.example'}],
                    'accounts': [{'id': 'mail-unlinked', 'name': 'stranger@a.example',
                                  'emails': ['stranger@a.example'], 'quota': 100, 'usedQuota': 1}],
                }

        with patch.object(email_manager, 'adapter', return_value=CustomerInventory()):
            response = app.test_client().get('/dashboard/email?account_id=account-a')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'a.example', response.data)
        self.assertNotIn(b'stranger@a.example', response.data)
        self.assertNotIn('Endereços adicionais'.encode(), response.data)
        self.assertIn(b'1 / 3', response.data)
        self.assertIn('métricas de armazenamento são apresentadas como desconhecidas'.encode(),
                      response.data)

    def test_customer_email_page_shows_only_aliases_of_linked_mailboxes_and_domains(self):
        from unittest.mock import patch
        from maily.handlers import email_manager

        with self.storage.transaction() as db:
            db.execute("""INSERT INTO maily_mailbox_service_links
                (association_id,domain,remote_id,address,account_id,service_id,state,created_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                ('2' * 32, 'b.example', 'mail-b', 'user@b.example',
                 'account-b', 'svc-b', 'active', 'now'))

        selected = {'account': 'account-a'}

        class ScopedResources:
            def resolve_service_id(self, _key, *, permission, context=None):
                return 'svc-' + context.access_account_id[-1]

            def own_services(self, *, permission=None, context=None):
                return ({'id': 'svc-' + context.access_account_id[-1],
                         'service_key': 'maily.email', 'name': 'Email'},)

        self.services.resource_context = ScopedResources()
        self.services.entitlements = SimpleNamespace(limits_for_service=lambda *_a, **_k: {
            'mailboxes': {'value': 5, 'unit': 'count'},
            'storage': {'value': 4 * 1024**3, 'unit': 'bytes'},
        })
        self.services.plugin_storage = self.storage
        self.services.identity = SimpleNamespace(
            current_identity=lambda: SimpleNamespace(
                authenticated=True, role='client'),
            csrf_token=lambda: 'fixture-csrf')
        self.services.client_context = lambda: ClientContext(
            selected['account'], selected['account'], False)
        self.services.authorization = SimpleNamespace(
            require_module=lambda *_a: None,
            require_csrf=lambda: None,
            has_current_permission=lambda *_a: False)
        app = Flask(__name__, template_folder='../templates')
        app.testing = True
        app.jinja_env.globals['dashboard_shell_tools'] = []
        app.extensions['maily.core'] = self.services
        read, manage = email_manager.create_plugin_blueprints()
        app.register_blueprint(read)
        app.register_blueprint(manage)

        class CustomerInventory:
            def read_only_inventory(self):
                return {
                    'domains': [{'id': 'domain-a', 'name': 'a.example'},
                                {'id': 'domain-b', 'name': 'b.example'}],
                    'accounts': [
                        {'id': 'mail-a', 'name': 'user@a.example',
                         'domain': 'a.example',
                         'emails': ['user@a.example', 'alias@a.example',
                                    'cross-scope@b.example', 'bad <script>@a.example'],
                         'quota': 1024, 'usedQuota': 100},
                        {'id': 'mail-b', 'name': 'user@b.example',
                         'domain': 'b.example',
                         'emails': ['user@b.example', 'b-alias@b.example',
                                    'cross-scope@a.example'],
                         'quota': 1024, 'usedQuota': 100},
                    ],
                }

        with (patch.object(email_manager, 'adapter', return_value=CustomerInventory()),
              patch.object(email_manager, 'safe_dkim_snapshot', return_value=([], 'available')),
              patch.object(email_manager, 'safe_dns_diagnostics', return_value=([], 'available'))):
            client = app.test_client()
            account_a = client.get('/dashboard/client/email',
                                   headers={'Accept-Language': 'pt-PT'})
            account_a_en = client.get('/dashboard/client/email',
                                      headers={'Accept-Language': 'en'})
            selected['account'] = 'account-b'
            account_b = client.get('/dashboard/client/email')

        class NoAliasInventory:
            def read_only_inventory(self):
                return {'domains': [{'id': 'domain-a', 'name': 'a.example'}],
                        'accounts': [{'id': 'mail-a', 'name': 'user@a.example',
                                      'domain': 'a.example',
                                      'emails': ['user@a.example'],
                                      'quota': 1024, 'usedQuota': 100}]}

        selected['account'] = 'account-a'
        with (patch.object(email_manager, 'adapter', return_value=NoAliasInventory()),
              patch.object(email_manager, 'safe_dkim_snapshot', return_value=([], 'available')),
              patch.object(email_manager, 'safe_dns_diagnostics', return_value=([], 'available'))):
            account_a_empty = client.get('/dashboard/client/email',
                                         headers={'Accept-Language': 'pt-PT'})
            account_a_empty_en = client.get('/dashboard/client/email',
                                            headers={'Accept-Language': 'en'})

        self.assertEqual(account_a.status_code, 200)
        self.assertIn('Endereços adicionais'.encode(), account_a.data)
        self.assertIn(b'alias@a.example', account_a.data)
        self.assertNotIn(b'cross-scope@b.example', account_a.data)
        self.assertNotIn(b'bad &lt;script&gt;@a.example', account_a.data)
        self.assertNotIn(b'b-alias@b.example', account_a.data)
        self.assertIn(b'Additional addresses', account_a_en.data)
        self.assertEqual(account_b.status_code, 200)
        self.assertIn(b'b-alias@b.example', account_b.data)
        self.assertNotIn(b'alias@a.example', account_b.data)
        self.assertNotIn(b'cross-scope@a.example', account_b.data)
        self.assertIn('Não há endereços adicionais associados a esta caixa.'.encode(),
                      account_a_empty.data)
        self.assertIn(b'No additional addresses are associated with this mailbox.',
                      account_a_empty_en.data)

        from maily.adapters import stalwart_write
        from unittest.mock import Mock
        with patch.object(stalwart_write, 'OPERATIONAL_WRITES_ENABLED', False), \
             patch.object(stalwart_write, 'JMAP_WRITE_ENABLED', False), \
             patch.object(stalwart_write, 'JMAP_UPDATE_ENABLED', False), \
             patch.object(email_manager, '_write_adapter', return_value=Mock()) as writer:
            locked = client.post(
                '/dashboard/client/email/accounts/user@a.example/aliases',
                data={'csrf': 'fixture-csrf', 'action': 'add',
                      'alias': 'new@a.example', 'idempotency_key': 'ab' * 16})
        self.assertEqual(locked.status_code, 503)
        writer.assert_not_called()

    def test_client_alias_projection_is_bounded_and_rejects_unscoped_or_invalid_addresses(self):
        from maily.handlers.email_manager import _client_mailbox_aliases

        emails = ['mail@a.example', 'other@b.example', 'bad <script>@a.example']
        emails.extend(f'alias-{index:03d}@a.example' for index in range(101))
        aliases, truncated = _client_mailbox_aliases(
            {'name': 'mail@a.example', 'emails': emails}, {'a.example'})

        self.assertEqual(len(aliases), 100)
        self.assertTrue(truncated)
        self.assertEqual(aliases, tuple(sorted(aliases)))
        self.assertNotIn('mail@a.example', aliases)
        self.assertNotIn('other@b.example', aliases)
        self.assertFalse(any('<' in address or '>' in address for address in aliases))

    def _association_app(self, storage, resources, entitlements=None):
        from maily.handlers import email_manager
        services = SimpleNamespace(
            resource_context=resources, entitlements=entitlements or _Entitlements(),
            plugin_storage=storage,
            audit=SimpleNamespace(record=lambda *_event: None),
            account_context=lambda account_id: ClientContext(account_id, account_id, False),
            identity=SimpleNamespace(admin_subject=lambda: 'admin-fixture'),
            authorization=SimpleNamespace(require_superadmin=lambda: None,
                                           require_csrf=lambda: None),
        )
        app = Flask(__name__)
        app.testing = True
        app.extensions['maily.core'] = services
        read, manage = email_manager.create_plugin_blueprints()
        app.register_blueprint(read)
        app.register_blueprint(manage)
        return app, email_manager

    def test_domain_association_is_explicit_revocable_and_immutable(self):
        from unittest.mock import patch
        storage = MemoryPluginStorage()
        storage.migrate(MIGRATIONS)
        resources = _Resources()
        app, handlers = self._association_app(storage, resources)
        fields = {'domain': 'a.example', 'account_id': 'account-a',
                  'service_id': 'svc-a'}
        with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
            response = app.test_client().post('/dashboard/email/associations', data=fields)
        self.assertEqual(response.status_code, 303)
        with storage.transaction() as db:
            first = dict(db.execute(
                'SELECT * FROM maily_domain_service_links WHERE domain=?',
                ('a.example',)).fetchone())
        self.assertEqual(first['state'], 'active')
        self.assertEqual(resources.last_admin_registration[2], 'maily.domain')
        self.assertEqual(resources.last_admin_registration[5], 'email:manage')

        resources.service_id = 'svc-next'
        fields['service_id'] = 'svc-next'
        with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
            conflict = app.test_client().post('/dashboard/email/associations', data=fields)
        self.assertEqual(conflict.status_code, 409)

        with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
            revoked = app.test_client().post(
                '/dashboard/email/associations/revoke', data={'domain': 'a.example'})
        self.assertEqual(revoked.status_code, 303)
        with storage.transaction() as db:
            prior = db.execute(
                'SELECT state FROM maily_domain_service_links WHERE domain=?',
                ('a.example',)).fetchone()
            audit = db.execute(
                "SELECT COUNT(*) FROM maily_association_audit WHERE action='revoke'"
            ).fetchone()[0]
        self.assertEqual(prior['state'], 'revoked')
        self.assertEqual(audit, 1)
        self.assertEqual(resources.last_admin_invalidation[1], 1)

        with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
            replacement = app.test_client().post(
                '/dashboard/email/associations', data=fields)
        self.assertEqual(replacement.status_code, 303)
        with storage.transaction() as db:
            current = db.execute(
                'SELECT association_id FROM maily_domain_service_links WHERE domain=?',
                ('a.example',)).fetchone()[0]
        self.assertNotEqual(first['association_id'], current)

    def test_mailbox_association_and_revocation_never_mutate_stalwart(self):
        from unittest.mock import patch
        storage = MemoryPluginStorage()
        storage.migrate(MIGRATIONS)
        with storage.transaction() as db:
            db.execute("""INSERT INTO maily_domain_service_links
                (domain,account_id,service_id,created_at,association_id,state)
                VALUES(?,?,?,?,?,'active')""",
                ('a.example', 'account-a', 'svc-a', 'now', 'a' * 32))
        resources = _Resources()
        app, handlers = self._association_app(storage, resources)
        with patch.object(handlers, 'adapter', return_value=_DomainProvider()) as adapter_mock:
            response = app.test_client().post('/dashboard/email/associations/mailbox', data={
                'domain': 'a.example', 'remote_id': 'mail-a',
                'address': 'user@a.example'})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(resources.last_admin_registration[2], 'maily.mailbox')
        self.assertEqual(resources.last_admin_registration[3], 'mail-a')
        self.assertTrue(adapter_mock.return_value.read_only_inventory())
        with storage.transaction() as db:
            link = dict(db.execute(
                'SELECT * FROM maily_mailbox_service_links').fetchone())
        self.assertEqual(link['state'], 'active')

        with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
            response = app.test_client().post(
                '/dashboard/email/associations/mailbox/revoke',
                data={'association_id': link['association_id']})
        self.assertEqual(response.status_code, 303)
        with storage.transaction() as db:
            state = db.execute(
                'SELECT state FROM maily_mailbox_service_links WHERE association_id=?',
                (link['association_id'],)).fetchone()[0]
        self.assertEqual(state, 'revoked')
        self.assertEqual(resources.last_admin_invalidation[1], 1)

    def test_mailbox_association_respects_contractual_mailbox_and_storage_limits(self):
        from unittest.mock import patch

        class TightEntitlements:
            def __init__(self, mailbox_limit, storage_limit):
                self.mailbox_limit = mailbox_limit
                self.storage_limit = storage_limit

            def limits_for_service(self, _key, *, permission, context=None):
                return {
                    'mailboxes': {'value': self.mailbox_limit, 'unit': 'count'},
                    'storage': {'value': self.storage_limit, 'unit': 'bytes'},
                }

        for mailbox_limit, storage_limit in ((0, 1000), (2, 99)):
            with self.subTest(mailbox_limit=mailbox_limit, storage_limit=storage_limit):
                storage = MemoryPluginStorage()
                storage.migrate(MIGRATIONS)
                with storage.transaction() as db:
                    db.execute("""INSERT INTO maily_domain_service_links
                        (domain,account_id,service_id,created_at,association_id,state)
                        VALUES(?,?,?,?,?,'active')""",
                        ('a.example', 'account-a', 'svc-a', 'now', 'a' * 32))
                resources = _Resources()
                app, handlers = self._association_app(
                    storage, resources,
                    TightEntitlements(mailbox_limit, storage_limit))
                with patch.object(handlers, 'adapter', return_value=_DomainProvider()):
                    response = app.test_client().post(
                        '/dashboard/email/associations/mailbox', data={
                            'domain': 'a.example', 'remote_id': 'mail-a',
                            'address': 'user@a.example'})
                self.assertEqual(response.status_code, 503)
                self.assertFalse(hasattr(resources, 'last_registration'))
                with storage.transaction() as db:
                    self.assertEqual(db.execute(
                        'SELECT COUNT(*) FROM maily_mailbox_service_links'
                    ).fetchone()[0], 0)

