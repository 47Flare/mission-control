"""Contract tests for the read-only Stalwart 1.x JMAP management adapter."""
import json
import unittest

from maily.adapters.stalwart import StalwartAdapter, API_HOSTNAME
from maily.errors import EmailProviderError


class Response:
    status_code = 200

    def __init__(self, payload, status=200):
        self.payload = payload
        self.status_code = status
        self.closed = False

    def iter_content(self, _size):
        yield json.dumps(self.payload).encode()

    def close(self):
        self.closed = True


class Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.mounts = []

    def mount(self, prefix, adapter):
        self.mounts.append((prefix,adapter))

    def _next(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)

    def get(self, url, **kwargs):
        return self._next('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self._next('POST', url, **kwargs)


def method_response(name, result):
    return {'methodResponses': [[name, result, 'maily']]}


class StalwartJmapTests(unittest.TestCase):
    def adapter(self, responses):
        session = Session(responses)
        return StalwartAdapter('https://mx.47flare.com', 'fixture-key', '', session=session), session

    def test_endpoint_allowlist_canonicalizes_only_approved_https_origins(self):
        for configured, expected in (
            ('https://mx.47flare.com', 'https://mx.47flare.com'),
            ('HTTPS://MX.47FLARE.COM:443/', 'https://mx.47flare.com'),
            ('https://192.168.1.200/', 'https://192.168.1.200'),
        ):
            with self.subTest(configured=configured):
                adapter = StalwartAdapter(configured, 'fixture-key', session=Session([]))
                self.assertEqual(adapter.base_url, expected)

    def test_endpoint_allowlist_rejects_credentials_ports_paths_and_untrusted_hosts(self):
        invalid = (
            'http://mx.47flare.com',
            'https://user:password@mx.47flare.com',
            'https://mx.47flare.com:8443',
            'https://mx.47flare.com:invalid',
            'https://mx.47flare.com/api',
            'https://mx.47flare.com/?target=internal',
            'https://mx.47flare.com/#fragment',
            'https://mx.47flare.com.evil.example',
            'https://127.0.0.1',
            'https://mx.47flare.com.',
        )
        for configured in invalid:
            with self.subTest(configured=configured), self.assertRaises(EmailProviderError):
                StalwartAdapter(configured, 'fixture-key', session=Session([]))

    def test_private_ip_connection_keeps_the_approved_certificate_hostname(self):
        session=Session([])
        StalwartAdapter('https://192.168.1.200','fixture-key',session=session)
        self.assertEqual(session.mounts[0][0],'https://')
        self.assertEqual(session.mounts[0][1].hostname,API_HOSTNAME)

    def test_unconfigured_adapter_is_inert_without_host_ports(self):
        adapter = StalwartAdapter()
        self.assertEqual(adapter.base_url, '')
        self.assertEqual(adapter.api_key, '')
        with self.assertRaisesRegex(EmailProviderError, 'indisponível'):
            adapter.list_principals('domain')

    def test_session_discovery_requires_stalwart_management_capability(self):
        adapter, session = self.adapter([Response({'capabilities': {
            'urn:ietf:params:jmap:core': {}, 'urn:stalwart:jmap': {}
        }})])
        self.assertEqual(adapter.capabilities(), ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap'])
        self.assertEqual(session.calls[0][1], 'https://mx.47flare.com/jmap/session')
        self.assertEqual(session.calls[0][2]['headers']['Authorization'], 'Bearer fixture-key')

    def test_session_diagnostic_separates_global_and_account_capabilities(self):
        adapter, session = self.adapter([Response({
            'apiUrl':'https://mx.47flare.com/jmap/',
            'capabilities': {'urn:ietf:params:jmap:core':{}, 'urn:stalwart:jmap':{}},
            'accounts': {'private-account-id': {'accountCapabilities': {
                'urn:ietf:params:jmap:core':{}, 'urn:stalwart:jmap':{}}}},
        })])
        summary=adapter.diagnose_session()
        self.assertEqual(summary['http_status'],200)
        self.assertTrue(summary['management_global'])
        self.assertTrue(summary['management_in_account_capabilities'])
        self.assertTrue(summary['management_available'])
        self.assertEqual(summary['account_count'],1)
        self.assertEqual(summary['account_capabilities_types'],['object'])
        self.assertEqual(summary['top_level_account_capabilities_type'],'missing')
        self.assertIn('capabilities',summary['root_fields'])
        self.assertTrue(summary['api_url_valid'])
        self.assertTrue(summary['api_url_matches_configured_endpoint'])
        self.assertNotIn('private-account-id',str(summary))
        self.assertNotIn('fixture-key',str(summary))
        self.assertEqual(session.calls[0][1],'https://mx.47flare.com/jmap/session')

    def test_management_only_in_account_capabilities_is_not_misread_as_global(self):
        session=Response({
            'capabilities': {'urn:ietf:params:jmap:core':{}},
            'accounts': {'private-account-id': {'accountCapabilities': {'urn:stalwart:jmap':{}}}},
        })
        adapter, _ = self.adapter([session,session])
        summary=adapter.diagnose_session()
        self.assertFalse(summary['management_global'])
        self.assertTrue(summary['management_in_account_capabilities'])
        self.assertTrue(summary['management_available'])
        self.assertEqual(adapter.capabilities(),['urn:ietf:params:jmap:core','urn:stalwart:jmap'])

    def test_management_capability_in_account_scope_is_accepted_by_session_validator(self):
        session=Response({
            'capabilities': {'urn:ietf:params:jmap:core':{}},
            'accounts': {'private-account-id': {'accountCapabilities': {
                'urn:ietf:params:jmap:core':{},'urn:stalwart:jmap':{}}}},
        })
        adapter, _ = self.adapter([session,session])
        session=adapter.get_session()
        self.assertIn('private-account-id',session['accounts'])
        self.assertIn('urn:stalwart:jmap',adapter.capabilities())

    def test_read_inventory_runs_with_management_capability_advertised_per_account(self):
        session=Response({'capabilities': {'urn:ietf:params:jmap:core':{}},
            'accounts': {'private-account-id': {'accountCapabilities': {'urn:stalwart:jmap':{}}}}})
        query_domain=Response(method_response('x:Domain/query',{'ids':[],'total':0}))
        query_domains_for_accounts=Response(method_response('x:Domain/query',{'ids':[],'total':0}))
        query_accounts=Response(method_response('x:Account/query',{'ids':[],'total':0}))
        adapter, transport=self.adapter([session,query_domain,query_domains_for_accounts,query_accounts])
        inventory=adapter.read_only_inventory()
        self.assertEqual(inventory['counts'],{'domains':0,'accounts':0})
        methods=[call[2]['json']['methodCalls'][0][0] for call in transport.calls if call[0]=='POST']
        self.assertEqual(methods,['x:Domain/query','x:Domain/query','x:Account/query'])

    def test_session_diagnostic_preserves_http_status_without_body(self):
        adapter, _ = self.adapter([Response({'private':'response'},status=403)])
        with self.assertRaises(EmailProviderError) as caught:
            adapter.diagnose_session()
        self.assertEqual(caught.exception.http_status,403)
        self.assertNotIn('private',str(caught.exception))

    def test_inventory_stops_before_queries_when_management_capability_is_missing(self):
        adapter, session = self.adapter([Response({'capabilities': {
            'urn:ietf:params:jmap:core': {}
        }})])
        with self.assertRaisesRegex(EmailProviderError, 'não anunciada'):
            adapter.read_only_inventory()
        self.assertEqual([call[0] for call in session.calls], ['GET'])

    def test_health_uses_http_status_and_does_not_send_bearer_key(self):
        adapter, session = self.adapter([Response({}, status=200)])
        self.assertEqual(adapter.health(), {'ready': True})
        self.assertEqual(session.calls[0][0], 'GET')
        self.assertTrue(session.calls[0][1].endswith('/healthz/ready'))
        self.assertNotIn('Authorization', session.calls[0][2]['headers'])

    def test_health_reports_not_ready_for_503_without_parsing_body(self):
        adapter, _ = self.adapter([Response({'internal': 'detail'}, status=503)])
        self.assertEqual(adapter.health(), {'ready': False})

    def test_account_query_and_get_map_current_fields_without_credentials(self):
        responses = [
            Response(method_response('x:Domain/query', {'ids': ['d1'], 'total': 1})),
            Response(method_response('x:Domain/get', {'list': [{'id': 'd1', 'name': 'example.test'}]})),
            Response(method_response('x:Account/query', {'ids': ['a1', 'g1'], 'total': 2})),
            Response(method_response('x:Account/get', {'list': [
                {'id': 'a1', '@type': 'User', 'name': 'alice', 'emailAddress': 'alice@example.test',
                 'aliases': [{'name': 'a', 'domainId': 'd1', 'enable': True}],
                 'quotas': {'maxDiskQuota': 4096}, 'usedDiskQuota': 1024,
                 'permissions': {'@type': 'Merge', 'disabledPermissions': {
                     'authenticate': True, 'emailReceive': True, 'emailSend': True}}},
                {'id': 'g1', '@type': 'Group', 'emailAddress': 'team@example.test'}
            ]})),
        ]
        adapter, session = self.adapter(responses)
        accounts = adapter.list_principals('individual')
        self.assertEqual(accounts, [{
            'id': 'a1', 'type': 'individual', 'name': 'alice@example.test',
            'emails': ['a@example.test', 'alice@example.test'],
            'quota': 4096, 'usedQuota': 1024, 'suspended': True,
            'suspension_state': 'suspended',
        }])
        account_call = next(call for call in session.calls if call[0] == 'POST' and
                            call[2]['json']['methodCalls'][0][0] == 'x:Account/get')
        self.assertNotIn('credentials', account_call[2]['json']['methodCalls'][0][1]['properties'])
        self.assertTrue(all(call[1].endswith('/jmap/') for call in session.calls))

    def test_account_suspension_uses_stalwart_authenticate_permission(self):
        base = {'id': 'a1', '@type': 'User', 'emailAddress': 'alice@example.test',
                'quotas': {}, 'permissions': {'@type': 'Merge',
                    'enabledPermissions': {}, 'disabledPermissions': {}}}
        suspended = dict(base, permissions={'@type': 'Merge', 'enabledPermissions': {},
            'disabledPermissions': {'authenticate': True}})
        restricted = dict(base, permissions={'@type': 'Merge', 'enabledPermissions': {},
            'disabledPermissions': {'emailReceive': True}})
        active = dict(base, permissions={'@type': 'Replace',
            'enabledPermissions': {'authenticate': True, 'emailReceive': True, 'emailSend': True},
            'disabledPermissions': {}})
        self.assertEqual(StalwartAdapter._account_projection(suspended, {})['suspension_state'], 'suspended')
        self.assertEqual(StalwartAdapter._account_projection(restricted, {})['suspension_state'], 'restricted')
        self.assertEqual(StalwartAdapter._account_projection(base, {})['suspension_state'], 'not_determined')
        self.assertEqual(StalwartAdapter._account_projection(active, {})['suspension_state'], 'active')

    def test_mailing_list_catalogue_filters_domain_without_fetching_recipients(self):
        adapter, session = self.adapter([
            Response(method_response('x:MailingList/query', {'ids': ['l1', 'l2'], 'total': 2})),
            Response(method_response('x:MailingList/get', {'list': [
                {'id': 'l1', 'name': 'news', 'emailAddress': 'news@example.test',
                 'domainId': 'd1', 'description': 'News'},
                {'id': 'l2', 'name': 'alerts', 'emailAddress': 'alerts@other.test',
                 'domainId': 'd2', 'recipients': {'private@example.test': True}},
            ]})),
        ])
        self.assertEqual(adapter.list_mailing_lists('d1'), [{
            'id': 'l1', 'name': 'news', 'emailAddress': 'news@example.test',
            'domainId': 'd1', 'description': 'News',
        }])
        get_call=next(call for call in session.calls
            if call[2]['json']['methodCalls'][0][0]=='x:MailingList/get')
        self.assertNotIn('recipients',get_call[2]['json']['methodCalls'][0][1]['properties'])
        self.assertNotIn('enable',get_call[2]['json']['methodCalls'][0][1]['properties'])

    def test_dkim_query_is_domain_scoped_and_never_requests_or_projects_private_key(self):
        adapter, session = self.adapter([
            Response(method_response('x:DkimSignature/query', {
                'ids': ['sig-1'], 'total': 1,
            })),
            Response(method_response('x:DkimSignature/get', {'list': [{
                'id': 'sig-1', 'domainId': 'domain-1',
                '@type': 'Dkim1Ed25519Sha256', 'selector': 's1',
                'publicKey': 'public-value', 'stage': 'active',
                'privateKey': {'secret': 'never-project'},
            }]})),
        ])
        signatures = adapter.list_dkim_signatures('domain-1')
        self.assertEqual(signatures, [{
            'id': 'sig-1', 'domainId': 'domain-1', 'selector': 's1',
            '@type': 'Dkim1Ed25519Sha256', 'publicKey': 'public-value',
            'stage': 'active',
        }])
        calls = [call[2]['json']['methodCalls'][0][1] for call in session.calls]
        self.assertEqual(calls[0]['filter'], {'domainId': 'domain-1'})
        self.assertNotIn('privateKey', calls[1]['properties'])
        self.assertNotIn('never-project', str(signatures))

    def test_read_query_gate_can_be_closed_independently(self):
        from unittest.mock import patch
        adapter, session = self.adapter([])
        with patch('maily.adapters.stalwart.JMAP_READ_ENABLED', False), \
             self.assertRaisesRegex(EmailProviderError, 'Consultas JMAP desativadas'):
            adapter._jmap('x:Domain/query', {'limit': 1})
        self.assertEqual(session.calls, [])

    def test_mailing_list_members_are_requested_only_for_explicit_admin_view(self):
        adapter, session = self.adapter([
            Response(method_response('x:MailingList/query', {'ids': ['l1'], 'total': 1})),
            Response(method_response('x:MailingList/get', {'list': [
                {'id': 'l1', 'name': 'news', 'emailAddress': 'news@example.test',
                 'domainId': 'd1', 'recipients': {'person@example.test': True}},
            ]})),
        ])
        lists=adapter.list_mailing_lists('d1',include_recipients=True)
        self.assertEqual(lists[0]['recipients'],['person@example.test'])
        get_call=next(call for call in session.calls
            if call[2]['json']['methodCalls'][0][0]=='x:MailingList/get')
        self.assertIn('recipients',get_call[2]['json']['methodCalls'][0][1]['properties'])

    def test_query_paginates_and_rejects_incomplete_page(self):
        adapter, session = self.adapter([
            Response(method_response('x:Domain/query', {'ids': ['1'], 'total': 2})),
            Response(method_response('x:Domain/get', {'list': [{'id': '1', 'name': 'one.test'}]})),
            Response(method_response('x:Domain/query', {'ids': ['2'], 'total': 2})),
            Response(method_response('x:Domain/get', {'list': [{'id': '2', 'name': 'two.test'}]})),
        ])
        self.assertEqual([x['name'] for x in adapter.list_principals('domain')], ['one.test', 'two.test'])
        query_call = next(call for call in session.calls if call[2]['json']['methodCalls'][0][0] == 'x:Domain/query')
        self.assertTrue(query_call[2]['json']['methodCalls'][0][1]['calculateTotal'])

    def test_query_requests_total_before_rejecting_missing_total_response(self):
        adapter, session = self.adapter([Response(method_response('x:Domain/query', {'ids': ['1']}))])
        with self.assertRaisesRegex(EmailProviderError, 'Inventário JMAP Stalwart inválido'):
            adapter.list_principals('domain')
        query = session.calls[0][2]['json']['methodCalls'][0][1]
        self.assertEqual(query['calculateTotal'], True)

        adapter, _ = self.adapter([Response(method_response('x:Domain/query', {'ids': ['1'], 'total': 1})),
                                  Response(method_response('x:Domain/get', {'list': []}))])
        with self.assertRaisesRegex(EmailProviderError, 'incompleta'):
            adapter.list_principals('domain')

    def test_jmap_method_error_is_reported_as_refusal(self):
        adapter, _ = self.adapter([Response({'methodResponses': [['error', {
            'type': 'forbidden', 'description': 'private server detail'
        }, 'maily']]} )])
        with self.assertRaisesRegex(EmailProviderError, 'recusada') as caught:
            adapter._jmap('x:Domain/query', {'position': 0, 'limit': 100})
        self.assertNotIn('private server detail', str(caught.exception))

    def test_dns_returns_server_zone_not_claimed_live_dns_records(self):
        adapter, _ = self.adapter([
            Response(method_response('x:Domain/query', {'ids': ['d1'], 'total': 1})),
            Response(method_response('x:Domain/get', {'list': [
                {'id': 'd1', 'name': 'example.test', 'dnsZoneFile': '$ORIGIN example.test.'}
            ]})),
        ])
        self.assertEqual(adapter.list_dns_records('example.test'), [{
            'type': 'ZONE', 'name': 'example.test', 'content': '$ORIGIN example.test.'
        }])

    def test_dns_zone_payload_is_bounded(self):
        adapter, _ = self.adapter([
            Response(method_response('x:Domain/query', {'ids': ['d1'], 'total': 1})),
            Response(method_response('x:Domain/get', {'list': [
                {'id': 'd1', 'name': 'example.test', 'dnsZoneFile': 'x' * (128 * 1024 + 1)}
            ]})),
        ])
        with self.assertRaisesRegex(EmailProviderError, 'Zona DNS indisponível'):
            adapter.list_dns_records('example.test')

    def test_unauthorized_session_and_all_mutations_fail_closed(self):
        adapter, _ = self.adapter([Response({'capabilities': {'urn:ietf:params:jmap:core': {}}})])
        with self.assertRaisesRegex(EmailProviderError, 'não anunciada'):
            adapter.get_session()
        with self.assertRaisesRegex(EmailProviderError, 'escrita'):
            adapter.execute('create_account', {})

    def test_replace_permission_mode_without_authenticate_is_suspended(self):
        projected = StalwartAdapter._account_projection({
            'id': 'a2', '@type': 'User', 'emailAddress': 'suspended@example.test',
            'quotas': {}, 'permissions': {'@type': 'Replace', 'enabledPermissions': {}}
        }, {})
        self.assertTrue(projected['suspended'])
        self.assertEqual(projected['suspension_state'], 'suspended')

    def test_stalwart_authentication_permission_defines_suspension(self):
        projected = StalwartAdapter._account_projection({
            'id': 'a3', '@type': 'User', 'emailAddress': 'restricted@example.test',
            'quotas': {}, 'permissions': {'@type': 'Merge',
                'disabledPermissions': {'authenticate': True}}
        }, {})
        self.assertTrue(projected['suspended'])
        self.assertEqual(projected['suspension_state'], 'suspended')

    def test_inherited_permissions_are_not_presented_as_confirmed_active(self):
        projected = StalwartAdapter._account_projection({
            'id': 'a4', '@type': 'User', 'emailAddress': 'inherited@example.test',
            'quotas': {}, 'permissions': {'@type': 'Inherit'}
        }, {})
        self.assertFalse(projected['suspended'])
        self.assertEqual(projected['suspension_state'], 'not_determined')

    def test_replace_mode_with_all_required_permissions_is_active(self):
        projected = StalwartAdapter._account_projection({
            'id': 'a5', '@type': 'User', 'emailAddress': 'active@example.test',
            'quotas': {}, 'permissions': {'@type': 'Replace',
                'enabledPermissions': {
                    'authenticate': True, 'emailReceive': True, 'emailSend': True,
                }, 'disabledPermissions': {}}
        }, {})
        self.assertFalse(projected['suspended'])
        self.assertEqual(projected['suspension_state'], 'active')

    def test_inherited_permissions_do_not_assume_account_active(self):
        projected = StalwartAdapter._account_projection({
            'id': 'a6', '@type': 'User', 'emailAddress': 'inherited@example.test',
            'quotas': {}, 'permissions': {'@type': 'Inherit'}
        }, {})
        self.assertEqual(projected['suspension_state'], 'not_determined')


if __name__ == '__main__':
    unittest.main()
