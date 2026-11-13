"""Write transport tests use only mocks; no real network access."""
import json
import unittest
from unittest.mock import Mock, patch
import requests
import stalwart_write as sw
from flask import Flask


class WriteTransportTests(unittest.TestCase):
    def setUp(self):
        self.session=Mock();self.response=Mock(status_code=200)
        self.response.iter_content.return_value=[json.dumps({'data':42}).encode()]
        self.session.request.return_value=self.response
        self.transport=sw.SimulatedWriteTransport()
        self.adapter=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session,write_transport=self.transport)

    def test_locked_by_default(self):
        with self.assertRaises(sw.EmailProviderError):self.adapter.create_domain('example.test')
        with self.assertRaises(sw.EmailProviderError):self.adapter.set_quota('one@example.test',42,100)
        self.session.request.assert_not_called();self.session.get.assert_not_called()

    def test_jmap_write_envelope_is_current_and_remains_locked(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with self.assertRaises(sw.EmailProviderError):
            adapter.set_object('Domain',create={'new-domain':{'name':'example.test'}})
        self.session.request.assert_not_called()

    def test_jmap_set_uses_opaque_ids_and_rejects_partial_failure(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(adapter,'_jmap',return_value={'created':{'new-domain':{'id':'opaque-uuid'}}}) as call:
            result=adapter.set_object('Domain',create={'new-domain':{'name':'example.test'}})
        self.assertEqual(result['created']['new-domain']['id'],'opaque-uuid')
        call.assert_called_once_with('x:Domain/set',{'create':{'new-domain':{'name':'example.test'}}})
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(adapter,'_jmap',return_value={'notUpdated':{'opaque-uuid':{'type':'invalidProperties'}}}):
            with self.assertRaises(sw.EmailProviderError):
                adapter.set_object('Domain',update={'opaque-uuid':{'enable':False}})

    def test_jmap_account_mutations_wait_for_credential_and_journal_workflow(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),self.assertRaises(sw.EmailProviderError):
            adapter.set_object('Account',create={'new-user':{'@type':'User'}})
        self.session.request.assert_not_called()

    def test_arbitrary_transport_cannot_claim_to_be_simulated(self):
        with self.assertRaises(ValueError):
            sw.StalwartWriteAdapter(write_transport=Mock())
        self.adapter._simulated_write_transport=Mock()
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),self.assertRaises(sw.EmailProviderError):
            self.adapter._write('POST','/api/principal',{'type':'individual'})
        self.session.request.assert_not_called()

    def test_real_transport_stays_locked_even_if_lab_flag_is_set(self):
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session)
        with patch.dict('os.environ',{'FLAREBO_LAB':'1'}),self.assertRaises(sw.EmailProviderError):
            live._write('POST','/api/principal',{'type':'individual'})
        self.session.request.assert_not_called()

    def test_real_transport_rejects_empty_scope_with_both_flags_enabled(self):
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session)
        payload={'type':'individual','name':'one@example.test','emails':['one@example.test'],'roles':['user'],'secrets':[],'quota':100}
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(sw,'TEST_WRITE_SCOPE',{}):
            with self.assertRaises(sw.EmailProviderError): live._write('POST','/api/principal',payload)
        self.session.request.assert_not_called()

    def test_real_patch_remains_blocked_without_atomic_identity_condition(self):
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session)
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(live,'_authorize_real_write'):
            with self.assertRaisesRegex(sw.EmailProviderError,'atómica'):
                live._send_real('PATCH','/api/principal/one%40example.test',[{'action':'addItem','field':'secrets','value':'fixture'}])
        self.session.request.assert_not_called()

    def test_test_mode_cannot_use_real_http_or_auth_transport_even_if_flag_is_flipped(self):
        app=Flask(__name__);app.testing=True
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=requests.Session())
        live.session.request=Mock()
        with app.app_context(),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True):
            with self.assertRaisesRegex(sw.EmailProviderError,'desativado em testes'):
                live._write('POST','/api/principal',{'type':'individual'})
            with self.assertRaisesRegex(sw.EmailProviderError,'desativada em testes'):
                live.verify_mail_auth('one@example.test','fixture-password')
        live.session.request.assert_not_called()

    def test_arbitrary_or_destructive_requests_are_rejected(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True):
            for method,path,payload in [
                ('DELETE','/api/principal/one%40example.test',None),
                ('POST','/api/config',{}),
                ('PATCH','/api/principal/one%40example.test',[{'action':'set','field':'enabledPermissions','value':'all'}]),
            ]:
                with self.subTest(method=method,path=path),self.assertRaises(ValueError):self.adapter._write(method,path,payload)
        self.assertEqual(self.transport.calls,[])

    def test_create_requires_matching_readback_and_preserves_tls(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],[{'id':42,'name':'example.test'}]]):
            self.assertEqual(self.adapter.create_domain('example.test')['state'],'confirmed')
        self.assertEqual(self.transport.calls[-1],('POST','https://192.168.1.200/api/principal',{'type':'domain','name':'example.test'}))

    def test_create_individual_confirms_identity_and_quota(self):
        result=[{'id':42,'name':'one@example.test','type':'individual','emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],result]):
            self.assertEqual(self.adapter.create_individual('one@example.test',100)['state'],'confirmed')
        self.assertEqual(self.transport.calls[-1][2]['secrets'],[])

    def test_create_individual_posts_only_ephemeral_verifier_and_confirms_by_readback(self):
        address='one@example.test';password='temporary-fixture-password'
        result=[{'id':42,'name':address,'type':'individual','emails':[address],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],result]):
            created=self.adapter.create_individual(address,100,password=password)
        posted=self.transport.calls[-1][2]
        self.assertEqual(created,{'id':42,'state':'confirmed','credential_state':'accepted'})
        self.assertEqual(posted['type'],'individual')
        self.assertEqual(posted['name'],address)
        self.assertEqual(posted['emails'],[address])
        self.assertEqual(posted['quota'],100)
        self.assertEqual(len(posted['secrets']),1)
        self.assertTrue(sw._valid_pbkdf2_hash(posted['secrets'][0]))
        self.assertNotEqual(posted['secrets'][0],password)
        self.assertNotIn(password,str(posted))
        self.assertEqual(len(self.transport.calls),1)

    def test_create_with_credential_unexpected_or_ambiguous_readback_is_uncertain(self):
        address='one@example.test';password='temporary-fixture-password'
        mismatched=[{'id':43,'name':address,'type':'individual','emails':[address],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],mismatched]):
            with self.assertRaises(sw.WriteUncertain):self.adapter.create_individual(address,100,password=password)
        self.assertEqual(len(self.transport.calls),1)

    def test_create_with_credential_rejects_missing_type_or_name(self):
        address='one@example.test';password='temporary-fixture-password'
        for result in ([{'id':42,'name':address,'emails':[address],'quota':100}],
                       [{'id':42,'type':'individual','emails':[address],'quota':100}],
                       [{'id':42,'name':'other@example.test','type':'individual','emails':[address],'quota':100}]):
            self.transport.calls.clear()
            with self.subTest(result=result),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],result]):
                with self.assertRaises(sw.WriteUncertain):self.adapter.create_individual(address,100,password=password)
            self.assertEqual(len(self.transport.calls),1)

    def test_real_post_with_secret_stays_blocked_without_network(self):
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session)
        payload={'type':'individual','name':'one@example.test','emails':['one@example.test'],'roles':['user'],
                 'secrets':[sw.hash_password_ephemeral('temporary-fixture-password',iterations=1000)],'quota':100}
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True):
            with self.assertRaises(sw.EmailProviderError):live._send_real('POST','/api/principal',payload)
        self.session.request.assert_not_called()

    def test_existing_account_is_not_recreated(self):
        existing=[{'id':42,'emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',return_value=existing):
            with self.assertRaises(sw.EmailProviderError):self.adapter.create_individual('one@example.test',100)
        self.assertEqual(self.transport.calls,[])

    def test_missing_post_write_confirmation_stays_uncertain_without_retry(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[[],[]]):
            with self.assertRaises(sw.WriteUncertain):self.adapter.create_individual('one@example.test',100)
        self.assertEqual(len(self.transport.calls),1)

    def test_quota_requires_identity_and_readback(self):
        self.transport.body=b'{"data":null}'
        before=[{'id':42,'emails':['one@example.test'],'quota':20}]
        after=[{'id':42,'emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[before,after]):
            self.assertEqual(self.adapter.set_quota('one@example.test',42,100)['state'],'confirmed')
        self.assertEqual(self.transport.calls[-1][2],[{'action':'set','field':'quota','value':100}])

    def test_timeout_or_unexpected_data_is_uncertain_and_sanitized(self):
        self.transport.timeout=True
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',return_value=[]),self.assertRaises(sw.WriteUncertain) as caught:
            self.adapter.create_domain('example.test')
        self.assertNotIn('fixture-sensitive-detail',str(caught.exception))
        self.transport.timeout=False
        self.transport.body=b'{"data":{"secrets":["sensitive"]}}'
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',return_value=[]),self.assertRaises(sw.WriteUncertain):
            self.adapter.create_domain('example.test')

    def test_alias_requires_owner_and_matching_readback(self):
        self.transport.body=b'{"data":null}'
        before=[{'id':42,'emails':['one@example.test']}]
        after=[{'id':42,'emails':['one@example.test','alias@example.test']}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',side_effect=[before,after]):
            self.assertEqual(self.adapter.change_alias('one@example.test',42,'alias@example.test')['state'],'confirmed')
        self.assertEqual(self.transport.calls[-1][2],[{'action':'addItem','field':'emails','value':'alias@example.test'}])

    def test_password_add_is_only_accepted_not_confirmed(self):
        self.transport.body=b'{"data":null}'
        principal=[{'id':42,'emails':['one@example.test']}]
        credential=sw.hash_password_ephemeral('fixture-password',iterations=1000)
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(sw,'TEST_WRITE_AUTHORIZED',True),patch.object(self.adapter,'list_principals',return_value=principal):
            result=self.adapter.add_password_hash('one@example.test',42,credential)
        self.assertEqual(result,{'id':42,'state':'accepted_unverified'})
        self.assertNotIn(credential,str(result))
        self.assertEqual(self.transport.calls[-1][:2],('PATCH','https://192.168.1.200/api/principal/one%40example.test'))
