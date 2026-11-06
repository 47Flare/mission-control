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
        self.adapter=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session)

    def test_locked_by_default(self):
        with self.assertRaises(sw.EmailProviderError):self.adapter.create_domain('example.test')
        with self.assertRaises(sw.EmailProviderError):self.adapter.set_quota('one@example.test',42,100)
        self.session.request.assert_not_called();self.session.get.assert_not_called()

    def test_test_mode_cannot_use_real_http_or_auth_transport_even_if_flag_is_flipped(self):
        app=Flask(__name__);app.testing=True
        live=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=requests.Session())
        live.session.request=Mock()
        with app.app_context(),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True):
            with self.assertRaisesRegex(sw.EmailProviderError,'desativado em testes'):
                live._write('POST','/api/principal',{'type':'individual'})
            with self.assertRaisesRegex(sw.EmailProviderError,'desativada em testes'):
                live.verify_mail_auth('one@example.test','fixture-password')
        live.session.request.assert_not_called()

    def test_arbitrary_or_destructive_requests_are_rejected(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True):
            for method,path,payload in [
                ('DELETE','/api/principal/one%40example.test',None),
                ('POST','/api/config',{}),
                ('PATCH','/api/principal/one%40example.test',[{'action':'set','field':'enabledPermissions','value':'all'}]),
            ]:
                with self.subTest(method=method,path=path),self.assertRaises(ValueError):self.adapter._write(method,path,payload)
        self.session.request.assert_not_called()

    def test_create_requires_matching_readback_and_preserves_tls(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',side_effect=[[],[{'id':42,'name':'example.test'}]]):
            self.assertEqual(self.adapter.create_domain('example.test')['state'],'confirmed')
        args=self.session.request.call_args
        self.assertEqual(args.args,('POST','https://192.168.1.200/api/principal'))
        self.assertTrue(args.kwargs['verify']);self.assertFalse(args.kwargs['allow_redirects'])
        self.assertEqual(args.kwargs['json'],{'type':'domain','name':'example.test'})

    def test_create_individual_confirms_identity_and_quota(self):
        result=[{'id':42,'emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',side_effect=[[],result]):
            self.assertEqual(self.adapter.create_individual('one@example.test',100)['state'],'confirmed')
        self.assertEqual(self.session.request.call_args.kwargs['json']['secrets'],[])

    def test_existing_account_is_not_recreated(self):
        existing=[{'id':42,'emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',return_value=existing):
            with self.assertRaises(sw.EmailProviderError):self.adapter.create_individual('one@example.test',100)
        self.session.request.assert_not_called()

    def test_missing_post_write_confirmation_stays_uncertain_without_retry(self):
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',side_effect=[[],[]]):
            with self.assertRaises(sw.WriteUncertain):self.adapter.create_individual('one@example.test',100)
        self.assertEqual(self.session.request.call_count,1)

    def test_quota_requires_identity_and_readback(self):
        self.response.iter_content.return_value=[b'{"data":null}']
        before=[{'id':42,'emails':['one@example.test'],'quota':20}]
        after=[{'id':42,'emails':['one@example.test'],'quota':100}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',side_effect=[before,after]):
            self.assertEqual(self.adapter.set_quota('one@example.test',42,100)['state'],'confirmed')
        self.assertEqual(self.session.request.call_args.kwargs['json'],[{'action':'set','field':'quota','value':100}])

    def test_timeout_or_unexpected_data_is_uncertain_and_sanitized(self):
        self.session.request.side_effect=requests.Timeout('fixture-sensitive-detail')
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',return_value=[]),self.assertRaises(sw.WriteUncertain) as caught:
            self.adapter.create_domain('example.test')
        self.assertNotIn('fixture-sensitive-detail',str(caught.exception))
        self.session.request.side_effect=None
        self.response.iter_content.return_value=[b'{"data":{"secrets":["sensitive"]}}']
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',return_value=[]),self.assertRaises(sw.WriteUncertain):
            self.adapter.create_domain('example.test')

    def test_alias_requires_owner_and_matching_readback(self):
        self.response.iter_content.return_value=[b'{"data":null}']
        before=[{'id':42,'emails':['one@example.test']}]
        after=[{'id':42,'emails':['one@example.test','alias@example.test']}]
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',side_effect=[before,after]):
            self.assertEqual(self.adapter.change_alias('one@example.test',42,'alias@example.test')['state'],'confirmed')
        self.assertEqual(self.session.request.call_args.kwargs['json'],[{'action':'addItem','field':'emails','value':'alias@example.test'}])

    def test_password_add_is_only_accepted_not_confirmed(self):
        self.response.iter_content.return_value=[b'{"data":null}']
        principal=[{'id':42,'emails':['one@example.test']}]
        credential=sw.hash_password_ephemeral('fixture-password',iterations=1000)
        with patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(self.adapter,'list_principals',return_value=principal):
            result=self.adapter.add_password_hash('one@example.test',42,credential)
        self.assertEqual(result,{'id':42,'state':'accepted_unverified'})
        self.assertNotIn(credential,str(result))
        self.assertEqual(self.session.request.call_args.args[:2],('PATCH','https://192.168.1.200/api/principal/42'))
