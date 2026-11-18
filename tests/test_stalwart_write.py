"""Write transport tests use only mocks; no real network access."""
import json
import unittest
from unittest.mock import Mock, patch
import requests
import stalwart_write as sw
from flask import Flask


class WriteTransportTests(unittest.TestCase):
    def setUp(self):
        self.action_gates=patch.multiple(sw,JMAP_CREATE_ENABLED=True,
            JMAP_UPDATE_ENABLED=True,JMAP_DELETE_ENABLED=True)
        self.action_gates.start();self.addCleanup(self.action_gates.stop)
        self.session=Mock();self.response=Mock(status_code=200)
        self.response.iter_content.return_value=[json.dumps({'data':42}).encode()]
        self.session.request.return_value=self.response
        self.transport=sw.SimulatedWriteTransport()
        self.adapter=sw.StalwartWriteAdapter('https://192.168.1.200','fixture-token','fixture-id',session=self.session,write_transport=self.transport)

    def test_locked_by_default(self):
        with self.assertRaises(sw.EmailProviderError):self.adapter.create_domain('example.test')
        with self.assertRaises(sw.EmailProviderError):self.adapter.set_quota('one@example.test',42,100)
        self.session.request.assert_not_called();self.session.get.assert_not_called()

    def test_domain_preflight_counts_mailbox_alias_and_list_references_without_values(self):
        domain = 'meireles.47flare.com'
        self.adapter._query_objects = Mock(side_effect=[
            [{'id': 'other-domain', 'name': 'example.test', 'aliases': []}],
            [{'@type': 'User', 'emailAddress': 'box@example.test',
              'domainId': 'other-domain',
              'aliases': ['alias@meireles.47flare.com']}],
            [{'emailAddress': 'list@example.test', 'domainId': 'other-domain',
              'aliases': ['alias@meireles.47flare.com']}],
        ])
        result = self.adapter.preflight_domain_resources(domain)
        self.assertEqual(result, {
            'domain_principals': 0, 'primary_mailboxes': 0,
            'mailbox_addresses': 1, 'mailbox_aliases': 1,
            'mailing_list_references': 1, 'domain_alias_references': 0,
            'complete': True,
        })
        self.assertNotIn('box@example.test', str(result))
        self.assertNotIn(domain, str(result))

    def test_jmap_write_envelope_is_current_and_remains_locked(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with self.assertRaises(sw.EmailProviderError):
            adapter.set_object('Domain',create={'new-domain':{'name':'example.test'}})
        self.session.request.assert_not_called()

    def test_domain_preflight_marks_unrecognized_account_aliases_inconclusive(self):
        self.adapter._query_objects = Mock(side_effect=[
            [],
            [{'@type': 'User', 'emailAddress': 'box@example.test',
              'domainId': 'other-domain', 'aliases': ['not-an-address']}],
            [],
        ])
        result = self.adapter.preflight_domain_resources('meireles.47flare.com')
        self.assertFalse(result['complete'])

    def test_scoped_jmap_mutations_bind_mailbox_and_alias_to_exact_domain(self):
        adapter = sw.JmapWriteAdapter('https://192.168.1.200', 'fixture-token',
                                      session=self.session)
        with patch.object(adapter, '_query_objects', return_value=[
                {'id': 'lab-domain-id', 'name': 'meireles.47flare.com'}]):
            account = {'@type': 'User', 'name': 'maily-test',
                       'domainId': 'lab-domain-id', 'roles': {'@type': 'User'},
                       'permissions': {'@type': 'Inherit'},
                       'quotas': {'maxDiskQuota': 100}, 'aliases': {},
                       'credentials': {}}
            self.assertTrue(adapter._scoped_payload_matches(
                'mailbox.create', 'Account', 'meireles.47flare.com',
                create={'create-1': account}))
            account['domainId'] = 'customer-domain-id'
            self.assertFalse(adapter._scoped_payload_matches(
                'mailbox.create', 'Account', 'meireles.47flare.com',
                create={'create-1': account}))
            self.assertTrue(adapter._scoped_payload_matches(
                'alias.create', 'Account', 'meireles.47flare.com',
                update={'account-id': {'aliases/0': {
                    'name': 'maily-test-alias', 'domainId': 'lab-domain-id'}}}))
            self.assertFalse(adapter._scoped_payload_matches(
                'alias.create', 'Account', 'meireles.47flare.com',
                update={'account-id': {'aliases/0': {
                    'name': 'customer-alias', 'domainId': 'customer-domain-id'}}}))
            with patch.object(adapter, '_account_raw', return_value={
                    'aliases': {'0': {'name': 'old-alias',
                                      'domainId': 'customer-domain-id'}}}):
                self.assertFalse(adapter._scoped_payload_matches(
                    'alias.delete', 'Account', 'meireles.47flare.com',
                    update={'account-id': {'aliases/0': None}}))

    def test_jmap_master_flag_does_not_enable_create_update_or_delete(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        cases=(
            {'create':{'new-domain':{'name':'example.test'}}},
            {'update':{'domain-opaque-7':{'enable':False}}},
            {'destroy':['domain-opaque-7']},
        )
        for arguments in cases:
            with self.subTest(operation=next(iter(arguments))), \
                 patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
                 patch.object(sw,'JMAP_CREATE_ENABLED',False), \
                 patch.object(sw,'JMAP_UPDATE_ENABLED',False), \
                 patch.object(sw,'JMAP_DELETE_ENABLED',False), \
                 self.assertRaises(sw.EmailProviderError):
                adapter.set_object('Domain',**arguments)
        self.session.post.assert_not_called()

    def test_jmap_action_gates_are_independent(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        checks=(
            ('create',{'create':{'new-domain':{'name':'example.test'}}},'JMAP_CREATE_ENABLED'),
            ('update',{'update':{'domain-opaque-7':{'enable':False}}},'JMAP_UPDATE_ENABLED'),
            ('delete',{'destroy':['domain-opaque-7']},'JMAP_DELETE_ENABLED'),
        )
        for _name,arguments,gate in checks:
            with self.subTest(gate=gate), patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
                 patch.object(sw,'JMAP_CREATE_ENABLED',False), \
                 patch.object(sw,'JMAP_UPDATE_ENABLED',False), \
                 patch.object(sw,'JMAP_DELETE_ENABLED',False), patch.object(sw,gate,True), \
                 patch.object(adapter,'_jmap',return_value={'created':{'new-domain':{'id':'x'}}}):
                adapter.set_object('Domain',**arguments)

    def test_jmap_set_uses_http_jmap_envelope_and_standard_destroyed_array(self):
        response=Mock(status_code=200)
        response.iter_content.return_value=[json.dumps({'methodResponses':[
            ['x:Domain/set',{'destroyed':['domain-opaque-7']},'maily']]}).encode()]
        session=Mock();session.post.return_value=response
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True):
            result=adapter.set_object('Domain',destroy=['domain-opaque-7'])
        self.assertEqual(result,{'destroyed':['domain-opaque-7']})
        args=session.post.call_args
        self.assertEqual(args.args[0],'https://192.168.1.200/jmap/')
        self.assertEqual(args.kwargs['json'],{'using':['urn:ietf:params:jmap:core','urn:stalwart:jmap'],
            'methodCalls':[['x:Domain/set',{'destroy':['domain-opaque-7']},'maily']]})
        self.assertEqual(args.kwargs['headers']['Authorization'],'Bearer fixture-token')

    def test_jmap_set_uses_opaque_ids_and_rejects_partial_failure(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'_jmap',return_value={'created':{'new-domain':{'id':'opaque-uuid'}}}) as call:
            result=adapter.set_object('Domain',create={'new-domain':{'name':'example.test'}})
        self.assertEqual(result['created']['new-domain']['id'],'opaque-uuid')
        call.assert_called_once_with('x:Domain/set',{'create':{'new-domain':{'name':'example.test'}}})
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'_jmap',return_value={'notUpdated':{'opaque-uuid':{'type':'invalidProperties'}}}):
            with self.assertRaises(sw.EmailProviderError):
                adapter.set_object('Domain',update={'opaque-uuid':{'enable':False}})

    def test_jmap_account_mutations_wait_for_credential_and_journal_workflow(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),self.assertRaises(sw.EmailProviderError):
            adapter.set_object('Account',create={'new-user':{'@type':'User'}})
        self.session.request.assert_not_called()

    def test_jmap_domain_create_uses_creation_id_and_confirms_opaque_id(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        creation={'created':{}}
        def set_object(kind,create=None,update=None,destroy=None,**kwargs):
            creation['id']=next(iter(create))
            return {'created':{creation['id']:{'id':'domain-opaque-7'}}}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'list_principals',side_effect=[[],[{'id':'domain-opaque-7','name':'example.test'}]]),patch.object(adapter,'set_object',side_effect=set_object):
            result=adapter.create_domain('example.test')
        self.assertEqual(result,{'id':'domain-opaque-7','name':'example.test','state':'confirmed'})
        self.assertTrue(creation['id'].startswith('maily-'))

    def test_jmap_domain_enable_waits_for_exact_readback(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        before={'id':'domain-opaque-7','name':'example.test','enable':False}
        after={**before,'enable':True}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'set_object',return_value={'updated':{'domain-opaque-7':{}}}) as call, \
             patch.object(adapter,'list_principals',return_value=[after]):
            result=adapter.update_domain('domain-opaque-7',True)
        self.assertEqual(result,{'id':'domain-opaque-7','state':'confirmed'})
        call.assert_called_once_with('Domain',update={'domain-opaque-7':{'enable':True}})

    def test_jmap_domain_delete_requires_exact_empty_identity(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'_query_objects',return_value=[{'id':'domain-opaque-7','name':'example.test','aliases':{}}]), \
             patch.object(adapter,'list_principals',return_value=[]), \
             patch.object(adapter,'list_mailing_lists',return_value=[]), \
             patch.object(adapter,'set_object',return_value={'destroyed':['domain-opaque-7']}) as call:
            result=adapter.delete_domain('example.test','domain-opaque-7','example.test')
        self.assertEqual(result,{'id':'domain-opaque-7','state':'confirmed'})
        call.assert_called_once_with('Domain',destroy=['domain-opaque-7'])

    def test_jmap_domain_delete_blocks_account_dependency_before_write(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        account={'id':'account-opaque-9','emails':['user@example.test']}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'_query_objects',return_value=[{'id':'domain-opaque-7','name':'example.test','aliases':{}}]), \
             patch.object(adapter,'list_principals',return_value=[account]), \
             patch.object(adapter,'list_mailing_lists',return_value=[]), \
             patch.object(adapter,'set_object') as call:
            with self.assertRaisesRegex(sw.EmailProviderError,'dependentes'):
                adapter.delete_domain('example.test','domain-opaque-7','example.test')
        call.assert_not_called()

    def test_mailing_list_create_uses_free_jmap_object_and_confirms_recipients(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        created={}
        def set_object(kind,create=None,**kwargs):
            created.update(next(iter(create.values())))
            return {'created':{next(iter(create)):{'id':'list-opaque-2'}}}
        observed={'id':'list-opaque-2','name':'news','emailAddress':'news@example.test',
                  'domainId':'domain-opaque-7','description':'News',
                  'recipients':['one@example.test','two@example.test']}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'_query_objects',return_value=[{'id':'domain-opaque-7','name':'example.test'}]), \
             patch.object(adapter,'list_mailing_lists',return_value=[]), \
             patch.object(adapter,'list_principals',return_value=[]), \
             patch.object(adapter,'set_object',side_effect=set_object) as call, \
             patch.object(adapter,'read_mailing_list',return_value=observed):
            result=adapter.create_mailing_list('news@example.test',
                ['one@example.test','two@example.test'],'News')
        self.assertEqual(result,{'id':'list-opaque-2','emailAddress':'news@example.test','state':'confirmed'})
        self.assertEqual(created['recipients'],{'one@example.test':True,'two@example.test':True})
        self.assertEqual(call.call_args.kwargs['_allow_mailing_list'],True)

    def test_mailing_list_recipient_update_replaces_members_and_confirms(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        before={'id':'list-opaque-2','emailAddress':'news@example.test','recipients':['one@example.test']}
        after={**before,'recipients':['two@example.test']}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'read_mailing_list',side_effect=[before,after]), \
             patch.object(adapter,'set_object',return_value={'updated':{'list-opaque-2':{}}}) as call:
            result=adapter.set_mailing_list_recipients('list-opaque-2','news@example.test',['two@example.test'])
        self.assertEqual(result['state'],'confirmed')
        self.assertEqual(call.call_args.kwargs['update'],{'list-opaque-2':{
            'recipients':{'two@example.test':True}}})

    def test_mailing_list_delete_requires_typed_address_and_confirms_absence(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        current={'id':'list-opaque-2','emailAddress':'news@example.test','recipients':[]}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'read_mailing_list',side_effect=[current,None]), \
             patch.object(adapter,'set_object',return_value={'destroyed':['list-opaque-2']}) as call:
            result=adapter.delete_mailing_list('list-opaque-2','news@example.test','news@example.test')
        self.assertEqual(result['state'],'confirmed')
        self.assertEqual(call.call_args.kwargs['destroy'],['list-opaque-2'])
        with self.assertRaises(ValueError):
            adapter.delete_mailing_list('list-opaque-2','news@example.test','wrong@example.test')

    def test_jmap_account_create_uses_user_type_domain_id_and_byte_quota(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        captured={}
        def set_object(kind,create=None,update=None,destroy=None,**kwargs):
            captured.update(kind=kind,create=create)
            creation_id=next(iter(create))
            return {'created':{creation_id:{'id':'account-opaque-9'}}}
        observed={'id':'account-opaque-9','type':'individual','name':'one@example.test',
                  'emails':['one@example.test'],'quota':4096}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'_query_objects',return_value=[{'id':'domain-opaque-7','name':'example.test'}]),patch.object(adapter,'list_principals',return_value=[]),patch.object(adapter,'set_object',side_effect=set_object),patch.object(adapter,'read_individual_identity',return_value=observed):
            result=adapter.create_individual('one@example.test',4096,password='fixture-initial-password')
        fields=next(iter(captured['create'].values()))
        self.assertEqual(captured['kind'],'Account')
        self.assertEqual(fields['@type'],'User')
        self.assertEqual(fields['domainId'],'domain-opaque-7')
        self.assertEqual(fields['quotas'],{'maxDiskQuota':4096})
        self.assertEqual(fields['credentials'],{'0':{'@type':'Password','secret':'fixture-initial-password'}})
        self.assertNotIn('fixture-initial-password',str(result))
        self.assertEqual(result['id'],'account-opaque-9')

    def test_jmap_quota_and_password_updates_use_remote_id_and_jmap_paths(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'read_individual_identity',side_effect=[{'id':'account-opaque-9'},{'id':'account-opaque-9','quota':8192}]),patch.object(adapter,'set_object',side_effect=[{'updated':{'account-opaque-9':{}}},{'updated':{'account-opaque-9':{}}}]) as call:
            adapter.set_quota('one@example.test','account-opaque-9',8192)
            adapter.set_account_password_jmap('account-opaque-9','temporary-password',domain='example.test')
        self.assertEqual(call.call_args_list[0].kwargs['update'],{'account-opaque-9':{'quotas/maxDiskQuota':8192}})
        self.assertEqual(call.call_args_list[1].kwargs['update'],{'account-opaque-9':{'credentials/0/secret':'temporary-password'}})

    def test_jmap_quota_update_requires_exact_identity_and_never_drops_below_usage(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'read_individual_identity',return_value={'id':'other-account','quota':8192,'usedQuota':0}), \
             patch.object(adapter,'set_object') as call, self.assertRaises(sw.EmailProviderError):
            adapter.set_quota('one@example.test','account-opaque-9',4096)
        call.assert_not_called()
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(adapter,'read_individual_identity',return_value={'id':'account-opaque-9','quota':8192,'usedQuota':4096}), \
             patch.object(adapter,'set_object') as call, self.assertRaises(sw.EmailProviderError):
            adapter.set_quota('one@example.test','account-opaque-9',2048)
        call.assert_not_called()

    def test_jmap_suspend_inherited_account_uses_documented_merge_permissions(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        identity={'id':'account-opaque-9','suspension_state':'suspended'}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'read_individual_identity',return_value=identity),patch.object(adapter,'_account_raw',return_value={'permissions':{'@type':'Inherit'}}),patch.object(adapter,'account_suspension_matches',return_value=True),patch.object(adapter,'set_object',return_value={'updated':{'account-opaque-9':{}}}) as call:
            result=adapter.set_account_suspended('one@example.test','account-opaque-9',True)
        self.assertEqual(result['state'],'confirmed')
        self.assertEqual(call.call_args.kwargs['update']['account-opaque-9']['permissions'],{
            '@type':'Merge','enabledPermissions':{},
            'disabledPermissions':{'authenticate':True,'emailReceive':True,'emailSend':True}})

    def test_jmap_suspension_confirmation_checks_explicit_permission_overrides(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(adapter,'_account_raw',return_value={'permissions':{'@type':'Merge',
             'disabledPermissions':{'authenticate':True,'emailReceive':True,'emailSend':True}}}):
            self.assertTrue(adapter.account_suspension_matches('account-opaque-9',True))
        with patch.object(adapter,'_account_raw',return_value={'permissions':{'@type':'Merge',
             'disabledPermissions':{'authenticate':True,'emailReceive':True}}}):
            self.assertFalse(adapter.account_suspension_matches('account-opaque-9',True))
        with patch.object(adapter,'_account_raw',return_value={'permissions':{'@type':'Merge',
             'disabledPermissions':{}}}):
            self.assertTrue(adapter.account_suspension_matches('account-opaque-9',False))

    def test_jmap_alias_add_uses_domain_id_and_next_free_list_position(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        owner={'id':'account-opaque-9','type':'individual','name':'one@example.test',
               'emails':['one@example.test'],'quota':100}
        after={**owner,'emails':['alias@example.test','one@example.test']}
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'read_individual_identity',side_effect=[owner,after]),patch.object(adapter,'list_principals',return_value=[owner]),patch.object(adapter,'_account_raw',return_value={'aliases':{'0':{'name':'old','domainId':'domain-opaque-7'}}}),patch.object(adapter,'_query_objects',return_value=[{'id':'domain-opaque-7','name':'example.test'}]),patch.object(adapter,'set_object',return_value={'updated':{'account-opaque-9':{}}}) as call:
            result=adapter.change_alias('one@example.test','account-opaque-9','alias@example.test',True)
        self.assertEqual(result['state'],'confirmed')
        self.assertEqual(call.call_args.kwargs['update'],{'account-opaque-9':{
            'aliases/1':{'name':'alias','domainId':'domain-opaque-7'}}})

    def test_jmap_account_delete_fails_closed_with_usage_before_network_dispatch(self):
        adapter=sw.JmapWriteAdapter('https://192.168.1.200','fixture-token',session=self.session)
        with patch.object(sw,'JMAP_WRITE_ENABLED',True),patch.object(sw,'OPERATIONAL_WRITES_ENABLED',True),patch.object(adapter,'_account_raw',return_value={
            'emailAddress':'one@example.test','usedDiskQuota':1,'aliases':{}}),patch.object(adapter,'set_object') as call:
            with self.assertRaises(sw.EmailProviderError):
                adapter.delete_account('one@example.test','account-opaque-9','one@example.test')
        call.assert_not_called()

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
