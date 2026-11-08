"""Individual module permission tests; uses isolated synthetic fixtures."""
import unittest
import test_panel as f


class ClientPermissionTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin = f.session_admin()
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')

    def test_migration_grants_only_existing_view_access_and_is_idempotent(self):
        with f.app.app_context():
            permissions = f.clients.client_permissions(f.CA)
        self.assertTrue(permissions['hosting']['view'])
        self.assertFalse(permissions['hosting']['manage'])
        f.set_client_permission(f.CA, 'php', can_manage=True)
        with f.app.app_context(), f.clients.connect() as db:
            baseline = tuple(db.execute('SELECT (SELECT COUNT(*) FROM clients), (SELECT COUNT(*) FROM assignments), (SELECT COUNT(*) FROM hosting_assignments)').fetchone())
            db.execute('DELETE FROM client_permission_migrations WHERE version=?', ('individual-client-permissions-v1',))
        with f.app.app_context():
            f.clients.migrate_client_permissions()
        with f.app.app_context(), f.clients.connect() as db:
            self.assertEqual(baseline, tuple(db.execute('SELECT (SELECT COUNT(*) FROM clients), (SELECT COUNT(*) FROM assignments), (SELECT COUNT(*) FROM hosting_assignments)').fetchone()))
        with f.app.app_context():
            self.assertTrue(f.clients.client_has_permission(f.CA, 'php', 'manage'))
            user_id=f.user_for_client(f.CA)
            with f.clients.connect() as db:
                before=tuple(db.execute('SELECT can_view,can_manage FROM user_client_module_permissions WHERE user_id=? AND client_id=? AND module=?',(user_id,f.CA,'php')).fetchone())
                counts=tuple(db.execute('SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM user_identities),(SELECT COUNT(*) FROM user_client_memberships)').fetchone())
            f.clients.migrate_user_accounts()
            f.clients.migrate_user_accounts()
            with f.clients.connect() as db:
                after=tuple(db.execute('SELECT can_view,can_manage FROM user_client_module_permissions WHERE user_id=? AND client_id=? AND module=?',(user_id,f.CA,'php')).fetchone())
                self.assertEqual(counts,tuple(db.execute('SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM user_identities),(SELECT COUNT(*) FROM user_client_memberships)').fetchone()))
            self.assertEqual(before,after)

    def test_new_client_defaults_to_no_module_permissions(self):
        response = self.admin.post('/dashboard/clients', headers=f.H, data={
            'csrf': 'admin-csrf', 'name': 'Novo cliente', 'email': 'novo@example.test'})
        self.assertEqual(response.status_code, 303)
        with f.app.app_context(), f.clients.connect() as db:
            ident = db.execute('SELECT id FROM clients WHERE email=?', ('novo@example.test',)).fetchone()['id']
        with f.app.app_context():
            self.assertTrue(all(not value['view'] and not value['manage']
                                for value in f.clients.client_permissions(ident).values()))

    def test_superadmin_can_invite_google_email_and_first_login_claims_identity(self):
        email='employee@example.test'
        response=self.admin.post('/dashboard/clients/'+f.CA+'/memberships',headers=f.H,
                                 data={'csrf':'admin-csrf','email':email})
        self.assertEqual(response.status_code,303)
        with f.app.app_context(),f.clients.connect() as db:
            invite=db.execute('SELECT user_id,claimed_at FROM user_email_invites WHERE email=?',(email,)).fetchone()
            self.assertIsNotNone(invite)
            self.assertIsNone(invite['claimed_at'])
            user_id=invite['user_id']
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_client_module_permissions WHERE user_id=?',(user_id,)).fetchone()[0],0)
        second=self.admin.post('/dashboard/clients/'+f.CB+'/memberships',headers=f.H,
                               data={'csrf':'admin-csrf','email':email})
        self.assertEqual(second.status_code,303)
        with f.app.app_context(),f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_email_invites WHERE email=?',(email,)).fetchone()[0],1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_client_memberships WHERE user_id=? AND active=1',(user_id,)).fetchone()[0],2)
        page=self.admin.get('/dashboard/clients/'+f.CA,headers=f.H)
        self.assertIn(email.encode(),page.data)
        self.assertIn('Convite pendente'.encode(),page.data)
        with f.app.app_context():
            identity=f.clients.bind_google({'email':email,'sub':'employee-google-sub','email_verified':True,'hd':'example.test'})
        self.assertEqual(identity['user_id'],user_id)
        with f.app.app_context():
            contexts=f.clients.user_contexts(user_id)
        self.assertEqual({item['context_client_id'] for item in contexts},{f.CA,f.CB})
        with f.app.app_context(),f.clients.connect() as db:
            claimed=db.execute('SELECT claimed_at FROM user_email_invites WHERE user_id=?',(user_id,)).fetchone()['claimed_at']
            self.assertIsNotNone(claimed)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM user_identities WHERE user_id=? AND provider='google'",(user_id,)).fetchone()[0],1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_client_module_permissions WHERE user_id=?',(user_id,)).fetchone()[0],0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_access_audit WHERE user_id=? AND action=?',(user_id,'invitation_created')).fetchone()[0],1)
        activity=self.admin.get('/dashboard/activity?kind=permission',headers=f.H)
        self.assertIn('Convite criado'.encode(),activity.data)
        self.assertIn('Identidade Google ativada'.encode(),activity.data)
        self.assertIn(email.encode(),activity.data)

    def test_pending_primary_client_invite_preserves_only_existing_legacy_permissions(self):
        email='owner-c@example.test'; third='c'*32
        with f.app.app_context(),f.clients.connect() as db:
            db.execute('INSERT INTO clients(id,name,email,active,session_version,created_at) VALUES(?,?,?,1,1,?)',(third,'Terceiro',email,f.NOW))
            db.execute('''INSERT INTO client_module_permissions(client_id,module,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,1,0,?,'legacy-fixture')''',(third,'php',f.NOW))
        response=self.admin.post('/dashboard/clients/'+third+'/memberships',headers=f.H,
                                 data={'csrf':'admin-csrf','email':email})
        self.assertEqual(response.status_code,303)
        with f.app.app_context():
            identity=f.clients.bind_google({'email':email,'sub':'owner-c-google-sub','email_verified':True,'hd':'example.test'})
            self.assertIsNotNone(identity)
            with f.clients.connect() as db:
                rows=db.execute('SELECT module,can_view,can_manage FROM user_client_module_permissions WHERE user_id=? AND client_id=?',(identity['user_id'],third)).fetchall()
                self.assertEqual([tuple(row) for row in rows],[('php',1,0)])
                self.assertEqual(db.execute('SELECT google_sub FROM clients WHERE id=?',(third,)).fetchone()['google_sub'],'owner-c-google-sub')

    def test_pending_google_invitation_requires_verified_exact_email(self):
        email='unverified@example.test'
        self.admin.post('/dashboard/clients/'+f.CA+'/memberships',headers=f.H,data={'csrf':'admin-csrf','email':email})
        with f.app.app_context():
            result=f.clients.bind_google({'email':email,'sub':'unverified-sub','email_verified':False,'hd':'example.test'})
        self.assertIsNone(result)
        with f.app.app_context(),f.clients.connect() as db:
            self.assertIsNone(db.execute('SELECT claimed_at FROM user_email_invites WHERE email=?',(email,)).fetchone()['claimed_at'])
            self.assertEqual(db.execute('SELECT COUNT(*) FROM user_identities WHERE subject=?',('unverified-sub',)).fetchone()[0],0)

    def test_superadmin_sets_permission_manage_implies_view_and_audits_change(self):
        page = self.admin.get('/dashboard/clients/' + f.CA, headers=f.H)
        self.assertEqual(page.status_code, 200)
        self.assertIn('Utilizadores associados'.encode(), page.data)
        user_id = f.user_for_client(f.CA)
        response = self.admin.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions', headers=f.H,
                                   data={'csrf': 'admin-csrf', 'php_manage': '1'})
        self.assertEqual(response.status_code, 303)
        with f.app.app_context():
            with f.clients.connect() as db:
                grant = db.execute('SELECT can_view,can_manage FROM user_client_module_permissions WHERE user_id=? AND client_id=? AND module=?',(user_id,f.CA,'php')).fetchone()
            self.assertEqual(tuple(grant),(1,1))
        with f.app.app_context(), f.clients.connect() as db:
            audit = db.execute('SELECT actor,old_view,old_manage,new_view,new_manage FROM user_access_audit WHERE client_id=? AND module=? ORDER BY id DESC LIMIT 1', (f.CA, 'php')).fetchone()
        self.assertEqual(tuple(audit), ('superadmin', 1, 0, 1, 1))
        activity = self.admin.get('/dashboard/activity?kind=permission', headers=f.H)
        self.assertEqual(activity.status_code, 200)
        self.assertIn(b'php:', activity.data)
        self.assertIn(b'Cliente Exemplo', activity.data)

    def test_view_permission_allows_read_but_blocks_post_and_revocation_is_immediate(self):
        f.set_client_permission(f.CA, 'php')
        url = '/dashboard/client/php/' + f.ONE
        self.assertEqual(self.a.get(url, headers=f.H).status_code, 200)
        data = {'csrf': 'client-csrf', 'version': '8.2', 'memory_limit': '256',
                'max_execution_time': '60', 'upload_max_filesize': '64', 'extensions': ['curl']}
        self.assertEqual(self.a.post(url, headers=f.H, data=data).status_code, 403)

        user_id = f.user_for_client(f.CA)
        self.admin.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions', headers=f.H,
                        data={'csrf': 'admin-csrf'})
        self.assertEqual(self.a.get(url, headers=f.H).status_code, 403)
        dashboard = self.a.get('/dashboard/client/', headers=f.H)
        self.assertEqual(dashboard.status_code, 200)
        self.assertNotIn(b'/dashboard/client/php', dashboard.data)

    def test_manage_permission_allows_owned_php_profile_request_only(self):
        f.set_client_permission(f.CA, 'php', can_manage=True)
        url = '/dashboard/client/php/' + f.ONE
        data = {'csrf': 'client-csrf', 'version': '8.3', 'memory_limit': '512',
                'max_execution_time': '120', 'upload_max_filesize': '128', 'extensions': ['curl']}
        self.assertEqual(self.a.post(url, headers=f.H, data=data).status_code, 303)
        self.assertEqual(self.b.post(url, headers=f.H, data=data | {'csrf': 'client-csrf'}).status_code, 403)
        with f.app.app_context(), f.clients.connect() as db:
            profile = db.execute('SELECT updated_by,version FROM php_profiles WHERE hosting_id=?', (f.ONE,)).fetchone()
            audit = db.execute('SELECT actor,action FROM php_profile_audit WHERE hosting_id=? ORDER BY id DESC LIMIT 1', (f.ONE,)).fetchone()
        self.assertEqual(tuple(profile), ('client:' + f.CA, '8.3'))
        self.assertEqual(tuple(audit), ('client:' + f.CA, 'profile_saved'))

    def test_clients_cannot_escalate_or_change_superadmin_access(self):
        url = '/dashboard/clients/' + f.CA + '/memberships/' + f.user_for_client(f.CA) + '/permissions'
        response = self.a.post(url, headers=f.H, data={'csrf': 'client-csrf', 'php_manage': '1'})
        self.assertEqual(response.status_code, 403)
        with f.app.app_context():
            self.assertFalse(f.clients.client_has_permission(f.CA, 'php', 'manage'))
        self.assertEqual(self.admin.get('/dashboard/hosting', headers=f.H).status_code, 200)
        self.assertNotIn('fixture-admin', f.clients.CLIENT_MODULES)

    def test_permission_requires_association_even_when_granted(self):
        f.set_client_permission(f.CB, 'php', can_manage=True)
        self.assertEqual(self.b.get('/dashboard/client/php/' + f.ONE, headers=f.H).status_code, 404)
        self.assertEqual(self.b.post('/dashboard/client/php/' + f.ONE, headers=f.H,
                                     data={'csrf': 'client-csrf'}).status_code, 404)

    def test_client_backups_use_hosting_permission_not_servers_permission(self):
        f.set_client_permission(f.CA, 'hosting', can_view=True)
        f.set_client_permission(f.CA, 'servers', can_view=False)
        response = self.a.get('/dashboard/client/hosting/' + f.ONE + '/backups',
                              headers=f.H)
        self.assertEqual(response.status_code, 200, response.data[:300])

    def test_user_can_select_multiple_direct_accounts_and_each_grant_is_independent(self):
        user_id = f.user_for_client(f.CA)
        response = self.admin.post('/dashboard/clients/' + f.CB + '/memberships', headers=f.H,
                                   data={'csrf': 'admin-csrf', 'user_id': user_id})
        self.assertEqual(response.status_code, 303)
        f.set_client_permission(f.CB, 'php', can_manage=True, user_id=user_id)
        selector = self.a.get('/dashboard/select-account', headers=f.H)
        self.assertEqual(selector.status_code, 200)
        self.assertIn(b'Outro Exemplo', selector.data)
        selected = self.a.post('/dashboard/select-account', headers=f.H,
                               data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CB})
        self.assertEqual(selected.status_code, 303)
        with f.app.app_context(), f.clients.connect() as db:
            self.assertTrue(f.clients.user_module_allowed(db,user_id,f.CB,f.CB,'php','manage'), 'CB grant missing')
        with self.a.session_transaction() as s:
            self.assertEqual((s.get('context_client_id'),s.get('access_client_id')),(f.CB,f.CB))
            selected_csrf = s.get('csrf')
        self.assertNotEqual(selected_csrf, 'client-csrf')
        saved=self.a.post('/dashboard/client/php/' + f.TWO, headers=f.H,
            data={'csrf':selected_csrf,'version':'8.3','memory_limit':'512','max_execution_time':'120','upload_max_filesize':'128','extensions':'curl'})
        self.assertEqual(saved.status_code,303,saved.data[:300])
        self.assertEqual(self.a.post('/dashboard/client/php/' + f.ONE, headers=f.H,
            data={'csrf':selected_csrf,'version':'8.3','memory_limit':'512','max_execution_time':'120','upload_max_filesize':'128'}).status_code,404)

    def test_context_switch_requires_an_existing_membership(self):
        denied=self.a.post('/dashboard/select-account',headers=f.H,
            data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CB})
        self.assertEqual(denied.status_code,403)

    def test_membership_revocation_immediately_blocks_existing_session(self):
        f.set_client_permission(f.CA,'php')
        url='/dashboard/client/php/'+f.ONE
        self.assertEqual(self.a.get(url,headers=f.H).status_code,200)
        user_id=f.user_for_client(f.CA)
        revoked=self.admin.post('/dashboard/clients/'+f.CA+'/memberships/'+user_id+'/revoke',headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(revoked.status_code,303)
        self.assertEqual(self.a.get(url,headers=f.H).status_code,403)

    def test_delegation_is_explicit_one_hop_and_revocable(self):
        user_id = f.user_for_client(f.CA)
        self.admin.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions',headers=f.H,
                        data={'csrf':'admin-csrf','php_view':'1'})
        granted = self.admin.post('/dashboard/clients/' + f.CB + '/delegations',headers=f.H,
                                  data={'csrf':'admin-csrf','delegate_client_id':f.CA,'php_view':'1'})
        self.assertEqual(granted.status_code,303)
        selector=self.a.get('/dashboard/select-account',headers=f.H)
        self.assertEqual(selector.status_code,200)
        self.assertIn(b'Outro Exemplo',selector.data)
        self.assertEqual(self.a.post('/dashboard/select-account',headers=f.H,
            data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CA}).status_code,303)
        self.assertEqual(self.a.get('/dashboard/client/php/' + f.TWO,headers=f.H).status_code,200)
        # Removing the owner-to-account delegation makes the existing selected context fail immediately.
        revoked=self.admin.post('/dashboard/clients/' + f.CB + '/delegations/' + f.CA,headers=f.H,
                                data={'csrf':'admin-csrf'})
        self.assertEqual(revoked.status_code,303)
        self.assertEqual(self.a.get('/dashboard/client/php/' + f.TWO,headers=f.H).status_code,403)

    def test_delegations_do_not_traverse_through_an_intermediate_account(self):
        with f.app.app_context(),f.clients.connect() as db:
            third='c'*32
            db.execute('INSERT INTO clients(id,name,email,created_at) VALUES(?,?,?,?)',(third,'Terceiro Exemplo','terceiro@example.test',f.NOW))
            db.execute('INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,granted_at,granted_by,updated_at,updated_by) VALUES(?,?,?,1,0,?,?,?,?)',
                       (f.CB,f.CA,'php',f.NOW,'superadmin',f.NOW,'superadmin'))
            db.execute('INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,granted_at,granted_by,updated_at,updated_by) VALUES(?,?,?,1,0,?,?,?,?)',
                       (third,f.CB,'php',f.NOW,'superadmin',f.NOW,'superadmin'))
            user_id=f.user_for_client(f.CA)
            db.execute('UPDATE user_client_module_permissions SET can_view=1 WHERE user_id=? AND client_id=? AND module=?',(user_id,f.CA,'php'))
        with f.app.app_context(): contexts=f.clients.user_contexts(user_id)
        self.assertTrue(any(item['context_client_id']==f.CB and item['access_client_id']==f.CA for item in contexts))
        self.assertFalse(any(item['context_client_id']=='c'*32 for item in contexts))


if __name__ == '__main__':
    unittest.main(verbosity=2)
