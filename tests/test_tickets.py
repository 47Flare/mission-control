"""Support Center tests use isolated synthetic clients, users, and tickets."""
import unittest

import test_panel as f
import clients
import support


def grant(client_id, user_id=None, view=True, manage=False):
    user_id = user_id or f.user_for_client(client_id)
    with f.app.app_context(), clients.connect() as db:
        db.execute('''INSERT INTO user_client_ticket_permissions(user_id,client_id,can_view,can_manage,updated_at,updated_by)
            VALUES(?,?,?,?,?,'fixture') ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=excluded.can_view,
            can_manage=excluded.can_manage,updated_at=excluded.updated_at''',
            (user_id, client_id, int(view or manage), int(manage), f.NOW))
    return user_id


class SupportCenterTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin = f.session_admin()
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')

    def create_as_admin(self, owner=f.CA, subject='Synthetic request', status='open', priority='normal'):
        import uuid
        ticket_id = uuid.uuid4().hex
        with f.app.app_context(), clients.connect() as db:
            db.execute('''INSERT INTO tickets(id,owner_client_id,subject,service,priority,status,created_by_admin,created_at,updated_at)
                VALUES(?,?,?,'hosting',?,?,1,?,?)''', (ticket_id, owner, subject, priority, status, f.NOW, f.NOW))
            event_id = db.execute("INSERT INTO ticket_events(ticket_id,actor_kind,action,new_value,created_at) VALUES(?,'superadmin','created',?,?)",
                                  (ticket_id, status, f.NOW)).lastrowid
        return ticket_id

    def test_support_migration_is_additive_and_idempotent(self):
        with f.app.app_context(), clients.connect() as db:
            before = tuple(db.execute('''SELECT (SELECT COUNT(*) FROM clients),(SELECT COUNT(*) FROM assignments),
                (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM user_client_memberships)''').fetchone())
        with f.app.app_context():
            support.initialise()
            support.initialise()
        with f.app.app_context(), clients.connect() as db:
            after = tuple(db.execute('''SELECT (SELECT COUNT(*) FROM clients),(SELECT COUNT(*) FROM assignments),
                (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM user_client_memberships)''').fetchone())
            self.assertEqual(before, after)
            tables = {r['name'] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({'tickets','ticket_messages','ticket_events','ticket_notifications'} <= tables)

    def test_superadmin_can_grant_ticket_permission_in_client_ui(self):
        user_id = f.user_for_client(f.CA)
        page = self.admin.get('/dashboard/clients/' + f.CA, headers=f.H)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'name="tickets_view"', page.data)
        self.assertIn(b'name="tickets_manage"', page.data)
        response = self.admin.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions',
            headers=f.H, data={'csrf':'admin-csrf','tickets_manage':'1'})
        self.assertEqual(response.status_code, 303)
        with f.app.app_context(), clients.connect() as db:
            row = db.execute('SELECT can_view,can_manage FROM user_client_ticket_permissions WHERE user_id=? AND client_id=?',
                             (user_id,f.CA)).fetchone()
            audit = db.execute("SELECT module,new_view,new_manage FROM user_access_audit WHERE user_id=? ORDER BY id DESC LIMIT 1",
                               (user_id,)).fetchone()
        self.assertEqual(tuple(row), (1,1))
        self.assertEqual(tuple(audit), ('tickets',1,1))

    def test_client_can_create_ticket_bound_to_selected_account(self):
        grant(f.CA, manage=True)
        page = self.a.get('/dashboard/tickets/new', headers=f.H)
        self.assertEqual(page.status_code, 200)
        response = self.a.post('/dashboard/tickets', headers=f.H, data={
            'csrf':'client-csrf','subject':'Synthetic support request','body':'A synthetic description',
            'priority':'high','service':'hosting'})
        self.assertEqual(response.status_code, 303)
        ticket_id = response.headers['Location'].rsplit('/',1)[-1]
        with f.app.app_context(), clients.connect() as db:
            row = db.execute('SELECT owner_client_id,subject,priority,status,service FROM tickets WHERE id=?',(ticket_id,)).fetchone()
            messages = db.execute('SELECT author_kind,body FROM ticket_messages WHERE ticket_id=?',(ticket_id,)).fetchall()
            event = db.execute("SELECT action,new_value FROM ticket_events WHERE ticket_id=? ORDER BY id LIMIT 1",(ticket_id,)).fetchone()
            notice = db.execute("SELECT recipient_kind FROM ticket_notifications WHERE ticket_id=?",(ticket_id,)).fetchone()
        self.assertEqual(tuple(row),(f.CA,'Synthetic support request','high','open','hosting'))
        self.assertEqual((messages[0]['author_kind'],messages[0]['body']),('client','A synthetic description'))
        self.assertEqual(tuple(event),('created','open'))
        self.assertEqual(notice['recipient_kind'],'superadmin')
        self.assertEqual(self.b.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,403)

    def test_view_only_can_read_but_cannot_create_reply_or_update(self):
        grant(f.CA, view=True, manage=False)
        ticket_id = self.create_as_admin()
        self.assertEqual(self.a.get('/dashboard/tickets',headers=f.H).status_code,200)
        self.assertEqual(self.a.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,200)
        self.assertEqual(self.a.get('/dashboard/tickets/new',headers=f.H).status_code,403)
        self.assertEqual(self.a.post('/dashboard/tickets/'+ticket_id+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'No access'}).status_code,403)
        self.assertEqual(self.a.post('/dashboard/tickets/'+ticket_id+'/update',headers=f.H,
            data={'csrf':'client-csrf','status':'closed','priority':'urgent'}).status_code,403)

    def test_no_support_grant_hides_menu_and_denies_direct_access(self):
        page = self.a.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertNotIn(b'/dashboard/tickets',page.data)
        self.assertEqual(self.a.get('/dashboard/tickets',headers=f.H).status_code,403)
        self.assertEqual(self.a.get('/dashboard/tickets/new',headers=f.H).status_code,403)

    def test_ticket_menu_preferences_and_mobile_layout_are_present_for_authorized_user(self):
        grant(f.CA, view=True)
        page = self.a.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'href="/dashboard/tickets"',page.data)
        self.assertIn(b'data-theme-toggle',page.data)
        self.assertIn(b'class="popup account"',page.data)
        self.assertIn(b'class="dock-theme-toggle" data-theme-toggle',page.data)
        self.assertNotIn(b'class="dock-footer"',page.data)
        self.assertIn(b'data-lang-choice="en"',page.data)
        self.assertIn(b'name="viewport"',page.data)
        self.assertIn(b'@media(max-width:700px)',page.data)
        admin_page = self.admin.get('/dashboard/tickets',headers=f.H)
        self.assertIn(b'href="/dashboard/tickets"',admin_page.data)

    def test_owner_and_ticket_permission_are_checked_on_direct_urls_and_posts(self):
        grant(f.CA, manage=True)
        grant(f.CB, manage=True)
        ticket_id = self.create_as_admin(owner=f.CA)
        self.assertEqual(self.b.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,404)
        self.assertEqual(self.b.post('/dashboard/tickets/'+ticket_id+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'Cross-account attempt'}).status_code,404)
        with f.app.app_context(), clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_messages WHERE ticket_id=?',(ticket_id,)).fetchone()[0],0)

    def test_superadmin_queue_search_filters_reply_state_priority_and_history(self):
        first = self.create_as_admin(subject='Login failure', priority='high')
        second = self.create_as_admin(owner=f.CB, subject='Storage question', status='in_progress', priority='low')
        page = self.admin.get('/dashboard/tickets?q=Login&status=open&priority=high',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'Login failure',page.data)
        self.assertNotIn(b'Storage question',page.data)
        response = self.admin.post('/dashboard/tickets/'+first+'/update',headers=f.H,
            data={'csrf':'admin-csrf','status':'waiting_customer','priority':'urgent'})
        self.assertEqual(response.status_code,303)
        reply = self.admin.post('/dashboard/tickets/'+first+'/reply',headers=f.H,
            data={'csrf':'admin-csrf','body':'Please send the requested details.'})
        self.assertEqual(reply.status_code,303)
        detail = self.admin.get('/dashboard/tickets/'+first,headers=f.H)
        self.assertIn(b'Hist\xc3\xb3rico de altera\xc3\xa7\xc3\xb5es',detail.data)
        self.assertIn(b'Please send the requested details.',detail.data)
        with f.app.app_context(), clients.connect() as db:
            events = [tuple(r) for r in db.execute('SELECT action,old_value,new_value FROM ticket_events WHERE ticket_id=? ORDER BY id',(first,))]
            notices = db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE ticket_id=? AND recipient_kind='superadmin'",(first,)).fetchone()[0]
            self.assertEqual(db.execute('SELECT owner_client_id FROM tickets WHERE id=?',(second,)).fetchone()['owner_client_id'],f.CB)
        self.assertIn(('status_changed','open','waiting_customer'),events)
        self.assertIn(('priority_changed','high','urgent'),events)
        self.assertIn(('reply',None,None),events)
        self.assertEqual(notices,0)  # Superadmin does not receive notifications for its own changes.
        self.assertEqual(self.admin.get('/dashboard/tickets?status=unknown',headers=f.H).status_code,400)

    def test_client_reply_creates_message_event_and_scoped_notifications(self):
        user_id = grant(f.CA, manage=True)
        other_user = f.user_for_client(f.CB)
        self.admin.post('/dashboard/clients/'+f.CA+'/memberships',headers=f.H,
                        data={'csrf':'admin-csrf','user_id':other_user})
        grant(f.CA, user_id=other_user, view=True)
        ticket_id = self.create_as_admin(owner=f.CA)
        response = self.a.post('/dashboard/tickets/'+ticket_id+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'Additional synthetic details.'})
        self.assertEqual(response.status_code,303)
        with f.app.app_context(), clients.connect() as db:
            message = db.execute('SELECT author_kind,author_user_id FROM ticket_messages WHERE ticket_id=? ORDER BY id DESC LIMIT 1',(ticket_id,)).fetchone()
            event = db.execute("SELECT action,actor_user_id FROM ticket_events WHERE ticket_id=? ORDER BY id DESC LIMIT 1",(ticket_id,)).fetchone()
            admin_notices = db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE ticket_id=? AND recipient_kind='superadmin'",(ticket_id,)).fetchone()[0]
            client_notices = db.execute("SELECT recipient_id FROM ticket_notifications WHERE ticket_id=? AND recipient_kind='client'",(ticket_id,)).fetchall()
        self.assertEqual((message['author_kind'],message['author_user_id']),('client',user_id))
        self.assertEqual((event['action'],event['actor_user_id']),('reply',user_id))
        self.assertGreaterEqual(admin_notices,1)
        self.assertTrue(any(row['recipient_id']==other_user for row in client_notices))

    def test_client_reply_reopens_waiting_or_resolved_ticket_and_closed_is_terminal(self):
        grant(f.CA, manage=True)
        waiting = self.create_as_admin(status='waiting_customer')
        response = self.a.post('/dashboard/tickets/'+waiting+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'Customer has responded.'})
        self.assertEqual(response.status_code,303)
        with f.app.app_context(), clients.connect() as db:
            status = db.execute('SELECT status FROM tickets WHERE id=?',(waiting,)).fetchone()['status']
            event = db.execute("SELECT old_value,new_value FROM ticket_events WHERE ticket_id=? AND action='status_changed' ORDER BY id DESC LIMIT 1",(waiting,)).fetchone()
        self.assertEqual(status,'in_progress')
        self.assertEqual(tuple(event),('waiting_customer','in_progress'))
        resolved = self.create_as_admin(status='resolved')
        self.assertEqual(self.a.post('/dashboard/tickets/'+resolved+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'Follow-up after resolution'}).status_code,303)
        with f.app.app_context(), clients.connect() as db:
            self.assertEqual(db.execute('SELECT status FROM tickets WHERE id=?',(resolved,)).fetchone()['status'],'in_progress')
        closed = self.create_as_admin(status='closed')
        self.assertEqual(self.a.get('/dashboard/tickets/'+closed,headers=f.H).status_code,200)
        self.assertEqual(self.a.post('/dashboard/tickets/'+closed+'/reply',headers=f.H,
            data={'csrf':'client-csrf','body':'Reopen please'}).status_code,409)

    def test_notification_read_is_scoped_to_current_client_account(self):
        grant(f.CA, manage=True)
        user_id = f.user_for_client(f.CA)
        self.admin.post('/dashboard/clients/'+f.CB+'/memberships',headers=f.H,
                        data={'csrf':'admin-csrf','user_id':user_id})
        grant(f.CB, user_id=user_id, view=True)
        first = self.create_as_admin(owner=f.CA)
        second = self.create_as_admin(owner=f.CB)
        for ticket_id in (first, second):
            self.admin.post('/dashboard/tickets/'+ticket_id+'/update',headers=f.H,
                data={'csrf':'admin-csrf','status':'in_progress','priority':'normal'})
        response = self.a.post('/dashboard/tickets/notifications/read',headers=f.H,data={'csrf':'client-csrf'})
        self.assertEqual(response.status_code,303)
        with f.app.app_context(), clients.connect() as db:
            owner_a = db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE recipient_kind='client' AND recipient_id=? AND owner_client_id=? AND read_at IS NULL",(user_id,f.CA)).fetchone()[0]
            owner_b = db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE recipient_kind='client' AND recipient_id=? AND owner_client_id=? AND read_at IS NULL",(user_id,f.CB)).fetchone()[0]
        self.assertEqual(owner_a,0)
        self.assertGreater(owner_b,0)

    def test_immediate_permission_and_membership_revocation_blocks_existing_session(self):
        user_id = grant(f.CA, manage=True)
        ticket_id = self.create_as_admin()
        self.assertEqual(self.a.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,200)
        self.admin.post('/dashboard/clients/'+f.CA+'/memberships/'+user_id+'/permissions',headers=f.H,
                        data={'csrf':'admin-csrf'})
        self.assertEqual(self.a.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,403)
        grant(f.CA,user_id=user_id,manage=True)
        self.assertEqual(self.a.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,200)
        self.admin.post('/dashboard/clients/'+f.CA+'/memberships/'+user_id+'/revoke',headers=f.H,
                        data={'csrf':'admin-csrf'})
        self.assertEqual(self.a.get('/dashboard/tickets/'+ticket_id,headers=f.H).status_code,403)

    def test_delegation_is_explicit_one_hop_revocable_and_ownership_stays_original(self):
        user_id = grant(f.CA, manage=True)
        owner_ticket = self.create_as_admin(owner=f.CB,subject='Owner account issue')
        not_owner_ticket = self.create_as_admin(owner=f.CA,subject='Delegate account issue')
        with f.app.app_context(), clients.connect() as db:
            db.execute('''INSERT INTO client_ticket_delegations(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,1,1,?,'fixture')''',(f.CB,f.CA,f.NOW))
            db.execute('''INSERT INTO clients(id,name,email,active,session_version,created_at) VALUES(?,?,?,1,1,?)''',
                       ('c'*32,'Third Example','third@example.test',f.NOW))
            db.execute('''INSERT INTO client_ticket_delegations(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,1,0,?,'fixture')''',('c'*32,f.CB,f.NOW))
        with f.app.app_context():
            contexts = clients.user_contexts(user_id)
        self.assertTrue(any(x['context_client_id']==f.CB and x['access_client_id']==f.CA for x in contexts))
        self.assertFalse(any(x['context_client_id']=='c'*32 for x in contexts))
        selected = self.a.post('/dashboard/select-account',headers=f.H,
            data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CA})
        self.assertEqual(selected.status_code,303)
        with self.a.session_transaction() as session:
            context_csrf = session['csrf']
        self.assertNotEqual(context_csrf, 'client-csrf')
        page = self.a.get('/dashboard/tickets',headers=f.H)
        self.assertIn(b'Owner account issue',page.data)
        self.assertNotIn(b'Delegate account issue',page.data)
        self.assertEqual(self.a.post('/dashboard/tickets/'+owner_ticket+'/reply',headers=f.H,
            data={'csrf':context_csrf,'body':'Delegated response'}).status_code,303)
        with f.app.app_context(), clients.connect() as db:
            self.assertEqual(db.execute('SELECT owner_client_id FROM tickets WHERE id=?',(owner_ticket,)).fetchone()['owner_client_id'],f.CB)
        with f.app.app_context(), clients.connect() as db:
            db.execute('UPDATE client_ticket_delegations SET can_view=0,can_manage=0 WHERE owner_client_id=? AND delegate_client_id=?',(f.CB,f.CA))
        self.assertEqual(self.a.get('/dashboard/tickets/'+owner_ticket,headers=f.H).status_code,403)

    def test_csrf_validation_and_invalid_ticket_fields(self):
        grant(f.CA, manage=True)
        bad_csrf = self.a.post('/dashboard/tickets',headers=f.H,data={'csrf':'wrong','subject':'x','body':'y'})
        self.assertEqual(bad_csrf.status_code,403)
        bad = self.a.post('/dashboard/tickets',headers=f.H,data={'csrf':'client-csrf','subject':'x','body':'y','priority':'root'})
        self.assertEqual(bad.status_code,400)
        self.assertEqual(self.a.get('/dashboard/tickets/not-a-ticket',headers=f.H).status_code,404)


if __name__ == '__main__':
    unittest.main(verbosity=2)
