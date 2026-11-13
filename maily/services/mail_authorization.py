"""Shared live Core authorization for mailbox operations."""
from flask import has_request_context

from maily.core_adapter import core


def authorised(db, client_id, domain):
    row=db.execute('SELECT google_sub,session_version FROM clients WHERE id=? AND active=1',(client_id,)).fetchone()
    if (not row or not db.execute('SELECT 1 FROM email_domains WHERE domain=?',(domain,)).fetchone()
            or not core.hosting.email_domain_assigned(db,client_id,domain)):
        return False
    # Reconciliation and write authorization must have a live Core actor.
    # Background callers without a current authenticated context fail closed.
    if not has_request_context():
        return False
    if not core.identity.is_superadmin():
        owner_id=core.identity.value('context_client_id') or core.identity.value('client_id')
        access_id=core.identity.value('access_client_id') or owner_id
        if owner_id != client_id or core.identity.value('client_id') != client_id:
            return False
        version=core.identity.value('client_version')
        if version is not None and (type(version) is not int or version != row['session_version']):
            return False

        user_id=core.identity.value('user_id')
        identity_id=core.identity.value('identity_id')
        if user_id:
            # Match Core's current_user contract: the identity must still belong
            # to an active user. The permission helper below checks live
            # membership, individual module grants, and one-hop delegation.
            identity=db.execute('''SELECT 1 FROM users u JOIN user_identities i ON i.user_id=u.id
                WHERE u.id=? AND i.id=? AND u.active=1''',(user_id,identity_id)).fetchone()
            if not identity:
                return False
        else:
            # Signed legacy sessions are upgraded by Core from their Google
            # subject. Resolve the same identity here without trusting the
            # session's client selector as an authorization grant.
            subject=core.identity.value('client_sub')
            if (core.identity.value('client_id') != client_id or subject != row['google_sub']
                    or type(core.identity.value('client_version')) is not int
                    or core.identity.value('client_version') != row['session_version']):
                return False
            identity=db.execute('''SELECT i.user_id FROM user_identities i JOIN users u ON u.id=i.user_id AND u.active=1
                WHERE i.provider='google' AND i.subject=?''',(subject,)).fetchone()
            if not identity:
                return False
            user_id=identity['user_id']

        if not isinstance(access_id,str) or not core.authorization.authorize_user(
                db,user_id,client_id,access_id,'email','manage'):
            return False
    return True

