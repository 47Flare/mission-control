"""Shared live Core authorization for mailbox operations."""
from flask import has_request_context

from maily.core_adapter import core


def authorised(db, client_id, domain):
    # Core owns account lifecycle and the account-to-email-service association.
    # This database handle belongs to Maily; it is used only for Maily's own
    # domain catalogue below.
    if (not core.clients.is_active_account(client_id)
            or not db.execute('SELECT 1 FROM email_domains WHERE domain=?',(domain,)).fetchone()
            or not core.hosting.domain_email_authorized(client_id,domain)):
        return False
    # Reconciliation and write authorization must have a live Core actor.
    # Background callers without a current authenticated context fail closed.
    if not has_request_context():
        return False
    if not core.identity.is_superadmin():
        # The host resolver validates the live identity, selected account,
        # account activity and session revocation. Do not reconstruct those
        # guarantees by querying Core tables from Maily storage.
        try:
            account=core.identity.current_account_context(required=False)
        except Exception:
            return False
        if not hasattr(account,'get'):
            return False
        access_id=account.get('access_client_id')
        user_id=account.get('user_id')
        try:
            account_client_id=account['client']['id']
        except (KeyError, TypeError, IndexError):
            return False
        if (account_client_id != client_id or core.identity.value('client_id') != client_id
                or not isinstance(access_id,str) or not isinstance(user_id,str)
                or not core.authorization.authorize_mailbox(
                    user_id,client_id,access_id,'manage')):
            return False
    return True

