"""Shared live Core authorization for mailbox operations."""
from flask import has_request_context

from maily.core_adapter import core


def authorised(db, client_id, domain, *, expected_association_id=None):
    # Core owns account lifecycle and the account-to-email-service association.
    # In Atlas mode, only Maily's explicit private link and Registry reference
    # may bind a domain to that live Core association.
    if getattr(core, "resource_context", None) is not None:
        return _core_authorised(db, client_id, domain, expected_association_id)

    # Standalone development compatibility. This branch is not used by the
    # modular Core composition.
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


def _core_authorised(db, account_id, domain, expected_association_id=None):
    try:
        resolver = getattr(core, "account_context", None)
        if not callable(resolver):
            return False
        if core.identity.is_superadmin():
            context = resolver(account_id)
        else:
            context = core.identity.current_account_context(required=False)
        if (context is None or getattr(context, "access_account_id", None) != account_id
                or not core.authorization.has_current_permission("email", "manage")):
            return False

        from maily.core_limits import LIMIT_PERMISSION, SERVICE_KEY, service_snapshot
        snapshot = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        registry = core.resource_context
        services = registry.own_services(permission=LIMIT_PERMISSION, context=context)
        if not any(item.get("id") == snapshot.service_id
                   and item.get("service_key") == SERVICE_KEY for item in services):
            return False

        link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,state,registry_state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,),
        ).fetchone()
        if (link is None or link["state"] != "active"
                or link["registry_state"] != "active"
                or link["account_id"] != account_id
                or link["service_id"] != snapshot.service_id
                or (expected_association_id is not None
                    and link["association_id"] != expected_association_id)
                or not isinstance(link["resource_id"], str) or not link["resource_id"]):
            return False

        # Consumer ``get`` requires a client-selected context and deliberately
        # cannot resolve provider-owned references for a Superadmin. Reuse the
        # operation-scoped helper: Superadmin is bound to the active Maily link,
        # named account context and live service association above; client
        # callers still go through ResourceRegistry.get for isolation.
        from maily.services.core_write_authorization import owned_resource_is_active
        if not owned_resource_is_active(
                registry, link["resource_id"], context=context):
            return False
        if not has_request_context():
            return False
        return True
    except Exception:
        return False

