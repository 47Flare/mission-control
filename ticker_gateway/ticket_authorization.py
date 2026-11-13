"""Thin adapter over Core's per-request authorization service."""


class CoreTicketAuthorization:
    def __init__(self, services, identity_provider):
        self.services = services
        self.identity_provider = identity_provider

    def authorize_ticket(self, actor, permission, owner_account_id=None):
        identity = self.identity_provider()
        if identity is None or not getattr(identity, 'authenticated', False):
            return False
        if str(identity.subject_id) != actor.user_id:
            return False
        if not actor.is_superadmin and str(identity.account_id) != actor.account_id:
            return False
        try:
            from core.contracts import AuthorizationRequest
            client = self.services.client_context() if self.services.client_context else None
            if not actor.is_superadmin and (client is None or client.access_account_id != actor.account_id):
                return False
            if owner_account_id is not None and not actor.is_superadmin:
                if client is None or client.owner_account_id != owner_account_id:
                    return False
            if actor.is_superadmin and owner_account_id is not None:
                resolver = self.services.plugin_ports.get('ticker.account_context')
                if not callable(resolver):
                    return False
                client = resolver(owner_account_id)
                if client is None or client.owner_account_id != owner_account_id:
                    return False
            decision = self.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission=permission,
                                     client=client, resource_id=owner_account_id))
            return bool(decision and decision.allowed)
        except (ImportError, AttributeError, TypeError, ValueError):
            return False

    def authorize_email_recipient(self, actor, owner_account_id, recipient, sender_identity):
        ports=getattr(self.services,'plugin_ports',{})
        checker=ports.get('ticker.email_recipient_authorizer') if hasattr(ports,'get') else None
        if not callable(checker): return False
        try:
            return bool(checker(actor,owner_account_id,recipient,sender_identity))
        except Exception:
            return False
