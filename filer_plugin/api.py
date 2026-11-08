"""Authorization contracts and adapters for the Filer read service.

Core imports are deliberately lazy. Importing Filer therefore does not import
Mission Control or any of its application modules.
"""
from file_service import FileAccessContext
from typing import Protocol, runtime_checkable


class CoreAuthorizationDenied(PermissionError):
    """Core authorization did not grant access to the requested hosting."""


@runtime_checkable
class CoreFileAPIv1(Protocol):
    """Filer's narrow v1 authorization port (not a parallel Core registry)."""

    def authorize_file_read(self, hosting_id, expected_actor_type=None): ...
    def revalidate_file_read(self, context): ...
    def hosting_label(self, hosting_id): ...


class CoreServicesFileAuthorization:
    def __init__(self, services, authorization_request_factory=None):
        self.services = services
        self._request_factory = authorization_request_factory

    def _request(self, identity, client, hosting, permission='files:view'):
        factory = self._request_factory
        if factory is None:
            from core.contracts import AuthorizationRequest
            factory = AuthorizationRequest
        return factory(identity=identity, permission=permission,
                       client=client, hosting=hosting)

    def authorize_file_read(self, hosting_id, expected_actor_type=None):
        services = self.services
        identity_service = getattr(services, 'identity', None)
        authorization = getattr(services, 'authorization', None)
        hosting_resolver = getattr(services, 'hosting_context', None)
        if not callable(getattr(identity_service, 'current_identity', None)) or not callable(
                getattr(authorization, 'authorize', None)) or not callable(hosting_resolver):
            raise RuntimeError('Core authorization services unavailable')

        identity = identity_service.current_identity()
        if identity is None or getattr(identity, 'authenticated', False) is not True:
            raise CoreAuthorizationDenied()
        role = getattr(identity, 'role', None)
        if role not in ('superadmin', 'client', 'customer', 'user'):
            raise CoreAuthorizationDenied()
        actor_type = 'superadmin' if role == 'superadmin' else 'user'
        if expected_actor_type and actor_type != expected_actor_type:
            raise CoreAuthorizationDenied()

        hosting = hosting_resolver(hosting_id)
        if hosting is None or getattr(hosting, 'hosting_id', None) != hosting_id:
            raise CoreAuthorizationDenied()
        client_resolver = getattr(services, 'client_context', None)
        client = client_resolver() if callable(client_resolver) else None
        if actor_type == 'user' and client is None:
            raise CoreAuthorizationDenied()
        # The Core owns the Superadmin override. Filer always requests its
        # declared permission and never substitutes a role-specific bypass.
        request = self._request(identity, client, hosting)
        decision = authorization.authorize(request)
        if getattr(decision, 'allowed', False) is not True:
            raise CoreAuthorizationDenied()

        owner = getattr(hosting, 'owner_account_id', None)
        access = getattr(client, 'access_account_id', None) if client is not None else owner
        delegated = getattr(client, 'delegated', False) if client is not None else False
        if actor_type == 'superadmin':
            access, delegated = owner, False
        if not isinstance(owner, str) or not isinstance(access, str) or not isinstance(delegated, bool):
            raise RuntimeError('Core returned invalid authorization context')
        actor_id = getattr(identity, 'subject_id', None)
        if not isinstance(actor_id, str) or not actor_id or len(actor_id) > 120:
            raise CoreAuthorizationDenied()
        # FileAccessContext's frozen Core contract uses a stable Superadmin
        # actor literal; user identities retain their validated subject ID.
        actor = 'superadmin' if actor_type == 'superadmin' else 'user:' + actor_id
        context = FileAccessContext(
            hosting_id=hosting_id, actor=actor, actor_type=actor_type,
            owner_account_id=owner, access_account_id=access,
            permission='superadmin' if actor_type == 'superadmin' else 'files:view',
            delegated=delegated)
        if delegated:
            delegation_id = getattr(decision, 'delegation_id', None)
            delegation = getattr(services, 'delegation', None)
            if (not isinstance(delegation_id, str) or not delegation_id or
                    not callable(getattr(delegation, 'revalidate', None)) or
                    delegation.revalidate(delegation_id) is not True):
                raise CoreAuthorizationDenied()
        return context

    def revalidate_file_read(self, context):
        current = self.authorize_file_read(context.hosting_id, context.actor_type)
        if current != context:
            raise CoreAuthorizationDenied()
        return current

    def hosting_label(self, hosting_id):
        # Core v1 exposes HostingContext identity/owner, not presentation labels.
        return hosting_id

    # Compatibility aliases for callers written against the first Filer adapter.
    authorize = authorize_file_read
    revalidate = revalidate_file_read
