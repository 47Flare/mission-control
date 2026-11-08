"""Stable public API for other modules; data access stays behind named ports."""
from __future__ import annotations

from .contracts import EmailMailbox, MailyServices
from .core_adapter import get_core


class PublicEmailAPI:
    """Resolve an explicitly authorized mailbox without exposing internal IDs.

    Consumers must obtain the actor and account context server-side. The
    returned DTO contains no client/database/Stalwart identifier or secret.
    """
    def __init__(self, services: MailyServices | None = None):
        self._services = services

    def resolve_authorized_mailbox(self, actor_id, owner_client_id, access_client_id,
                                   address, operation="view"):
        services = self._services or get_core()
        if (operation not in ("view", "manage") or not all(
                isinstance(value, str) and value for value in
                (actor_id, owner_client_id, access_client_id, address))):
            return None
        if not services.authorization.authorize_mailbox(
                actor_id, owner_client_id, access_client_id, operation):
            return None
        if not services.clients.is_active_account(owner_client_id):
            return None
        mailbox = services.repository.resolve_active_mailbox(owner_client_id, address)
        if not isinstance(mailbox, EmailMailbox):
            return None
        if not services.hosting.domain_email_authorized(owner_client_id, mailbox.domain):
            return None
        # Revalidate after repository access to close the revocation race.
        if not services.authorization.authorize_mailbox(
                actor_id, owner_client_id, access_client_id, operation):
            return None
        if not services.clients.is_active_account(owner_client_id):
            return None
        if not services.hosting.domain_email_authorized(owner_client_id, mailbox.domain):
            return None
        return mailbox
