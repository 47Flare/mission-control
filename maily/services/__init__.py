"""Domain capability boundaries over the single transactional journal engine.

These facades keep route consumers independent from engine function layout;
the engine remains the sole owner of reservations, idempotency and transitions.
"""
from . import domains, mailboxes, quotas, aliases, credentials, reconciliation

__all__=['domains','mailboxes','quotas','aliases','credentials','reconciliation']
