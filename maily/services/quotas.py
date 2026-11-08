"""Quota read and change use cases over the shared transactional engine."""
def summary(client_id):
    from .mail_lab_engine import quota_summary
    return quota_summary(client_id)


def change(provider, client_id, address, idempotency_key, quota_bytes):
    from .mail_lab_engine import change_account
    return change_account(provider,client_id,address,idempotency_key,'quota',quota_bytes)


def set_client_limits(client_id, max_domains, max_mailboxes, total_bytes):
    from .mail_lab_engine import set_limits
    return set_limits(client_id,max_domains,max_mailboxes,total_bytes)
