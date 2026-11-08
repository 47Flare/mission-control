"""Mailbox lifecycle use cases over the transactional Email engine."""
def create(provider, client_id, address, domain, quota_bytes, idempotency_key, password=None):
    from .mail_lab_engine import create_account
    return create_account(provider,client_id,address,domain,quota_bytes,idempotency_key,password=password)


def delete(provider, client_id, address, idempotency_key, *, confirmed=False):
    from .mail_lab_engine import delete_account
    return delete_account(provider,client_id,address,idempotency_key,confirm=confirmed)
