"""Alias lifecycle use cases over the shared transactional engine."""
def create(provider, client_id, source, destination, idempotency_key):
    from .mail_lab_engine import manage_alias
    return manage_alias(provider,client_id,source,destination,idempotency_key,delete=False)


def delete(provider, client_id, source, destination, idempotency_key):
    from .mail_lab_engine import manage_alias
    return manage_alias(provider,client_id,source,destination,idempotency_key,delete=True)
