"""Domain lifecycle use cases; implementation remains in the shared journal engine."""
def create(provider, client_id, domain, idempotency_key):
    from .mail_lab_engine import create_domain
    return create_domain(provider,client_id,domain,idempotency_key)
