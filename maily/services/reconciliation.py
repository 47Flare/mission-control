"""Read-only reconciliation entry points; these functions never reissue writes."""
def reconcile(provider, operation_id):
    from .mail_lab_engine import reconcile
    return reconcile(provider,operation_id)
