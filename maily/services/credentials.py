"""Credential operations; plaintext exists only at the operation boundary."""
def change(provider, client_id, address, idempotency_key, password):
    from .mail_lab_engine import change_account
    return change_account(provider,client_id,address,idempotency_key,'password',password)


def recover_explicitly(provider, client_id, operation_id, password, attempt_key):
    from .mail_lab_engine import recover_account_credential
    return recover_account_credential(provider,client_id,operation_id,password,attempt_key)
