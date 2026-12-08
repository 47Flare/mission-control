# SFTP Manager package

Plugin entry point: `sftp_manager:create_plugin`. Read the repository-level `SFTP_MANAGER_INTEGRATION_CONTRACT.md` before host composition.

`SQLiteAccessRepository` stores access metadata in a separate plugin-owned file. The host must create a dedicated directory with mode `0700`, instantiate the repository using an absolute path, and explicitly call `initialize_schema()` during an approved setup/migration step. Plugin lifecycle never creates a database or schema. Schema v4 adds durable Core command receipt bindings and a sanitized create result; migration from v3 is additive. The database may contain public keys and non-secret access/receipt metadata; no private key or agent secret is stored.

Assistant create receipts are bound to Core `command_id` and `binding_digest`. A completed plugin receipt is replayable without another agent call. If the mTLS create request loses its acknowledgement while the handler is still running, the service makes one read-only, server/action/access-bound query to the agent's durable operation ledger. It only continues local repository/Registry publication when that query proves the same operation was applied; it never resends the create request. Pending, absent, malformed, or mismatched operation receipts remain uncertain. A process crash after the remote effect but before local completion still requires a separately authorized reconciliation path and is not claimed as recovered by this change.

The project still requires a host-owned Domainer resolver and authenticated SFTP agent. It does not configure system SSH or mutate a hosting server.
