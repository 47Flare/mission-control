# SFTP Manager package

Plugin entry point: `sftp_manager:create_plugin`. Read the repository-level `SFTP_MANAGER_INTEGRATION_CONTRACT.md` before host composition.

`SQLiteAccessRepository` stores access metadata in a separate plugin-owned file. The host must create a dedicated directory with mode `0700`, instantiate the repository using an absolute path, and explicitly call `initialize_schema()` during an approved setup/migration step. Plugin lifecycle never creates a database or schema. Schema v4 adds durable Core command receipt bindings and a sanitized create result; migration from v3 is additive. The database may contain public keys and non-secret access/receipt metadata; no private key or agent secret is stored.

Assistant create receipts are bound to Core `command_id` and `binding_digest`. A completed plugin receipt is replayable without another agent call. Pending or uncertain operations remain uncertain; this repository/agent contract cannot prove an operation outcome after a lost response and does not make create crash-recoverable.

The project still requires a host-owned Domainer resolver and authenticated SFTP agent. It does not configure system SSH or mutate a hosting server.
