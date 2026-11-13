# SFTP Manager package

Plugin entry point: `sftp_manager:create_plugin`. Read the repository-level `SFTP_MANAGER_INTEGRATION_CONTRACT.md` before host composition.

`SQLiteAccessRepository` stores access metadata in a separate plugin-owned file. The host must create a dedicated directory with mode `0700`, instantiate the repository using an absolute path, and explicitly call `initialize_schema()` during an approved setup/migration step. Plugin lifecycle never creates a database or schema. The database contains public keys only; no private key or agent secret is stored.

The project still requires a host-owned Domainer resolver and authenticated SFTP agent. It does not configure system SSH or mutate a hosting server.
