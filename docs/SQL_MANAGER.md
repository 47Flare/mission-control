# Atlas SQL Manager

## Contract baseline

This package targets Plugin Contract v1.0, Core API 1.1.0 and Resource Registry v1, using the locally available `feature/atlas-resource-registry` snapshot at `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`. Fetching GitHub failed in this environment because the configured credential helper could not start, so the live remote HEAD could not be confirmed. The package is standalone and does not edit Core or another plugin.

## Current implementation

The wheel package declares the plugin entry point, PT/EN navigation, capabilities, service ID, `database` and namespaced SQL user resource types, plus declared relations. Identifiers and delegated privileges are validated in a UI-independent service layer. Mutating routes are POST-only and rely on Core authorization and its central CSRF guard. Deletion requires typing the exact database name in `confirm_name`. The plugin has no fallback connection, credentials, account-ID input, or SQL driver.

Provisioning runs only through the host-approved `sql-manager.sql` plugin port. The port must derive the active account from trusted Core context, validate service association/ownership/quota on every call, audit operations and use least-privileged SQL credentials. A missing port fails closed. No operation has been enabled against CT 247 or any real server.

## Resource Registry

Resource metadata is limited to opaque server ID, database/user name and optional measurable byte count. Do not register passwords, connection strings, SSH material or administrative credentials. `context.resources` is available only when the host injects an approved provider view; the current SDK has no generic persistent state or host-level server inventory adapter for this plugin. The host must approve any discovery scopes separately. Registry registration/reconciliation should follow successful backend operations and handle uncertain outcomes without blind retries.

## Known SDK gaps

- No plugin-owned persistent store or transaction/outbox contract.
- No typed SQL provisioning, server configuration, vault, quota reservation, SSH tunnel or connection testing port.
- No standardized server/account/hosting relations guaranteed to exist for this distribution; the server inventory is not automatically a SQL endpoint.
- No common phpMyAdmin broker, signon session exchange or safe remote discovery contract.
- No asynchronous job API for long-running reconciliation.

Until those host-owned adapters exist and are approved, server configuration, external connections, quotas, resource reconciliation, phpMyAdmin launch and actual DDL remain unavailable. Storage usage is informational only unless the server reports it; no MariaDB-enforced quota is claimed.

## Security boundary

The Core rechecks identity, active account, package/grant/deny and CSRF. The plugin adapter must additionally verify resource ownership and service state before each effect. A Registry lookup is discovery only. No client may choose account IDs or arbitrary network targets. SQL identifiers follow a conservative ASCII policy; values such as passwords must be bound/handled by a driver, never interpolated. Shared SQL users require account-scoped ownership checks before revoke/delete.

## Build and tests

Run `python -m unittest discover -s tests -p 'test_sql_manager*.py'`. Build offline with the exact `sdk/requirements-build.txt` tool versions into a directory outside the worktree. The synthetic tests never contact a SQL server. No real write, destructive test, DEV publication or merge was performed.
