# Generic plugin host capabilities v1

Status: **implemented and tested on `feature/atlas-generic-plugin-host-capabilities`; not yet published to DEV**. This is an additive host extension to Plugin Contract v1.0 / Core API 1.1.0. It does not change manifest v1 or the Resource Registry schema. A plugin may use these APIs only when the trusted host source allowlists the capability.

## Host allowlist

Add the required generic keys to the host-owned `PluginSource.port_keys` / standalone catalog entry. For the current Ticker candidate, the keys are `core.plugin_storage` and `core.account_context`. These keys identify Core capabilities, not Ticker-specific APIs. Manifest metadata cannot approve itself. Without a key, the capability is absent and the plugin must fail closed.

```json
{
  "name": "ticker",
  "port_keys": ["core.plugin_storage", "core.account_context"]
}
```

The resource service lookup described below is exposed only through the provider-scoped `context.resources` view; it is not an unscoped administration API.

## Isolated plugin data

The host supplies `core.plugin_storage` as a provider. PluginManager calls `for_plugin(plugin_id)` before injecting it. A plugin receives only its own `SQLitePluginStorage`, with `connect()` and `transaction(mode="IMMEDIATE")`; it does not receive the provider, a path, or a connection to a Core/peer-plugin database.

```python
storage = context.services.plugin_ports["core.plugin_storage"]
with storage.transaction() as db:
    db.execute("CREATE TABLE IF NOT EXISTS plugin_records (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    db.execute("INSERT INTO plugin_records(id,payload) VALUES(?,?)", (record_id, payload))
```

The database is allocated lazily under the private standalone instance at `plugin-data/<plugin-id>/plugin.sqlite3`, with owner-only directory/file permissions. Opening it does not create domain tables or run migrations. The plugin owns its schema and must run explicit, versioned migrations under its own lifecycle/operation policy. Transactions commit on success and roll back on exceptions. Plugins must still partition rows by account and validate ownership; a private database isolates plugins, not tenants within one plugin. Deactivation/uninstall does not erase the data. Purge requires a separate host-approved operation.

No plugin may open `standalone.sqlite3`, `plugin-config.sqlite3`, `resource-registry.sqlite3`, or another plugin's data directory.

## Superadmin account context

The optional `core.account_context` capability is a callable `resolve(account_id) -> ClientContext | None`. It returns a context only if the current request has an authenticated Superadmin identity, the account is active, and Core authorizes `admin:accounts:view` for that account. All checks are repeated on each call. A client identity, an inactive/unknown account, an authorization failure, or a host lookup error returns `None`.

```python
resolver = context.services.plugin_ports["core.account_context"]
account_context = resolver(account_id)
if account_context is None:
    raise PermissionError("account context unavailable")
```

Do not build a `ClientContext` from a query/form field or from a plugin database. A resolved context is an operation-scoped authorization input; it does not grant the Superadmin a client session and must not be persisted.

## Resolve this plugin's service association

Resource Registry v1 now provides `context.resources.own_services(...)`. It returns only active service associations owned by this provider, with a safe projection including the public association `id` needed as `service_id`. It never returns service references, secrets, or other plugins' services.

For a client request, omit `context` and provide a permission declared by the plugin manifest; the Core uses the currently selected account and rechecks authorization. For a Superadmin operation, resolve the account first, then pass that returned context; Core re-resolves it and checks `admin:accounts:view` immediately before returning services.

```python
# Client request: the account comes from the current Core session.
services = context.resources.own_services(permission="ticker:manage")

# Superadmin request: resolve the target, then request only this plugin's services.
account = context.services.plugin_ports["core.account_context"](account_id)
if account is None:
    raise PermissionError("account context unavailable")
services = context.resources.own_services(context=account)
if not services:
    raise LookupError("no active service association")
service_id = services[0]["id"]
context.resources.register(account.access_account_id, service_id,
                           "ticket", external_ref, safe_metadata)
```

`own_services` is a read/lookup operation. It does not associate, activate, or provision a service. The host must have already associated an active service to the account. Registry `register` still validates that `service_id` is active, belongs to that account and is owned by this provider. Resource metadata must not contain personal content, message bodies, credentials, or tokens; store operational ticket data in the plugin's private store and register only a safe reference/metadata summary.

## Failure and security behavior

- Missing host key, inactive plugin, missing current identity/context, undeclared client permission, denied account authorization, foreign context, or unavailable account/service all fail closed.
- Host authorization is re-evaluated at lookup time. Discovery of a service/resource does not authorize the plugin's business operation; protect every route/job separately and re-check resource ownership and account scope.
- The Core does not know ticket schemas, message/outbox states, mailbox behavior, or migrations. This API adds no ticket feature to Core.
- Plugins run in the same Python process. These capabilities prevent accidental cross-database access by the supported API; they are not a security sandbox against malicious Python code.

## Synthetic integration coverage

`tests/test_plugin_storage.py` verifies per-plugin isolation, transactions, path validation, and PluginManager injection only for host-allowlisted sources. `tests/test_core_account_context.py` verifies Superadmin-only resolution, active-account checks, authorization denial, and fail-closed errors. `tests/test_core_resource_registry.py` verifies client selected-account scoping, Superadmin context resolution, own-provider-only service IDs, and denial of foreign context. `tests/test_standalone_composition.py` verifies standalone host wiring. The suite uses only synthetic data and local SQLite.
