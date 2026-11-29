# Generic plugin host capabilities v1

> Estado desta branch abaixo é histórico. Extensões podem ter sido publicadas desde a redação; consulte [`../ECOSYSTEM_GUIDE.md`](../ECOSYSTEM_GUIDE.md), a release atual e a allowlist host-owned antes de declarar disponibilidade.

The contract details for storage, account directory, scheduler, and events are maintained in [PLUGIN_HOST_INFRASTRUCTURE_V1.md](PLUGIN_HOST_INFRASTRUCTURE_V1.md). This file describes implementation state at its original snapshot, not the current runtime.

Status: baseline capabilities were implemented on `feature/atlas-generic-plugin-host-capabilities` (commit `59f77b6`). This branch adds generic administrative account discovery, declarative service-key resolution, and role-scoped navigation/backend guards. These additions are implemented and tested here; they become available to DEV plugins only after publication and host catalog allowlisting. Plugin Contract v1.0 / Core API 1.1.0 remain compatible; Resource Registry v1 storage schema is unchanged.

## Host allowlist

Add only required generic keys to the host-owned `PluginSource.port_keys` / standalone catalog entry. Keys identify Core capabilities, not plugin-specific APIs. Manifest metadata cannot approve itself. Without a key, the capability is absent and the plugin must fail closed.

```json
{
  "name": "example-plugin",
  "port_keys": ["core.plugin_storage", "core.account_context", "core.account_directory"]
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

For the additive Resource Registry read-context extension, pass this exact returned object as `context=` to `discover`, `get`, `related`, or `discover_services`. The Registry re-resolves it and checks account-scoped admin authority and host resource scopes on every operation. See [`PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`](PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md); this does not broaden writes or client behavior.

## Resolve this plugin's service association

Resource Registry v1 provides `context.resources.own_services(...)` and `resolve_service_id(service_key, ...)`. Both resolve only active service associations owned by this provider, with a safe projection including the public association `id` needed as `service_id`, and declarative `service_key`. Neither returns service references, secrets, nor other plugins' services. `resolve_service_id` accepts only a service key declared in this plugin's manifest, returns the concrete association ID or `None` if the declared service is not associated, and fails closed on ambiguous matches.

For a client request, omit `context` and provide a permission declared by the plugin manifest; the Core uses the currently selected account and rechecks authorization. For a Superadmin operation, resolve the account first, then pass that returned context; Core re-resolves it and checks `admin:accounts:view` immediately before returning services.

```python
# Client request: the account comes from the current Core session.
services = context.resources.own_services(permission="ticker:manage")
service_id = context.resources.resolve_service_id(
    "example-plugin.inventory", permission="example-plugin:manage")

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

`own_services` and `resolve_service_id` are read/lookup operations. They do not associate, activate, or provision a service. The host must have already associated an active service to the account. Registry `register` still accepts the existing concrete `service_id` argument and validates that it is active, belongs to that account and is owned by this provider. This preserves existing callers. Resource metadata must not contain personal content, message bodies, credentials, or tokens; store operational data in the plugin's private store and register only a safe reference/metadata summary.

## Administrative account directory

The host may allowlist `core.account_directory`. It is scoped by PluginManager with `for_plugin(plugin_id)`. The plugin calls `list_active()` to receive only `{id, name}` for active accounts. Each call rechecks the authenticated Superadmin identity and `admin:accounts:view` authorization; clients and denied admins receive `PermissionError`. The endpoint does not expose memberships, user data, inactive accounts, service references or secrets. It is a discovery/select-list helper, not permission to operate on an account. Operations still require an operation-scoped `core.account_context` and the normal per-request checks.

## Superadmin-only navigation

Manifest v1 navigation entries may add an optional `roles` list containing `client` and/or `superadmin`; omitting it preserves the previous behavior. A Superadmin-only page declares `"roles": ["superadmin"]`. Plugin registration must repeat the same role list. The Core filters that entry out of client navigation and returns HTTP 403 for a client request to the registered page endpoint, even if its route policy is `core:authenticated`. Keep explicit route permissions and backend checks; navigation filtering is not authorization. Apply equivalent role checks to any additional page or API endpoints the plugin exposes.

```json
{"key":"example.admin","path":"/example/admin",
 "label":{"pt":"Administração","en":"Administration"},
 "permission":null,"roles":["superadmin"]}
```

## Failure and security behavior

- Missing host key, inactive plugin, missing current identity/context, undeclared client permission, denied account authorization, foreign context, or unavailable account/service all fail closed.
- Host authorization is re-evaluated at lookup time. Discovery of a service/resource does not authorize the plugin's business operation; protect every route/job separately and re-check resource ownership and account scope.
- The Core does not know ticket schemas, message/outbox states, mailbox behavior, or migrations. This API adds no ticket feature to Core.
- Plugins run in the same Python process. These capabilities prevent accidental cross-database access by the supported API; they are not a security sandbox against malicious Python code.

## Synthetic integration coverage

`tests/test_plugin_storage.py` verifies per-plugin isolation, transactions, path validation, and PluginManager injection only for host-allowlisted sources. `tests/test_core_account_context.py` verifies Superadmin-only resolution, active-account checks, authorization denial, and fail-closed errors. `tests/test_core_resource_registry.py` verifies client selected-account scoping, Superadmin context resolution, own-provider-only service IDs, and denial of foreign context. `tests/test_standalone_composition.py` verifies standalone host wiring. The suite uses only synthetic data and local SQLite.
