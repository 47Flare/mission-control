# SQL-Eler plugin

`plugins/sql_eler` is an independently packaged Database Manager plugin. The
manifest follows Core Plugin API v1 (`name`, `version`, `entrypoint`, `api_min`,
`api_max`, `dependencies`). Its canonical ID is `sql-eler`; the current API is
`1.1.0`; the entry point is
`sql_eler:create_plugin`; the host controls
discovery, allowlisting, compatibility, enablement and lifecycle through the
existing Core plugin manager. SQL-Eler does not create a second registry.

## Core contracts

The plugin implements `register(context)`, `initialize(context)` and
`shutdown(context)`. It registers its blueprint, `databases:view` permission
and menu item only through `PluginContext`. Core remains authoritative for
identity, authorization, client/hosting context, delegation and audit.

The current Core v1.1 `CoreServices` contract does not expose a database
catalog resolver. The host must inject a trusted callable catalog resolver
with `catalog_resolver(database_id, identity, client_context)` and a
`list_authorized(identity, client_context)` method into `create_plugin(...)`
(normally through the `PluginSource.loader` closure). It must return the
current server-side database association with
`database_id`, `owner_account_id`, `hosting_id`, `server_id` and `schema_name`.
The plugin will not register SQL routes when this resolver is missing. No
browser-supplied account, hosting, server or schema is treated as authority.

Authorization is constructed from Core `Identity`, `ClientContext`,
`HostingContext`, `AuthorizationRequest` and `AuthorizationDecision`. It checks
`databases:view` and revalidates the database association and any explicit
delegation before and after each read. The `AuditSink.emit(event, fields)` API
receives sanitized operation, actor, account, hosting, database, result and
timestamp fields only.

## Provider and safe defaults

Core's enabled plugin list is the sole plugin enablement switch. The namespaced
provider config defaults to `disabled`; therefore the plugin adds no routes or
menu by default. `mariadb_enabled` also defaults to false. Credential file
references are obtained through Core `SecretProvider.get_secret`; the returned
path is checked for file type, ownership and mode before parsing. Public CA
paths remain backend-only namespaced configuration. Merely having
credentials does not activate a connection. The driver import and connection
are deferred to an explicit provider operation.

The MariaDB provider remains internal to this distribution. It requires TLS
certificate and identity verification, minimum SQL privileges, a catalog
resolved schema, generated bounded SELECTs, validated identifiers, timeouts,
pagination and resource closure. There is no arbitrary SQL or write API. The
provider was laboratory-tested with PyMySQL 1.0.2 in G29-S; G31 did not contact
MariaDB or repeat those tests.

## Optional package and dependencies

Build from this directory. Python `>=3.11` is required; core package
dependencies are empty. Flask is an optional `web` extra and PyMySQL 1.0.2 is
an optional `mariadb` extra. Importing `sql_eler` does not import Flask,
PyMySQL, Core modules or other plugins, and opens no network connection.

Legacy repository-level import facades remain available. If the optional
`plugins.sql_eler` package is absent, they import successfully but raise the
controlled `SqlElerUnavailable` exception when a component is used.

## Lifecycle limitation

Core v1 supports disablement by omitting the plugin and restarting Core; it
does not support runtime unload. Standalone installation/removal is supported
by the Python package, but host catalog integration must be supplied by the
Inter/Core composition layer until Core publishes a catalog contract.
