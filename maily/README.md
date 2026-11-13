# 47Flare Maily

Installable plugin distribution for Mission Control Core API 1.1.0.

The plugin entry point is `maily.plugin:create_plugin`, also published in the
`47flare.core.plugins` entry point group. The host controls plugin
activation and supplies the `MailyServices` adapter through
`CoreServices.plugin_ports["maily"]`.

The wheel contains the Maily handlers, transactional engine, adapters, plugin
manifest and namespaced templates. It does not contain Dashboard root modules,
Core, Ticker, Support Center, credentials or operational data. Flask and
Requests are runtime dependencies; no Core or Ticker package is required.

The Stalwart adapter targets the documented 1.1.0 JMAP management API. Its
read catalogue covers domains, user accounts, aliases, quotas, readiness,
advertised capabilities and mailing-list identity. The JMAP write adapter
implements domain and mailbox creation and supported account updates behind
two closed operational flags. Mailbox creation uses a password-free operation
journal, rechecks the Core domain assignment before local association, and
offers read-only replay for uncertain outcomes. Mailing-list management is
global-superadmin only. It creates lists, replaces recipient sets and deletes a
list only after typed address confirmation. Recipient addresses are requested
only for that view while both write gates are enabled; the operation journal
keeps a hash of the requested set rather than member addresses. Lists are not
exposed to clients without a Core list grant/entitlement contract.
Domain creation and enable/disable use actor-keyed operation journals and
read-based reconciliation. A confirmed new domain is added to the Maily
catalogue without a client assignment; ownership and email service assignment
remain Core operations. Replaying an uncertain mutation uses the same key and
never resends the write. Domain deletion is global-superadmin only, requires
typing the exact domain, and blocks Core assignments, local accounts, remote
accounts, aliases and mailing lists. Deletion has its own journal; uncertain
replays check for the domain's absence without resending the delete.
Enterprise-only tenants, stored telemetry, and SCIM are outside the free-edition
MVP.

The manifest reserves `maily.domains.list`, `maily.mailboxes.list`, and
`maily.diagnostics.read` as descriptive `ai_actions` metadata for a future Kiki
integration. These actions have no handlers or executor. The typed
`assistant_actions` contract is experimental and is intentionally not exposed.

The manifest declares the Core plugin settings schema. At runtime Maily prefers
the host's plugin scoped `context.settings` view and keeps a fail closed
compatibility path for the earlier `CoreConfig` and `SecretProvider` contract.
The JMAP write workflows and opaque string IDs are covered by synthetic tests,
but no real write has been exercised against Stalwart 1.1.0. A superadmin route
for account quota, aliases, suspension, guarded deletion and password reset is
present. Operations use a separate actor-keyed journal with read-based
reconciliation; replaying an uncertain request does not resend it. Passwords
are never stored in that journal, and reset acceptance does not claim a tested
login. The operational flags remain false.
The generic plugin settings UI is now published in the standalone DEV Core,
but this Maily package has not been installed or activated there; its scoped
settings adapter has only been exercised against synthetic Core fixtures. The
published Plugin Contract does not provide isolated plugin storage. The
unpublished Atlas `core.plugin_storage` capability supplies a private SQLite
store and leaves versioned schema migrations to the plugin. Maily must move its
journals/catalogues to plugin-owned storage and replace SQL joins to Core tables
with authorized account/service ports before activation in that host. Do not
run the legacy schema initializer from `initialize` or requests.

Server endpoint configuration remains
restricted to the current approved 47Flare Stalwart hosts; a generic
endpoint/egress resolver and per customer list grants are still Core
integration gaps. Stalwart writes remain locked by default. No live 1.1.0 lab
is available, so JMAP behavior is verified only with fixtures. Importing the
distribution and initializing the plugin do not contact Stalwart or run
migrations. See `docs/maily-stalwart-compatibility.md` for the capability matrix
and test limits.

