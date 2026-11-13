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
read-only catalogue covers domains, user accounts, aliases, quotas, readiness,
advertised capabilities and mailing-list identity/status. The list view does
not request recipients. Enterprise-only tenants, stored telemetry, and SCIM
are outside the free-edition MVP.

Server endpoint configuration remains host-injected and restricted to the
current approved 47Flare Stalwart hosts. A generic endpoint/egress resolver and
per-customer list grants are Core contract gaps. Stalwart writes remain locked
by default; no live 1.1.0 lab is available, so JMAP behavior is verified only
with fixtures. Importing the distribution and initializing the plugin do not
contact Stalwart or run migrations. See `docs/maily-stalwart-compatibility.md`
for the capability matrix and test limits.
