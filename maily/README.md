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

Stalwart writes remain locked by default. Importing the distribution and
initializing the plugin do not contact Stalwart or run migrations.
