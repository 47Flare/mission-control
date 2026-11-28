# Servers Manager 1.5.10 — MC-SERVERS-CUSTOMERS-02 follow-up

- Plugin: `servers-manager`
- Branch: `feature/servers-manager`
- Version: `1.5.10`
- Wheel: `47flare_servers_manager_plugin-1.5.10-py3-none-any.whl`
- SHA-256: `b1ead33b0cc701ec9e3cfd7c25fd8cbbf74c086874bab3bdbef89940c6129b45`

This patch clarifies that `synced` is the plugin's local Registry outbox state, while the Core account page reports the effective Registry projection. Registry IDs in details are labelled as the latest known by Servers Manager. No inventory or Core data was changed.

The 49 plugin tests pass. A clean venv installation confirmed the entry point/factory, manifest 1.5.10 and `pip check`. The 1.5.9 update is currently installed in DEV; upgrade using the MC-DEVOPS-01 deploy command with predecessor `1.5.9`, after publishing this commit. The executor will create the new backup and rollback record.

Known DEV observation: synthetic account B shows the correct server–hosting resources and relation in the Core account projection, but their effective status is `Indisponível`; the plugin's local outbox has no pending work. This is not reconciled by the plugin because the supported plugin contract does not expose the Core effective provider/epoch state. Diagnose through the host-owned Registry/Plugin Manager. No inventory writes are part of this handoff.
