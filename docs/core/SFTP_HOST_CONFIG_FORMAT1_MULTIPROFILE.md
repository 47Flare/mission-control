# SFTP host configuration — multiple profiles in format 1

This Core change keeps the private `sftp-manager-host.json` format at version 1
and removes the parser's fixed single-profile assumption. `agent_config.hostings`
is an explicit host-owned allowlist of up to 32 profile references:

```json
{
  "server_id": "sharedhost-demo6-dev",
  "hostings": {
    "demo6-dev": {"hosting_id": "demo6"},
    "synthetic-b": {"hosting_id": "synthetic-b-agent-hosting"}
  }
}
```

Each binding must point to one configured `administrative_ref` and use exactly
that profile's `hosting_id` as `agent_hosting_id`. A binding carries the
explicit Registry tuple `account_id`, `hosting_id`, and `server_resource_id`;
the Servers Manager's `RegistryValidatedSftpTargetResolver` still checks the
current account context, active Registry resources, parent-hosting relation,
and permission for every resolution. Unknown profiles, duplicated agent-side
hosting IDs, malformed references, and cross-account/resource tuples are
rejected or fail closed at Registry resolution.

The existing `demo6-dev` profile, endpoint, listener port, fingerprint and
capability pin remain unchanged. A second profile must be added by the SFTP
host operator together with its exact synthetic Registry binding; this code
change does not edit the private DEV configuration or create SFTP access.
