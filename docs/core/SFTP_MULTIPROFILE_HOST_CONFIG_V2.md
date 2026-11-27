# SFTP Manager host configuration v2

This change extends the host-owned Core adapter only. It does not change the
SFTP Manager or Servers Manager contracts, create an agent, or modify the
private DEV configuration.

## Compatibility

The loader continues to accept `format: 1` with the original fixed
`sharedhost-demo6-dev` / `demo6-dev` projection. It normalizes that legacy
configuration in memory to one agent and one profile. The existing private
configuration therefore needs no migration and the existing demo6 binding is
unchanged.

## v2 shape

`format: 2` keeps the existing `bindings` array and changes `agent_config` to:

```json
{
  "agents": {
    "agent-id": {
      "control_endpoint": "https://10.50.0.102:9443",
      "profiles": {
        "administrative-profile-ref": {
          "hosting_id": "agent-profile-id",
          "registry_server_ids": ["registry-server-id"],
          "registry_hosting_ids": ["registry-hosting-id"],
          "endpoint": "192.168.1.102",
          "port": 2222,
          "host_key_fingerprint": "SHA256:<pinned-key-fingerprint>",
          "capabilities": ["sftp", "public_key_auth", "restricted_account"]
        }
      }
    }
  }
}
```

Each existing binding must match an explicitly configured agent/profile and
must match its Registry server ID, Registry hosting ID, agent hosting ID,
listener endpoint, port, host-key fingerprint and capability set. Account,
hosting and server IDs remain an explicit tuple in `bindings`; the official
Servers Manager resolver revalidates current identity, account context,
Registry resources/relations and permission on every resolution.

The loader permits at most 16 agents, 32 profiles per agent and 128 bindings.
Control endpoints must be HTTPS on private IP literals. Listener endpoints
must be private IP literals. Unknown fields, duplicate bindings, unknown
agent/profile references, mismatched Registry identities and unapproved
capabilities fail closed. The endpoint and credential material remain
host-owned; callers cannot supply or select either.

## Deployment note

The current private DEV file remains format 1 and still has only the demo6
agent/profile/binding. A second agent, profile and synthetic Registry binding
must be provisioned separately by the SFTP/host operator after this Core
support is published. No second agent was contacted or configured by this
change.
