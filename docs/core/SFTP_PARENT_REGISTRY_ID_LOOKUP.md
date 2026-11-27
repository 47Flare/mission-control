# SFTP parent Registry ID lookup

The Core exposes a read-only Superadmin endpoint for the parent server of an
active SFTP hosting resource:

```http
GET /dashboard/admin/core/accounts/{account_id}/infrastructure/sftp-parent/{hosting_registry_id}
```

The caller must have an authenticated Superadmin session and Core account
administration authorization. Core resolves the selected active account using
the approved `core.account_context` port, then uses the active SFTP Manager's
scoped Resource Registry view with `sftp-manager:view` to read the hosting,
discover parent `server` resources, and verify the
`servers-manager.server.hosts_hosting` relation. The Registry revalidates the
account context, grants, approved resource/relation scopes, provider and service
state, and records the administrative read in its audit log.

On success the response contains only:

```json
{"parent_server_registry_id":"res_…"}
```

Responses are `no-store`. Missing or foreign resources return 404; denied
authorization returns 403; unavailable Registry/provider returns 503; an
ambiguous parent relation returns 409. This endpoint does not accept a local
Servers Manager ID, change Registry resources, or expose the ID to client
sessions.
