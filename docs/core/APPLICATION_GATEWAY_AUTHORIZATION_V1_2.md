# Application Gateway Authorization v1.2.0 — cumulative permissions

This additive extension introduces optional `required_permissions` on a host-owned target policy. Plugin Contract v1.0, Core API 1.1.0 and Resource Registry v1 remain unchanged. Existing policies that omit the field retain v1.1 behavior.

## Policy

`required_permissions` is an optional JSON array of unique permission identifiers. Every identifier must be declared by the resolved plugin manifest, and must differ from the primary `permission`. Invalid or undeclared values make startup/preflight fail closed. The loader does not infer permissions from target IDs or plugin names.

The Gateway checks the primary permission and every `required_permissions` value at initial launch, handoff redemption, and every protected HTTP request. Resource, account, session, service and plugin checks remain unchanged and are repeated as before. Revocation of any required permission blocks the next protected request and invokes the existing synchronous broker revocation hook.

Example for an explicitly authorized SQL write target:

```json
{
  "target_id": "sql-manager.database.write",
  "plugin_id": "sql-manager",
  "service_key": "sql-manager.sql",
  "permission": "sql-manager:sql-write",
  "required_permissions": ["sql-manager:view"],
  "resource_type": "database"
}
```

The SQL Manager manifest must declare both permission keys. This policy extension only validates Atlas authorization; the SQL broker still limits the temporary MariaDB principal to the selected database and the intersection of current SQL grants with its fixed privilege allowlist. The read target remains independent and read-only. Write access is never inferred from `manage`.

Preflight reports `required_permissions` per target and compares the exact candidate config, resolved manifest and selected/applied composition. Do not publish until preflight passes against the actual candidate artifacts.
