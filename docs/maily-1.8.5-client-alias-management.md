# Maily 1.8.5: alias cliente com autorização por recurso

## Contrato Core utilizado

Maily 1.8.4 can display aliases read-only when both the mailbox and alias
domain are linked to the active account. The Stalwart JMAP adapter has an
`alias.create` / `alias.delete` primitive, but the client UI does not expose a
write action. The existing `/dashboard/email/accounts/<id>/aliases` mutation
route is a legacy Superadmin route and is not a client API.

The current Core `core.resource_authorization` contract is for administrative
Superadmin operations. Its facade derives the live identity from the request
and requires `role == "superadmin"` on both `authorize` and `revalidate`.
It cannot authorize an ordinary client session and must not be used by
impersonating a customer or by converting a client into a Superadmin.

Core API 1.1 already supports a resource-scoped permission request:
`AuthorizationRequest(identity, permission, client, resource_id, resource_type)`.
The client authorization provider derives the current identity/context and
calls the host permission store with the exact resource ID. No new Core port is
needed for this operation. Maily passes the current client identity/context
through its local `_CoreAuthorizationAdapter`, and also requires an active
Registry `get` for both mailbox and domain resources, an active `maily.email`
service association, current entitlements and the exact host-owned
`STALWART_WRITE_SCOPE` tuple.

The existing administrative write path remains restricted to its named
synthetic lab account. A separate client branch was added for alias-only
operations; it cannot authorize quota, password, suspension or deletion.
`OPERATIONAL_WRITES_ENABLED` and JMAP write flags remain false by default.
The client endpoint is registered, but returns the locked response until the
action-specific host write gates and exact host scope are configured.

The Core's Superadmin-only `core.resource_authorization` remains unchanged; it
is not used for client operations. For alias mutation, Maily validates both
resource IDs against active private association rows, then performs exact Core
`email:manage` authorization for `maily.mailbox` and `maily.domain`. It
revalidates the same links, permission, service and resource immediately before
JMAP mutation and after provider read-back. The existing remote operation
journal provides idempotency, pending-operation exclusion and audit state.
Only alias.create/alias.delete are accepted by the client-specific helper.
The alias domain must equal the mailbox's linked domain; the form cannot supply
account, service or Registry IDs.

## Fail-closed validation

Focused tests verify the Core adapter forwards exact resource IDs/types,
resource-scoped client authorization is re-evaluated, A/B and revoked-resource
denials fail closed, and the legacy Superadmin alias route cannot be reused by
clients. With default gates closed, no Stalwart provider call is made.

No Stalwart write, Core change, allowlist change or DEV deployment was made.
