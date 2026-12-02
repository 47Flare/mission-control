# Servers Manager — Resource Account Edge Action (host-owned candidate)

## Compatibility and status

This candidate builds on Plugin Contract v1.0, Core API 1.1.0, and the
experimental typed `assistant_actions` surface. Atlas has approved a
Core-owned, request-bound capability exposed only in the active action context:
`resource_account_edge_command.apply()` with no arguments. The capability
applies the Core-minted edge handoff and Core remains the receipt/resolver
authority. This plugin change does not add `assistant_actions` to the manifest,
register actions, publish a wheel, or connect to DEV.

## Internal façade

`InventoryApplication.associate_registry_account_edge(...)` requires the
active Core action context, selected account, resource-scoped Registry ID,
Core command ID/binding digest, and host-minted multi-target authorization
object. It calls only the no-argument host capability; it never writes the
Servers Manager inventory, owner account list, local receipt tables, or local
outbox. The Core command claim binds the source resource, selected destination
account, service/revisions, exact action ID/version and confirmation result.

Candidate actions use IDs
`servers-manager.<resource_type>.associate_account` at version `1.0.0` for the
eight declared inventory types. Each is `scope=resource`, has the exact
`resource_type`, `effect=write`, `operation=admin`, `oauth_scope=mcp:admin`, and
a Registry `resource_ref`. The existing `associated` boolean is retained for
input compatibility, but only `true` is accepted; `false` is rejected before
the host capability is called. Detachment is not implemented.

The host provides the target DTO and authority; the plugin neither reconstructs
it nor accepts a destination account in action parameters. `resource_ref` must
equal the Core-resolved `resource_id`. Missing action context, missing
capability, mismatched resource, absent target binding, and malformed Core
receipts fail closed. The capability is invoked with zero arguments.

The public action result is the stable projection
`{resource_id, edge_id, edge_revision, reason_code}`. It omits command IDs,
binding digests, actor/client/family references and policy revisions. The host
receipt resolver for each enabled action must return the standard Core envelope
`{status, binding_digest, result}` and project exactly those same stable result
fields. The replay marker is intentionally excluded because a fresh apply
returns `replayed=false`, while receipt lookup may return `true`.

## Fail-closed boundary

The capability and receipt resolver must both be injected by the host. If the
capability is absent, the action is unavailable; the plugin does not fall back
to local account-list mutation or its older intent-only candidate tables. The
Core applies the Registry edge and owns its idempotent receipt/audit transaction.
An ambiguous transport outcome is resolved by the host against the same Core
command claim; the plugin never dispatches a second operation itself.

## Validation

The synthetic tests use a temporary plugin store and a frozen Core-receipt
fixture. They cover action metadata for each resource type, a no-argument
capability call, stable receipt projection, rejection of `associated=false`,
missing capability, and absence of local inventory/outbox mutation. They do
not simulate the host's actual capability injection or receipt resolver.
