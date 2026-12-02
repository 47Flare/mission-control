# Servers Manager — Resource Account Edge Action (host-owned candidate)

## Compatibility and status

This candidate builds on Plugin Contract v1.0, Core API 1.1.0, and the
experimental typed `assistant_actions` surface. Atlas has approved a
Core-owned, request-bound capability injected as a handler keyword:
`resource_account_edge_command.apply()` with no arguments. The capability
applies the Core-minted edge handoff and Core remains the receipt/resolver
authority. This plugin change does not add `assistant_actions` to the manifest,
register actions, publish a wheel, or connect to DEV.

## Internal façade

The association handler calls only the no-argument host capability. The Core
owns target authorization, selected destination, receipt/idempotency and
Registry mutation. The plugin does not write its inventory, owner account
list, local receipt tables or local outbox for this operation.

Candidate actions use IDs
`servers-manager.<resource_type>.associate_account` at version `1.0.0` for the
eight declared inventory types. Each is `scope=resource`, has the exact
`resource_type`, `effect=write`, `operation=admin`, `oauth_scope=mcp:admin`, and
a Registry `resource_ref`. The existing `associated` boolean is retained for
input compatibility, but only `true` is accepted; `false` is rejected before
the host capability is called. Detachment is not implemented.

Core binds the target and destination account into the capability; the plugin
does not receive target DTOs or accept a destination account in parameters.
`resource_ref` must equal the Core-resolved `resource_id`. Missing capability or
a mismatched resource reference fails closed. The capability is invoked with
zero arguments.

The capability returns only `{status: "associated"|"already_associated"}`.
The handler forwards that DTO unchanged. Command IDs, binding digests,
authorized-target IDs, actor/client/family references and policy revisions do
not enter the handler. Core owns the receipt resolver, replay and
reconciliation.

## Fail-closed boundary

The capability and receipt resolver are host-owned. If the capability is
absent, the action is unavailable; the plugin does not fall back to local
account-list mutation or a plugin-side queue. The Core applies the Registry
edge and owns its idempotent receipt/audit transaction. An ambiguous outcome
is resolved by the host against the same Core command; the plugin never
dispatches a second operation itself.

## Validation

The synthetic tests use a temporary plugin store and a host-capability DTO
fixture. They cover action metadata for each resource type, direct keyword
injection, no-argument invocation, unchanged result forwarding, rejection of
`associated=false`, missing capability, and absence of local inventory/outbox
mutation. They do not execute the host receipt resolver or Registry mutation.
