# Servers Manager — Account Edge Command Handoff (local candidate)

## Compatibility and status

This candidate builds on Plugin Contract v1.0, Core API 1.1.0, and the
experimental typed `assistant_actions` surface in the current Servers Manager
candidate branch. Resource Account Edges v1 is still a local Core candidate
(`feature/resource-account-edges-v1`, code snapshot `0a5cae31`), not a published
or active host contract. This change does not declare or register an action,
change the manifest, activate a handler, publish a wheel, or connect to DEV.

## Internal façade

`InventoryApplication.execute_account_edge_command(*, command_id,
binding_digest, targets, action_id, action_version)` accepts a Core-minted
command ID, the Core-provided 64-character binding digest, the exact action ID
and version bound by Core, and a frozen typed target object. The closed local
mapping is `servers-manager.<resource_type>.associate_account` at version
`1.0.0` for the eight declared inventory resource types. Each maps internally
to the command kind `resource_account_edge.attach` and relation
`servers-manager.account-association.v1`. Unknown IDs, wrong versions, or an
action/type mismatch fail closed. Action ID/version and command kind are
persisted with the intent and checked again by the resolver. These local
candidate mappings do not approve or activate host actions.

The target shape currently matches the Core candidate's immutable source and
destination target DTOs. The source must identify a resource plus its current
resource/service/owner-edge revisions; the destination must identify an
account target and its service/edge revisions. Mutable objects, alternate
shapes, invalid slots and inconsistent account targets fail closed.

The host remains responsible for authorization and for minting the target DTO.
The facade does not treat the DTO's IDs as authority by themselves, and it
does not accept actor, account, target IDs, or `idempotency_key` from action
parameters. The Core binds the original idempotency key to `command_id` and its
canonical digest. The plugin additionally hashes the normalized action and
target payload so a reused command ID with altered targets conflicts even if
the supplied binding digest is accidentally unchanged.

The local SQLite transaction writes the command receipt and immutable outbox
intent together under `BEGIN IMMEDIATE`. The internal lookup is
`get_command_receipt(command_id, binding_digest, action_id, action_version)`;
the returned envelope omits the command ID and uses the Core resolver shape. A
missing command returns `None`. Matching commands return exactly
`{status, binding_digest}`; a digest, action, version, or payload disagreement
returns `{status: conflict, binding_digest: <Core-provided>}` without revealing
the stored digest. If status is `completed`, the envelope may also contain only
`result`. Identical replays return the same envelope. A command can be marked
`uncertain`; replay then continues to return `uncertain` and never dispatches
it automatically. Non-empty receipt rows from the earlier local candidate,
which did not persist action ID/version, are rejected as an ambiguous schema
migration instead of being assigned a new binding.

## Fail-closed boundary

This Servers Manager composition has no supported Core edge receipt adapter or
authorization-claim coordinator. For that reason the façade creates only a
local `pending` intent/outbox and reports
`core_receipt_reconciliation_required`. It does not call
`apply_resource_account_edge_handoff`, query the Core receipt, or mark the
command completed. There is no automatic outbox worker or retry path. A future
host coordinator must reconcile by the same `command_id`, verify the Core
receipt and digest binding, and implement the approved authorization
linearization/revocation gate before any completion or dispatch is added.

The local intent is not a Registry edge and does not change owner inventory,
account associations in Servers Manager, DNS, databases, hosts, or any external
provider. The separate Core Registry transaction remains non-atomic with this
plugin store; this candidate makes no cross-store atomicity claim.

## Validation

`tests/test_resource_account_edge_commands.py` uses only a temporary SQLite
database and immutable synthetic DTOs. It covers pending persistence, exact
replay, digest/target conflicts, crash/reopen recovery, uncertain no-retry,
atomic rollback if outbox insertion fails, and fail-closed target validation.
