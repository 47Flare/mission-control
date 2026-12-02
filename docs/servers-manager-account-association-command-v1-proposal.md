# Servers Manager — Account association command proposal v1

## Status

Design proposal only. No association Assistant Action is declared or registered, and no Registry mutation/event port is implemented by this plugin. The Core candidate inspected at the current worktree does not yet expose `AuthorizedActionTargets`; its `PluginActionContext` carries one `ClientContext` and `resource_refs`, which cannot authorize a destination account.

This command is additive: it attaches a resource to a destination account and preserves every existing account association. It is not a transfer and never changes the resource's host, parent, endpoint, or operational configuration.

## Plugin command boundary

The eventual application operation should be:

```text
InventoryApplication.associate_account(
    *, action_context, authorized_targets, idempotency_key
) -> AssociationCommandReceipt
```

`authorized_targets` must be a host-minted `AuthorizedActionTargets` instance supplied through the active Core action context. It must not be reconstructed from tool parameters or caller-provided mappings. The Core confirmation screen selects and binds the destination account outside the business parameters. The plugin obtains actor and account authority only from the verified context.

The business input identifies the source resource by canonical Registry reference. The plugin resolves it only through the account-scoped local Registry mapping `(resource_type, registry_resource_id, source_account_ref)`. It rejects missing, ambiguous, inactive, wrong-provider, or mismatched local references. The target account and its service association come only from the Core-minted target object.

The Core target proof must bind, at minimum:

- action and confirmation identity, actor/session/family, policy revision, short expiry, and one-shot status;
- canonical resource type and Registry `resource_id`, active provider/epoch, expected resource revision;
- source account reference and active service-association reference/revision;
- destination account reference and active `servers-manager.inventory` service-association reference/revision;
- explicit authorization for the resource and both account scopes, with the exact source/destination pair.

The Core revalidates these facts immediately before accepting the intent. The handler must fail closed if the target object is absent, expired, consumed, revoked, or does not bind the exact resource/source/destination tuple.

## Local intent and Core handoff

Use an additive plugin table `account_association_commands` and outbox row in the same plugin SQLite transaction. Suggested command fields:

| Field | Meaning |
|---|---|
| `command_id` | Stable opaque command/receipt ID; also the Core idempotency key. |
| `payload_hash` | Hash of canonical action, resource ref, source/destination refs, target service ref, and expected revisions. |
| `resource_type`, `local_resource_id` | Internal source mapping; never exposed as a substitute for the canonical Registry ID. |
| `registry_resource_id` | Canonical existing Registry resource ID. |
| `source_account_ref`, `destination_account_ref` | Core-bound references; private local persistence only. |
| `expected_resource_revision` | Optimistic Registry revision from the authorized target proof. |
| `expected_association_revision` | Optimistic version of the account-membership edge set. |
| `target_service_association_ref`, `expected_service_revision` | Exact active destination service binding from Core. |
| `state`, `core_receipt_ref`, timestamps | Durable lifecycle and reconciliation state. |

The proposed versioned handoff event is `servers_manager.resource_account_association.v1`, with `event_id=command_id`, `operation=attach`, the canonical Registry resource ID, destination account/service references, expected resource/association/service revisions, and the authorization/confirmation binding. It contains no endpoint, credentials, host command, or arbitrary Registry metadata. The host owns delivery and Registry projection; the plugin must not call Registry APIs with a destination `account_id` or mutate Registry storage.

The Core-side association projection must return a typed receipt containing `command_id`, `status`, canonical `resource_id`, new resource/association revisions, and a stable reason code. Receipt lookup by `command_id` is required for recovery. The precise Core port/event consumer is not present in the inspected candidate and requires Atlas to publish it before implementation can be connected.

## State and recovery protocol

The operation is a two-system saga, not a distributed transaction:

1. A local transaction records the command intent, idempotency/payload digest, and outbox event. It does not expose the new account association as active.
2. The host-owned Core consumer validates the signed target proof, active grants/services, exact tuple, and expected revisions, then applies the Registry association idempotently and returns a receipt.
3. On an accepted Core receipt, a local transaction adds the target account edge, increments the association revision, writes the normal inventory audit outbox, and marks the command `completed`.
4. If the process crashes between steps 2 and 3, retry first queries the Core receipt by `command_id`; it finalizes local state from the accepted receipt without reapplying the Registry effect.

Allowed states: `pending`, `completed`, `conflict`, `revoked`, `uncertain`, `failed`. A timeout after handoff is `uncertain`, never success. `uncertain` must not reissue the effect blindly: reconcile by receipt lookup. Same idempotency key and same payload returns the existing receipt; same key with a different payload is `idempotency_conflict`. A revision mismatch is `conflict` and requires a fresh read, target proof, and user confirmation. A revoked/expired authorization before Core acceptance leaves local active associations unchanged and marks the command `revoked`.

If Core accepted but the acknowledgement was lost, the Core receipt is authoritative; exact receipt replay is safe. Revocation after acceptance does not erase the accepted association silently: removal is a separate authorized command and must not be inferred from a failed retry.

## Resource validation rules

The local application validates resource ownership and parent/service compatibility before creating the intent. Current store invariants remain authoritative, including account-compatible host/hosting/service/site relationships and dependency guards. For an additive association, the destination must also be authorized for each required parent relationship. No host migration or operational action is part of this command.

Current Registry v1 stores one `account_id` on each resource and uniquely keys registration by account/provider/type/epoch/external ref. Its current `register(account_id, ...)` therefore creates a different Registry resource ID for another account; it cannot express the requested stable `resource_id` with multiple account associations. Atlas must add a Core-owned association edge/projection model and account-scoped discovery semantics before this proposal can claim a stable cross-account Registry ID. The plugin will not work around this by copying or rewriting Registry IDs.

## Synthetic acceptance tests

Use only a temporary InventoryStore and accounts A/B. The new end-to-end tests are gated on the Core target type and host handoff port above:

- A authorized target attaches A-owned resource to B without removing A; local resource ID and operational host fields remain unchanged.
- A resource ref from another provider, wrong source account, inactive resource, or incompatible parent is rejected before intent creation.
- Missing target object, wrong resource/account pair, wrong service association, and target proof from another action fail closed.
- Same key/payload replay returns one command receipt and creates one association edge/outbox event; same key/different destination conflicts.
- A stale resource, service, or association revision conflicts without changing local association or Registry state.
- Core rejects after grant revocation/expiry: state becomes `revoked`; local active associations remain unchanged.
- Core applies event but response is dropped: state is `uncertain`; receipt lookup/restart recovery completes local state once, with no second Registry effect.
- Failure before local intent commit leaves no receipt/outbox; failure after Core acceptance but before local finalize recovers from the Core receipt.
- Removing B is a separate authorization and command; it leaves A's association intact and is not triggered by retry/timeout.
- A/B discovery after completion shows only the intended authorized association; no account or metadata cross-leak.

Existing plugin tests cover scoped account updates, dependency validation, transaction rollback, outbox retry, and generic action receipt conflict/replay. They do not prove this Core multi-target handoff, acceptance receipt, or revocation protocol.
