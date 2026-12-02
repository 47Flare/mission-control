# Servers Manager — Account association command proposal v1

## Status

Design proposal only. No association Assistant Action is declared or registered, and no Registry edge handoff/receipt port is implemented by this plugin. `AuthorizedActionTargets` was not present in the inspected candidate worktrees `feature/mcp-plugin-action-context` (`4cad3d3`) or `feature/core-resource-auth-multiservice-01` (`65edf1f`); the former `PluginActionContext` carries one `ClientContext` and `resource_refs`, which cannot authorize a destination account. If Atlas has a newer isolated branch, its exact ref/API must be supplied and reviewed before wiring.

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

### Proposed host-minted target DTO shape

The following is the proposed typed contract shape for Atlas review, **not an API currently implemented in either branch**. It is an immutable Python value, not JSON supplied by MCP/browser. The plugin's current candidate declarations use one action ID per resource kind: `servers-manager.<kind>.associate_account` (`server`, `virtual_machine`, `container`, `hosting`, `site`, `directory`, `database_service`, `database`). Their shared declared capability is `servers-manager:inventory.associate`. `servers-manager.account.associate` is not a declared action ID and must not be used. `servers-manager.inventory.associate` was not found as an action declaration or checked-in host policy; it resembles neither the current per-kind action IDs nor the colon-delimited capability. Therefore the plugin-side canonical action IDs are the existing per-kind IDs, and the exact host confirmation policy must use the matching ID for each declared action. Do not register both naming schemes. All refs are canonical opaque IDs from Core; timestamps are UTC; resource/edge revisions are positive integers except an absent/revoked target edge may use expected revision `0`.

```text
AuthorizedActionTargetsV1 {
  schema_version: "1"
  plugin_id: "servers-manager"
  action_id: "servers-manager.<kind>.associate_account"
  capability: "servers-manager:inventory.associate"
  confirmation_ref: opaque string
  authorization_ref: opaque one-shot Core intent reference
  issued_at: UTC datetime
  expires_at: UTC datetime
  source: {
    resource_type: one of server, virtual_machine, container, hosting,
                   site, directory, database_service, database
    resource_id: canonical stable Registry resource ID
    provider_id: "servers-manager"
    provider_epoch: integer
    resource_revision: integer
    account_ref: source account ref
    edge_id: source Registry edge ID
    edge_revision: integer
    service_association_ref: active source service association ID
    service_version: opaque Core version token
  }
  destination: {
    account_ref: Core-selected destination account ref
    edge_id: optional existing revoked destination edge ID
    expected_edge_revision: 0 or current revoked-edge revision
    service_association_ref: active destination service association ID
    service_version: opaque Core version token
  }
  policy_revision: opaque Core policy revision
  grant_ref: opaque exact Resource Authorization grant reference
}
```

The host binds actor/session/OAuth family, action, confirmation, source resource and source/destination accounts to the opaque authorization/confirmation references; the plugin must not recreate or infer those bindings. `core_account_services` currently has no integer revision column. Until Core adds one, `service_version` should be an opaque Core-generated compare token derived from the exact association row (`id`, account, catalog service, plugin, status and `updated_at`) and recomputed at apply time; it must not be a client timestamp. The active source edge is retained. The host rejects a destination that already has an active edge (the command may then return an already-associated idempotent result) or a target service/edge version that changed.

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
| `expected_source_edge_revision`, `expected_target_edge_revision` | Optimistic versions of the source and destination account edges; target can be absent (revision 0) or revoked. |
| `source_service_association_ref`, `expected_source_service_version` | Exact active source service binding and Core version token. |
| `target_service_association_ref`, `expected_target_service_version` | Exact active destination service binding and Core version token. |
| `state`, `core_receipt_ref`, timestamps | Durable lifecycle and reconciliation state. |

The proposed versioned handoff event is `servers_manager.resource_account_edge.v1`, with `event_id=command_id`, the exact per-kind `action_id`, `operation=attach`, canonical Registry resource ID, source and destination account/service-association references, expected resource/source-edge/target-edge revisions, source/target service version tokens, and an opaque Core authorization-intent reference bound to this command. It contains no endpoint, credentials, host command, or arbitrary Registry metadata. The host owns delivery and Registry projection; the plugin must not call Registry APIs with a destination `account_id` or mutate Registry storage.

Proposed event payload:

```json
{
  "schema_version": 1,
  "event_id": "<command_id>",
  "event_type": "servers_manager.resource_account_edge.v1",
  "action_id": "servers-manager.hosting.associate_account",
  "capability": "servers-manager:inventory.associate",
  "operation": "attach",
  "resource": {
    "resource_id": "<canonical_registry_id>",
    "resource_type": "hosting",
    "provider_id": "servers-manager",
    "provider_epoch": 1,
    "expected_revision": 7
  },
  "source": {
    "account_ref": "<opaque_account_ref>",
    "edge_id": "<source_edge_id>",
    "expected_edge_revision": 2,
    "service_association_ref": "<source_service_ref>",
    "expected_source_service_version": "<opaque_core_version_token>"
  },
  "destination": {
    "account_ref": "<opaque_account_ref>",
    "edge_id": null,
    "expected_edge_revision": 0,
    "service_association_ref": "<target_service_ref>",
    "expected_target_service_version": "<opaque_core_version_token>"
  },
  "authorization_ref": "<opaque_core_intent_ref>"
}
```

The event is authenticated by host composition and linked to the persisted Core intent; it is not a bearer grant. Core deduplicates by `event_id` and payload digest and returns a receipt through the host-owned status port. That port and producer are absent today.

The Core-side association projection must return a typed receipt containing `command_id`, `status`, canonical `resource_id`, stable `edge_id`, new edge revision, and a stable reason code. Resource metadata revision remains unchanged by an account-edge change. Receipt lookup by `command_id` is required for recovery. The precise Core port/event consumer is not present in the inspected candidate and requires Atlas to publish it before implementation can be connected.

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

## Registry account edge contract required

The current authoritative Resource Registry implementation is branch `feature/atlas-resource-registry` at `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`, clean and in sync with its origin. The published contract is [PLUGIN_RESOURCE_DISCOVERY.md](core/PLUGIN_RESOURCE_DISCOVERY.md), Resource Registry v1 (`atlas-resource-registry-798cde5`). It exposes `register`, `update(expected_revision)`, `invalidate`, `relate`, `unrelate`, `discover`, `get`, `related`, and `discover_services`. There is no account-edge attach/detach API, versioned association event, or command receipt lookup in that branch. The current database resource row has a single `account_id`; the v1 discovery/query model scopes to it.

Atlas has selected an explicit many-to-many edge, not transfer of the Registry resource's `account_id`. The Core-owned table/aggregate should be equivalent to `core_resource_account_edges`:

| Field | Contract |
|---|---|
| `edge_id` | Opaque stable identity for the `(resource_id, account_ref)` association. |
| `resource_id` | Existing canonical resource ID; unchanged when accounts are added/removed. |
| `account_ref` | Core account reference receiving visibility. |
| `service_association_ref` | Active exact service binding authorizing the provider's resource in that account. |
| `status` | `active` or `revoked`; retain revoked edges for history. |
| `revision` | Monotonic compare-and-swap revision for this edge. |
| `provenance` | Allowlisted provider, command/receipt ID, and sanitized actor/source; no free-form payload. |
| timestamps | Core-recorded creation/update times. |

Uniqueness is `(resource_id, account_ref)`; a repeated attach is idempotent, and reactivation increments edge revision. The original source edge remains active. Removing an account is a separate authorized detach command and never implicitly transfers or deletes the resource.

Resource Registry discovery and `get` must authorize the active edge for the selected account and active service association, in addition to provider/resource status and permissions. `related` must check that the source and every returned target have active edges for that same account. Provider epoch invalidation makes edges unavailable to discovery while retaining history. This permits one canonical `resource_id` with account-scoped visibility without changing the resource identity.

The current Registry v1 implementation does not have this edge aggregate: `core_resources` still has a single `account_id`, and `register(account_id, ...)` is account-scoped. The host must add the edge model, host-only projection/receipt port, versioned event consumer, and account-scoped discovery semantics. The plugin will not emulate edges by copying resources or changing Registry IDs.

## Synthetic acceptance tests

Use only a temporary InventoryStore and accounts A/B. The new end-to-end tests are gated on the Core target type and host handoff port above:

- An authorized target attaches A-owned resource to B without removing A; both accounts resolve the same stable Registry `resource_id` through distinct active edge IDs; local resource ID and operational host fields remain unchanged.
- A resource ref from another provider, wrong source account, inactive resource, or incompatible parent is rejected before intent creation.
- Missing target object, wrong resource/account pair, wrong service association, and target proof from another action fail closed.
- Same key/payload replay returns one command receipt and creates one association edge/outbox event; same key/different destination conflicts.
- A stale resource/edge revision or changed source/target service version token conflicts without changing local association or Registry state.
- Core rejects after grant revocation/expiry: state becomes `revoked`; local active associations remain unchanged.
- Core applies event but response is dropped: state is `uncertain`; receipt lookup/restart recovery completes local state once, with no second Registry effect.
- Failure before local intent commit leaves no receipt/outbox; failure after Core acceptance but before local finalize recovers from the Core receipt.
- Removing B is a separate authorization and command; it leaves A's association intact and is not triggered by retry/timeout.
- A/B discovery after completion shows the same canonical resource only through each account's active edge; no account or metadata cross-leak.

Existing plugin tests cover scoped account updates, dependency validation, transaction rollback, outbox retry, and generic action receipt conflict/replay. They do not prove this Core multi-target handoff, acceptance receipt, or revocation protocol.
