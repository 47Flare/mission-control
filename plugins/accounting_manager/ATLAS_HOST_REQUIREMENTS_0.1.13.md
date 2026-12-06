# Accounting Manager 0.1.13 — Atlas host review requirements

## Scope and action declarations

This candidate declares eight Assistant Actions, all bound to `accounting-manager.platform-billing` and `financial-ledger`:

| Action | Permission | Core operation / OAuth scope | Requested host confirmation floor |
| --- | --- | --- | --- |
| `receivables.list`, `receivables.aging`, `billing.summary` | `accounting:read` | `read` / `mcp:read` | `none` |
| `receivables.create` | `accounting:manage` | `create` / `mcp:write` | `sensitive` |
| `receivables.reverse` | `accounting:manage` | `update` / `mcp:write` | `destructive` |
| `payments.record` | `accounting:payments_manage` | `write` / `mcp:write` | `sensitive` |
| `payments.confirm_report`, `payments.reject_report` | `accounting:payments_manage` | `admin` / `mcp:admin` | `privileged` |

Confirmation classes are requested as host policy only. The manifest does not approve actions or confirmation classes. The plugin adapter keeps `approved_assistant_actions=()` and catalog execution disabled unless separately composed by the trusted host.

## Existing host capabilities used

- `core.plugin_storage` for the financial store.
- `core.service_entitlements` for numeric platform-billing limits.
- Resource Registry discovery for `financial-ledger`; host must approve `resource_read_types=("financial-ledger",)` separately.
- `core.account_context` and `core.resource_authorization` remain used by Dashboard provisioning/admin routes; OAuth action handlers use the host-installed `services.assistant_action_context` callback and its canonical `service_id` instead of creating browser-session grants.
- `core.events` for the existing plugin domain outbox.
- `context.services.audit` for sanitized operational audit events.

No new permission, service key, event, notification policy, task, port, or distribution wildcard is requested. The only Assistant Action service is `accounting-manager.platform-billing`; no cross-service fallback is valid.

## Handler guarantees and limits

Each handler receives `assistant_action_context` as an explicit dispatch-only kwarg. It checks plugin, action ID/version, capability, identity, selected client, canonical service ID and the opaque Registry ref; it does not read ambient state from `PluginServices` or receive a general authorization callback/service. `require_current()` is called before entitlement lookup, local ledger binding lookup, each Accounting domain read/write and the action audit. Reads use customer billing projections only. Writes reuse existing `AccountingService` transactional methods, local idempotency, domain audit and outbox.

Core's durable operation confirmation/receipt DB and the Accounting plugin store are independent. There is no distributed transaction. The plugin now persists a bounded receipt for `payments.confirm_report` and `payments.reject_report` in the same SQLite transaction as the corresponding report/payment mutation. A retry with the same tenant, ledger, action, actor, request digest and idempotency key returns the stored result; key reuse with a different request, actor or service binding conflicts. This prevents a second financial mutation when the handler is retried after a lost response.

This plugin receipt is not yet a Core receipt resolver. The current Core resolver API reconciles coordinator claims for host multi-target commands; the Accounting actions are ordinary resource-scoped actions and do not receive that private command handle. A Core crash after the Accounting transaction commits but before the Core action ledger records completion therefore remains `uncertain` and cannot yet be reconciled automatically through the Core broker. Do not describe the path as exactly-once or automatic Core reconciliation until Core exposes a receipt contract for resource-scoped actions keyed to the same durable operation.

## Test gate / current limitation

All tests must use an isolated Core action-state SQLite file and a separate disposable Accounting store with synthetic account, service and Registry rows. No external payment, customer notification or production/DEV ledger is used.

The Core snapshots available for validation do not currently provide one compatible composition:

- The operational Core snapshot (`codex/mcp-operational-expansion-01` at the reported `860e6eb`) exposes `register_notification_delivery_guard`, notification guard approval, `handler_context_scope`, and the durable receipt resolver registration API, but does not expose the `assistant_action_context` service used by this candidate's OAuth handlers.
- The separate action-context Core candidate exposes `assistant_action_context`, but its manifest parser rejects the current Accounting notification guard fields and its `PluginManager` has no notification guard registry. Its action tests therefore cannot stand in for the operational Core vertical.

The plugin now fails closed if a host lacks `register_notification_delivery_guard`; it still permits the Core's exact `notification_delivery_guard_not_approved` response so host policy can leave delivery disabled. On the operational Core snapshot, `manifest_from_mapping` accepts the candidate manifest with all eight actions and the guarded notification declaration. The action-context snapshot rejects that notification declaration before test setup. A complete green plugin/Core suite is blocked until Core publishes one composed handler-context + current notification-guard contract, and a standard resource-scoped receipt/reconciliation contract if automatic Core recovery is required. The MCP owner has proposed a single Core-owned leased handler context; this Accounting candidate has not yet been adapted to that final interface.

Local verification on this worktree: Accounting foundation/service suite 35/35; notification guard contract tests 3/3; explicit action-context contract tests 3/3 (including revocation before the second read and wrong/missing context); AST parse for seven changed Python files and `git diff --check` pass. The full `test_plugin_ui` suite was attempted against the action-context Core and fails during fixture setup because that parser rejects the notification guard fields; it is not reported as green. The broker vertical also remains blocked until the Core-owned explicit kwarg is implemented in a single current Core snapshot. No DEV, host allowlist, or real account data was used. Core's action policy is only a synthetic test fixture; the plugin adapter keeps the production allowlist empty, so host approval remains required.

Host approval, publication, action catalog activation and DEV installation are not requested by this candidate.
