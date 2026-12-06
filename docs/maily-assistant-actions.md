# Maily assistant actions — Core candidate integration

**Maily package:** 1.8.3 (local candidate)
**Core reference:** `feature/mcp-plugin-action-context` at `4cad3d3`
**Status:** local and synthetic only; not published or enabled in DEV.

## Read actions

Typed handlers cover active domain and mailbox inventories and domain diagnostics. Core exposes only actions in its host-owned allowlist (or an explicitly enabled catalog); declarations alone grant nothing. Read handlers use the broker-supplied `ClientContext`, resolve active `own_services()`, filter observations through active Maily links and recheck associations after the Stalwart read. Results are bounded and omit secrets, remote IDs and full DNS contents.

## Write action candidates

The manifest declares six candidates with `email:manage`, service `maily.email`, canonical `maily.mailbox` resource references and mandatory Core confirmation:

| Action | Maily operation | Restriction |
|---|---|---|
| `mailbox.quota` | quota update | exact associated mailbox; live limits rechecked |
| `mailbox.suspend` / `mailbox.reactivate` | mailbox state | exact associated mailbox |
| `mailbox.alias.create` / `mailbox.alias.delete` | alias add/remove | alias must share the mailbox domain |
| `mailbox.delete` | guarded delete | existing usage/alias checks remain |

Handlers use Core's host-minted `services.assistant_action_context`; Maily's own ContextVar authority path was removed. Before the operation and again after the live inventory/limit read, the handler rechecks Core identity, selected account, action ID, service ID, host confirmation policy, exact mailbox reference, authorization callback and entitlement callback. Core's callbacks revalidate OAuth-family/session state, permissions and resource grants. The service entitlement adapter also obtains current limits through Core's request-scoped entitlement port. The Maily operation journal retains idempotency and reconciliation; idempotency keys are hashed before persistence. No credentials are action parameters.

The assistant path is not pinned to the M6.3 demo account or domain. It can act only on an active Maily association that the current Core action/resource policy authorizes. Existing web routes retain the separate M6.3 lab scope and their existing permission checks. Global Stalwart write flags and Core host allowlists were not changed. Mailbox list responses expose the canonical Registry `mailbox_ref`, not the address; Maily passes that opaque reference to the Core audit adapter, which hashes it before emission. Audit details remain operation/reason codes only.

Mailbox creation, password reset, domain lifecycle, lists and other mutations remain absent. The candidates remain unavailable until Core host approval and exact resource/action policy are published. Do not treat manifest declaration or synthetic tests as operational approval.

## Validation

- Maily focused suite: 181 tests passed across seven modules, including synthetic A/B isolation, manifest/handler parity, and the complete write-candidate verticals below.
- Reproducible focused runner on Linux: `python3.12 -m venv .venv && . .venv/bin/activate && python -m pip install -r requirements-dev.txt && python -I tests/run_assistant_action_tests.py --core-path ../../mcp-plugin-action-context`. The Core path must point to a compatible candidate checkout. The runner loads the candidate Core package explicitly, uses disposable fixtures/fake providers, and blocks socket connections and child processes. Linux execution is pending; this workspace did not provide an accessible WSL or Docker runtime. The 181-test run here used the existing Windows Python 3.12 venv.
- Revocation tests flip OAuth-family, permission, entitlement or resource authority after the inventory read; all leave the journal failed/refused and make zero provider mutations.
- The Core-candidate vertical uses a disposable `PluginSource` and `PluginManager` action context and drives MCP catalog → action proposal → Core confirmation page → invalid CSRF rejection → valid session/CSRF approval → approved execution → Maily journal/provider fake. It verifies one quota mutation, audit and completed receipt replay without a second mutation, then revokes the OAuth family and confirms a new request is denied.
- All five remaining mailbox candidates were exercised through the Core session/CSRF confirmation routes with synthetic resources: suspend, reactivate, alias create, alias delete and mailbox delete. The destructive delete was limited to the disposable mailbox and confirmed its Maily association/resource revocation. Each confirmed action's Maily journal and action audit were checked; replays did not call the provider again.
- In addition, each of those five actions has its own isolated fixture and Core-approved catalog entry, with a separate disposable OAuth/confirmation ledger and Maily storage. Each isolated case covers A/B resource rejection, permission revocation after approval, CSRF confirmation, success/replay, uncertain provider outcome, and sanitized Core/Maily audit checks.
- Privacy regression checks scan Core audit, Maily audit arguments, MCP success/denial/uncertain outcomes and errors for synthetic mailbox/alias addresses and a credential sentinel. None are emitted; mailbox list output uses only the canonical Registry reference. The adapter regression confirms opaque resource references are hashed before reaching the Core sink.
- A separate approved-but-not-yet-executed action was denied after the Core capability was revoked. An uncertain provider timeout left the Maily journal `uncertain`; replay returned the Core receipt and did not issue another provider mutation. This state still requires normal Maily reconciliation and is never retried automatically.
- The same end-to-end fixture uses a synthetic non-lab account/domain with the legacy browser write scope empty; the exact Core capability/resource authorization remains required.
- Core candidate `4cad3d3`: 104 focused schema, contract, runtime, ledger, OAuth/CSRF and entitlement tests passed, 1 skipped. These are local candidate tests, not published-runtime evidence.
- Core action audit plus the existing Maily operation journal were used; no parallel audit store or new email outbox was introduced. No real Stalwart endpoint, customer mailbox, DEV endpoint or remote mutation was used.

## Remaining gates

1. Atlas must publish the Core action context and approve specific Maily action IDs plus confirmation/resource policy; do not enable a dynamic write catalog by default.
2. The five additional candidate flows now have synthetic vertical coverage, but still require Atlas review and specific host allowlist/resource/confirmation policy before any activation.
3. Keep creation and password reset unavailable until Core provides a secure credential handoff.
