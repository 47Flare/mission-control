# Maily assistant actions — Core candidate integration

**Maily package:** 1.8.3 (local candidate)
**Core reference:** `codex/mcp-operational-expansion-01` at `6be361d` (local candidate)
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

- Maily focused suite against Core `6be361d`: 177 tests passed across seven modules on Windows Python 3.12. This run validates the current API shape and fail-closed behavior; it does not prove a successful Assistant Action write vertical.
- Reproducible focused runner on Linux: `python3.12 -m venv .venv && . .venv/bin/activate && python -m pip install -r requirements-dev.txt && python -I tests/run_assistant_action_tests.py --core-path ../../mcp-plugin-action-context`. The Core path must point to a compatible candidate checkout. The runner loads the candidate Core package explicitly, uses disposable fixtures/fake providers, and blocks socket connections and child processes. Linux execution is pending; this workspace did not provide an accessible WSL or Docker runtime.
- Existing synthetic Maily operation tests continue to cover the legacy web-write scope, journal/idempotency and provider behavior. The updated compatibility test verifies that Core `6be361d` does not expose a host-minted Maily `assistant_action_context` through `PluginServices`; Maily therefore refuses before a provider mutation.
- The previous positive Assistant Action vertical tests targeted an older, incompatible Core API (`4cad3d3`) and are no longer presented as evidence for `6be361d`. Current Core 6be has OAuth action execution and session/CSRF confirmation, but its `PluginManager`/services interface does not expose the action-scoped context Maily requires to authorize its provider writes. No test fabricates that missing host authority.
- Core candidate `6be361d`: not re-run as a Core test suite in this Maily harness task; its source/API was inspected locally. Linux execution remains unavailable in this environment.
- The run used synthetic fixtures and mocked providers; no Stalwart endpoint, customer mailbox, DEV endpoint or remote mutation was used.

## Remaining gates

1. Core must publish a host-minted, action-scoped context in the Plugin SDK (including live permission, service entitlement and resource revalidation) before Maily Assistant Action writes can pass their fail-closed gate.
2. The write candidates remain unavailable pending that contract and Atlas review of the exact host allowlist/resource/confirmation policy.
3. Keep creation and password reset unavailable until Core provides a secure credential handoff.
