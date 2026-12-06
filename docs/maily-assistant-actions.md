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

Handlers now accept the proposed Core-owned `assistant_action_context` only as an invocation kwarg. Maily checks immutable plugin/action/version/capability/client/service/resource metadata and calls `require_current()` before resolving the mailbox and again immediately before the provider mutation. There is no lookup through `PluginServices`, request globals or a plugin ContextVar, and no Maily-created authorization callback. The Core implementation for this handler kwarg is not present in the available `6be361d` checkout, so action writes currently fail closed. The Maily operation journal retains idempotency and reconciliation; idempotency keys are hashed before persistence. No credentials are action parameters.

The assistant path is not pinned to the M6.3 demo account or domain. It can act only on an active Maily association that the current Core action/resource policy authorizes. Existing web routes retain the separate M6.3 lab scope and their existing permission checks. Global Stalwart write flags and Core host allowlists were not changed. Mailbox list responses expose the canonical Registry `mailbox_ref`, not the address; Maily passes that opaque reference to the Core audit adapter, which hashes it before emission. Audit details remain operation/reason codes only.

Mailbox creation, password reset, domain lifecycle, lists and other mutations remain absent. The candidates remain unavailable until Core host approval and exact resource/action policy are published. Do not treat manifest declaration or synthetic tests as operational approval.

## Validation

- Maily focused suite against the available Core `6be361d` checkout: 179 tests passed across seven modules on Windows Python 3.12. This run validates fail-closed behavior; it does not prove a successful Assistant Action write vertical.
- Reproducible focused runner on Linux: `python3.12 -m venv .venv && . .venv/bin/activate && python -m pip install -r requirements-dev.txt && python -I tests/run_assistant_action_tests.py --core-path ../../mcp-plugin-action-context`. The Core path must point to a compatible candidate checkout. The runner loads the candidate Core package explicitly, uses disposable fixtures/fake providers, and blocks socket connections and child processes. Linux execution is pending; this workspace did not provide an accessible WSL or Docker runtime.
- Existing synthetic Maily operation tests continue to cover the legacy web-write scope, journal/idempotency and provider behavior. Assistant Action tests now reject absent context, mismatched immutable metadata and a `require_current()` revocation. They assert zero provider mutations; no test fabricates a successful host lease.
- Core `6be361d` has OAuth action execution and session/CSRF confirmation, but its handler interface does not yet pass the proposed action-scoped context kwarg. A successful Core-to-Maily action vertical remains pending that Core implementation and confirmation of the public metadata field names.
- Core candidate `6be361d`: not re-run as a Core test suite in this Maily harness task; its source/API was inspected locally. Linux execution remains unavailable in this environment.
- The run used synthetic fixtures and mocked providers; no Stalwart endpoint, customer mailbox, DEV endpoint or remote mutation was used.

## Remaining gates

1. Core must publish a host-minted, action-scoped context in the Plugin SDK (including live permission, service entitlement and resource revalidation) before Maily Assistant Action writes can pass their fail-closed gate.
2. The write candidates remain unavailable pending that contract and Atlas review of the exact host allowlist/resource/confirmation policy.
3. Keep creation and password reset unavailable until Core provides a secure credential handoff.
