# Maily assistant actions — Core candidate integration

**Maily package:** 1.8.3 (local candidate)
**Core reference:** `codex/mcp-operational-expansion-01` (local dirty candidate exposing `AssistantActionContext` v1)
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

Handlers explicitly declare Core's `assistant_action_context` kwarg. Maily verifies the immutable plugin/action/version/capability/scope/service-key/client/resource reference and calls `require_current()` at authorization gates, including the final pre-write gate and the journal's scope revalidation. There is no lookup through `PluginServices`, request globals or a plugin ContextVar, and no Maily-created authorization callback. The Core operation lease expires after dispatch, so the context cannot be retained or replayed. Maily separately confirms active `maily.email` service associations and contract limits. The Maily operation journal retains idempotency and reconciliation; idempotency keys are hashed before persistence. No credentials are action parameters.

The assistant path is not pinned to the M6.3 demo account or domain. It can act only on an active Maily association that the current Core action/resource policy authorizes. Existing web routes retain the separate M6.3 lab scope and their existing permission checks. Global Stalwart write flags and Core host allowlists were not changed. Mailbox list responses expose the canonical Registry `mailbox_ref`, not the address; Maily passes that opaque reference to the Core audit adapter, which hashes it before emission. Audit details remain operation/reason codes only.

Mailbox creation, password reset, domain lifecycle, lists and other mutations remain absent. The candidates remain unavailable until Core host approval and exact resource/action policy are published. Do not treat manifest declaration or synthetic tests as operational approval.

## Validation

- Maily focused suite against Core candidate `873ca14` with `AssistantActionContext`: 157 tests passed across seven Maily modules on Windows Python 3.12. The vertical covers Core OAuth/MCP → Maily mailbox inventory read, plus session/CSRF confirmation → Maily mailbox quota handler → fake JMAP provider → operation journal/audit. The read fixture exposed and fixed a manifest bound: `not_determined` is 14 characters.
- Reproducible focused runner on Linux: `python3.12 -m venv .venv && . .venv/bin/activate && python -m pip install -r requirements-dev.txt && python -I tests/run_assistant_action_tests.py --core-path ../../mcp-plugin-action-context`. The Core path must point to a compatible candidate checkout. The runner loads the candidate Core package explicitly, uses disposable fixtures/fake providers, and blocks socket connections and child processes. Linux execution is pending; this workspace did not provide an accessible WSL or Docker runtime.
- Existing synthetic Maily operation tests continue to cover the legacy web-write scope, journal/idempotency and provider behavior. Assistant Action tests reject absent context, mismatched immutable metadata and a revoked lease before provider mutations. The success vertical receives the context minted by Core's real OAuth/MCP broker; it does not construct an authorized lease in Maily test code.
- Core `test_assistant_action_runtime.py` and `test_core_external_oauth.py`: 65 passed, 1 skipped. These exercise the Core-owned lease, live revalidation, expiry and confirmation path. Core/Maily integration used an in-process OAuth client and fake Registry/provider only; no Stalwart, customer data or DEV resources were contacted.
- Core candidate `873ca14`: its test suite was not run as part of this Maily harness task. Linux execution remains unavailable in this environment.
- The run used synthetic fixtures and mocked providers; no Stalwart endpoint, customer mailbox, DEV endpoint or remote mutation was used.

## Remaining gates

1. Core must publish a host-minted, action-scoped context in the Plugin SDK (including live permission, service entitlement and resource revalidation) before Maily Assistant Action writes can pass their fail-closed gate.
2. The write candidates remain unavailable pending that contract and Atlas review of the exact host allowlist/resource/confirmation policy.
3. Keep creation and password reset unavailable until Core provides a secure credential handoff.
