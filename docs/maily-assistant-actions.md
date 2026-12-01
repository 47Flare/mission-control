# Maily assistant actions — Core candidate integration

**Maily package:** 1.8.2 (local candidate)  
**Core reference:** `feature/mission-control-mcp-operations` at `c02841b`  
**Status:** local and synthetic only; not published or enabled in DEV.

## Registered action declarations

The plugin declares and registers these handlers in its normal lifecycle. The
Core Plugin Manager stages only IDs in its host-owned allowlist; an unapproved
declaration is not exposed.

| Action ID | Capability | Service | Scope / resource | Operation | Risk / confirmation |
|---|---|---|---|---|---|
| `maily.domains.list` | `email:view` | `maily.email` | Active account | Read | Low / no |
| `maily.mailboxes.list` | `email:view` | `maily.email` | Active account | Read | Low / no |
| `maily.domain.diagnostics` | `email:view` | `maily.email` | `maily.domain` resource | Read | Low / no |

Handlers use the Core-supplied `ClientContext`, re-resolve `own_services()`,
filter inventory by active Maily domain/mailbox associations, and compare the
service and association snapshot again after the Stalwart read. Results are
bounded (100 domains/mailboxes and 32 diagnostic codes). Missing measurements
remain omitted/unknown rather than being returned as zero. No secrets,
credentials, remote IDs, DNS zone contents, or customer data outside the active
account are returned.

## Operations deliberately absent from `assistant_actions`

The existing administrative UI/backend has handlers for domain create,
enable/disable and guarded delete, mailing-list operations, and mailbox create,
quota, password reset, suspend/reactivate, alias add/remove and guarded delete.
These are not registered as assistant actions in this version. The UI routes
apply `email:manage`, Superadmin/CSRF checks where appropriate, Core service and
association checks, and Maily operation journals. The mailbox operation engine
requires an active Maily mailbox/domain association and revalidates the scope;
delete also requires exact-address confirmation and blocks mailboxes with
observed usage or aliases. The domain deletion flow blocks active assignments
and dependent remote resources. Global Stalwart write flags remain closed;
the separately scoped M6.3 authorization is not expanded here.

Assistant mutation actions are absent because:

- The Core candidate's `core.service_entitlements.limits_for_service` is still
  session-bound, not OAuth-aware. A write handler must revalidate numerical
  package limits immediately before the effect, so it cannot safely reuse that
  port from the MCP OAuth context.
- The exact Superadmin Resource Authorization grant for an action/account/
  resource has not passed Atlas review or been published to DEV. A role alone
  is insufficient.
- Mailbox creation and password reset have no safe opaque credential handoff;
  credentials must never be model parameters.
- The existing Stalwart operation journal provides Maily-side reconciliation,
  but it does not replace Core confirmation, durable idempotency, exact-grant
  revalidation, or audit.

Accordingly, this branch declares no assistant write action, executes no
Stalwart mutation, and requires no confirmation ticket for its read actions.
It does not claim assistant write retry-safety, mutation receipts, or an
assistant-specific outbox. Core's candidate broker supplies its own correlated
attempt/outcome audit. Core's durable confirmation ledger, replay receipts,
expiry, one-shot consumption, OAuth-family revocation and concurrent execution
tests were run separately as synthetic Core tests; they are not evidence of a
published runtime.

## Validation

- `tests/test_maily_assistant_actions.py`: synthetic account A/B isolation,
  stale/revoked association fail-closed behavior, canonical domain reference,
  sanitized DNS/DKIM summary and manifest/handler parity.
- The Core candidate parser accepted the Maily 1.8.2 manifest.
- Core candidate suites: `test_assistant_action_contracts.py`,
  `test_assistant_action_store.py`, `test_assistant_action_runtime.py`, and
  `test_assistant_action_schema.py`.
- No live Stalwart, customer resource, DEV endpoint, or mutation was used.

## Remaining Core prerequisites before operational writes

1. Atlas review and publication of the Core action runtime and exact
   Superadmin grant policy.
2. OAuth-aware service-entitlement lookup (or an equivalent host-authorized
   contract) so Maily can revalidate mailbox/storage ceilings on each write.
3. Approved resource/action allowlist and trusted confirmation UI for each
   write action.
4. A Core-owned opaque credential handoff if mailbox creation or password
   reset is to be offered through an assistant.
5. Synthetic vertical tests that prove Core confirmation → Maily journal →
   adapter receipt is safe before any DEV activation.
