# Accounting Manager 0.1.11 — Host review

## Delta from 0.1.10

This candidate corrects notice status reporting and limits retry diagnostics to Superadmins viewing the currently authorized account and ledger. It introduces no new Core ports, permissions, service keys, resource scopes, events, notification policies, recipients, channels or periodic tasks. The host-owned notification approval remains exactly the 0.1.10 customer-only policy:

- Event: `accounting-manager.billing.customer-notice`
- Service: `accounting-manager.platform-billing`
- Permission: `accounting:read`
- Resource type: `financial-ledger`
- Eligibility guard: `accounting.notice.eligibility`
- Audience: `none`
- Channel: `in_app`
- Periodic task: `deliver-domain-events`, 60-second interval, 30-second timeout

No email delivery, Superadmin recipient or automatic reminder is enabled by this candidate. This document requests review of the artifact/status correction only; any change to the host policy requires a separate approval.

## Status semantics

The manual notice POST writes the Accounting Manager's local outbox and returns `notice_prepared`. The UI must not describe it as queued by Core until `publish_from_worker` succeeds and the local row records the returned Core event ID (`state=enqueued`). The scheduler callback can complete successfully while individual notices remain pending because row-level publication errors are caught and persisted. The Superadmin view may show only a non-negative attempt count and the allowlisted `last_error_code` for the currently authorized account/ledger; client views receive neither diagnostic field.

## Validation evidence expected

- The POST redirects with `notice_prepared` and the page says locally prepared/awaiting Core queue.
- A local `pending` row renders as awaiting Core queue.
- After a successful `record_notice_core_event`, the row renders as queued in Core.
- Only a Superadmin sees the allowlisted attempt count/error code; unknown codes are suppressed and client projections omit both values.
- No notice is resent in DEV as part of this candidate validation.
