# Accounting Manager 0.1.9 — pedido de aprovação host-owned

## Estado

Este é um candidato baseado no Accounting Manager 0.1.7. A branch declara políticas de notificação, mas não consegue publicar notificações até o composition root aprovar cada evento. Não instalar/ativar nem ligar email sem a decisão do Atlas. O worker apenas usa a API Core; não lê emails, destinatários ou bases de dados Core.

## Aprovações exatas por evento

O manifesto solicita as políticas abaixo. Aprovar cada tuplo exato de plugin/evento/serviço/permissão/guard/resource/audiência; não inferir nem ampliar permissões:

| Event ID | Service key | Permission | Registry resource | Guard | Admin audience | Channels |
| --- | --- | --- | --- | --- | --- | --- |
| `accounting-manager.billing.customer-notice` | `accounting-manager.platform-billing` | `accounting:read` | `financial-ledger` | `accounting.notice.eligibility` | `none` | `in_app`, `email` |
| `accounting-manager.billing.admin-alert` | `accounting-manager.platform-billing` | `accounting:payments_manage` | `financial-ledger` | `accounting.notice.eligibility` | `active_superadmins` | `in_app`, `email` |
| `accounting-manager.books.admin-alert` | `accounting-manager.tenant-books` | `accounting:payments_manage` | `financial-ledger` | `accounting.notice.eligibility` | `active_superadmins` | `in_app`, `email` |

`active_superadmins` means all active Superadmins as the explicit host-approved audience; it is not permission-filtered by `accounting:payments_manage`. Core preferences, mutes and its global email control still apply. `none` means only active Core account members with the event permission. No event sends to an address from a ledger party. Autonomous tenant-books parties may be external contacts, so their customer notices remain local-only.

The customer event text is a financial notice sent to account members authorized by Core. It contains only the administrator-authored/prepared message, due date and day delta; the plugin never provides recipient identity/email. The event also contains `notification_ref` and canonical Registry `resource_id` as non-rendered metadata. No balance, cost, margin or provider credential is included.

## Required Core composition

- Use release `atlas-accounting-notifications-host-01-ee87785` / commit `ee87785` and the published `NOTIFICATION_DISPATCHER_V1.md` contract.
- In the trusted `PluginDistributionSpec`, repeat the guard ID, resource type and audience exactly for each event. The plugin adapter does not self-approve these policies.
- Separately approve `resource_read_types=("financial-ledger",)` for the plugin. Keep Resource Authorization policies independent for the two service keys and preserve existing scopes/operations.
- Keep `deliver-domain-events` on the existing supervised `plugin_worker` composition (60-second interval, 30-second timeout). Do not add a plugin-specific scheduler.
- Keep the Core global email switch off during validation. At activation, email still requires explicit Core administrative configuration and each recipient's preference/consent.

## Guard and state contract

The plugin registers `accounting.notice.eligibility` for each host-approved event. It reads only its own host-provided plugin storage and verifies that the opaque `notification_ref` identifies exactly one notice under the same account/ledger/service; the notice's canonical Registry ID matches both its stored ledger binding and the Core-supplied ID; the entry is posted revenue with positive outstanding balance after payment allocations/refunds; due date and day delta are unchanged; and any automatic rule remains enabled, in scope and applicable. Manual notices are subject to the same balance/date/binding/expiry checks. Missing, ambiguous, stale, disabled or malformed records fail closed. Core independently revalidates Registry ownership, active service, recipients and permission before inbox insertion and again before email handoff.

The plugin outbox uses idempotency keys and stores the returned Core `event_id`; retry after Core success/local commit failure republishes the same request and receives the same event identity. Core status remains separate from local queue state. `pending`, `processing`, `partial`, `accepted`, `suppressed`, `failed` and `uncertain` are projected only from Core's allowlisted aggregate; `accepted` is never labelled delivered. The local domain transaction and Core event/outbox transaction are independent. There is no cross-store atomicity or exactly-once claim.

The current `context.events.notification_status(event_id)` requires an authenticated client context and event permission. It supports polling customer-notice status from that customer's own billing page. It does not support a Superadmin polling the active-Superadmin admin-alert events; until Core adds an approved administrative status view, the admin UI shows local enqueue state and does not claim delivery status. This version accepts that explicit limitation; no new Core read capability is requested.

## Migrations, ports and scopes

- `core.plugin_storage`: explicit migration 10; adds canonical Registry resource ID and Core event/status projection columns while preserving existing notices.
- `core.events`: request-context publish/status and worker `publish_from_worker` for the declared event IDs; no recipient/email-directory access.
- `core.account_context`, `core.platform_context`, `core.service_entitlements`, `core.resource_authorization`, `context.resources.resolve_service_id`, `context.resources.discover`, `context.services.audit`, and central CSRF remain the existing required capabilities.
- Resource read scope: `financial-ledger`, separately host-approved in the distribution.
- Service keys: `accounting-manager.tenant-books` and `accounting-manager.platform-billing`; no cross-service fallback.
- Permissions: existing manifest set only (`accounting:read`, `accounting:payments_manage`, plus existing operational permissions). No new Core permission is requested.

## Validation evidence (synthetic only)

The candidate test suite uses the real Core parser, PluginManager, guard registration, SQLiteResourceRegistry predicate, Core event outbox, NotificationDispatcher and NotificationStore, with synthetic accounts/users and capture/reject mailers. No real email is sent. 67 tests passed to cover D-10 customer, D-3 Superadmin, partial payment, full settlement before dispatch, changed due date, Registry revocation, idempotent worker replay, manual notice, synthetic email failure, per-channel state, and account/resource isolation. Exact offsets fire on that date; a missed offset is not automatically sent later.

This document requests review only; it is not a host approval or installation authorization.
