# Accounting Manager 0.1.12 — host review requirements

## Candidate scope

The manifest declares three read actions and five Superadmin write mappings:

| Core-qualified action ID | Permission | Scope/resource | Effect |
| --- | --- | --- | --- |
| `accounting-manager.receivables.list` | `accounting:read` | `platform_customer` / `financial-ledger` | read |
| `accounting-manager.receivables.aging` | `accounting:read` | `platform_customer` / `financial-ledger` | read |
| `accounting-manager.billing.summary` | `accounting:read` | `platform_customer` / `financial-ledger` | read |
| `accounting-manager.receivables.create` | `accounting:manage` | `platform_customer` / `financial-ledger` | confirmed write |
| `accounting-manager.receivables.reverse` | `accounting:manage` | `platform_customer` / `financial-ledger` | confirmed write |
| `accounting-manager.payments.record` | `accounting:payments_manage` | `platform_customer` / `financial-ledger` | confirmed write |
| `accounting-manager.payments.confirm_report` | `accounting:payments_manage` | `platform_customer` / `financial-ledger` | confirmed write |
| `accounting-manager.payments.reject_report` | `accounting:payments_manage` | `platform_customer` / `financial-ledger` | confirmed write |

The plugin adapter deliberately returns an empty `approved_assistant_actions` allowlist. Manifest declarations grant neither capability nor approval. Every invocation resolves the active service and numeric entitlement, exact opaque Registry resource, account binding and ledger scope again in the handler. Write handlers require a Superadmin and a selected, revalidated account context. Model parameters cannot choose identity, account, service, or resource.

## Required host capabilities

- Existing plugin ports: `core.plugin_storage`, `core.account_context`, `core.platform_context`, `core.service_entitlements`, `core.resource_authorization`, and `core.events`; no new Core ports are requested.
- Existing `accounting:read`, `accounting:manage`, and `accounting:payments_manage` permission declarations; no new permissions are requested.
- Trusted source/distribution scope `resource_read_types=("financial-ledger",)` remains separately approved.
- Active association and entitlement for `accounting-manager.platform-billing` for these customer billing actions. Existing service policies remain independent.
- Exact host action allowlist only after the operational gates below are met.

No additional events, notification policies, worker tasks, service keys or data ports are requested. Existing customer notice policy remains separately governed; this change adds no notification action.

## Operational gate and limitations

The Core contract snapshot documents Assistant Actions as experimental: it includes a Python broker and in-memory test confirmation store, but no operational REST/action endpoint, assistant UI integration, or persistent confirmation/idempotency service. The five write handlers are candidate mappings only. Atlas must not approve or compose any action for DEV until the operational host surface and durable, one-shot, identity/account/action/parameters/resource-bound confirmation and idempotency contract exist. Tests used only Core's `InMemoryConfirmationStore`; this does not establish operational durability.

Write methods reuse the existing `AccountingService.post_entry`, `reverse_entry`, `record_payment`, `confirm_payment_report`, and `reject_payment_report` methods, including their local financial transaction, audit and domain outbox behavior. The plugin also revalidates the scoped Resource Authorization grant immediately before the local mutation and emits sanitized host audit metadata. Core authorization state and plugin storage are independent, so revocation/confirmation cannot be made atomic across them by this plugin. No rollback or exactly-once claim is made across stores. No host approval or installation is requested yet; this artifact is for contract review.

Integration tests run against synthetic SQLite records, actual Core manifest parser, PluginManager lifecycle, AssistantActionBroker, scoped service-entitlement view, Resource Authorization provider and SQLite Resource Registry. They verify account A/B isolation, denied/unapproved actions, confirmed synthetic writes, and local audit/outbox effects. Outputs exclude internal platform costs, suppliers, margins and profitability.
