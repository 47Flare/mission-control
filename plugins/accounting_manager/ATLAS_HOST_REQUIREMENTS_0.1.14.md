# Accounting Manager 0.1.14 — Atlas host review requirements

## Candidate actions

All declarations are unapproved until the host adds exact action IDs and versions. The plugin adapter keeps `approved_assistant_actions=()` and catalog execution disabled by default.

| Action | Permission | Core operation / OAuth scope | Requested confirmation floor | Vertical status |
| --- | --- | --- | --- | --- |
| `receivables.list`, `receivables.aging`, `billing.summary` | `accounting:read` | `read` / `mcp:read` | none | HTTP MCP/OAuth/Core/PluginManager synthetic vertical |
| `receivables.create` | `accounting:manage` | `create` / `mcp:write` | sensitive | HTTP MCP/OAuth/Core/PluginManager; Core confirmation and completed receipt |
| `receivables.reverse` | `accounting:manage` | `update` / `mcp:write` | destructive | broker vertical only; no HTTP MCP end-to-end proof |

All actions are resource scoped to one active `financial-ledger` Registry resource and its matching local ledger binding. No model argument selects identity, account, service or resource. The synthetic HTTP vertical uses only disposable accounts and ledger data. It proves OAuth consent plus explicit Superadmin account selection, dynamic MCP action discovery, a bounded receivables read, Core resource grant, confirmed `receivables.create`, and one effect after execution.

## Payment actions withheld

`payments.record`, `payments.confirm_report` and `payments.reject_report` are absent from the 0.1.14 Assistant Action manifest and are not registered with PluginManager. Accounting's payment receipts live in the plugin database and cannot resolve Core's durable `uncertain` action receipt. Keep these operations available only through the existing Dashboard routes until a Core receipt resolver is wired and tested through the broker.

## Host gates

- Do not infer approval from this manifest or the synthetic tests. Keep the host allowlist empty until exact policy, installed artifact provenance and runtime review are complete.
- Keep `resource_read_types=("financial-ledger",)` a separate explicit host approval.
- No account, ledger, payment or customer data was read or changed by these tests.
