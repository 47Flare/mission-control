# Domain Watcher `assistant_actions` candidate

This candidate targets Plugin Contract v1.0, Core API 1.1.0 and the current
Core `PluginActionContext` candidate. It is not enabled in the host catalog
unless Core explicitly approves each action ID and its confirmation policy.

| Action | Core permission | OAuth scope | Effect | Confirmation | Notes |
|---|---|---|---|---|---|
| `domain-watcher.domains.list` | `domain-watcher:view` | `mcp:read` | read | none | Selected account only; Core supplies a bounded, typed, host-discovered set of currently authorized domain refs. |
| `domain-watcher.domain.get` | `domain-watcher:view` | `mcp:read` | read | none | Requires a typed Domain Registry reference and live account/service ownership. |
| `domain-watcher.monitors.list` | `domain-watcher:view` | `mcp:read` | read | none | Lists monitor status only for domains in the host-discovered authorized set. |
| `domain-watcher.monitor.create` | `domain-watcher:manage` | `mcp:read` + `mcp:write` | write | required | Uses `MonitorService`; HTTPS target derives from the verified domain, never from model input. Host must assign a confirmation policy. |

All handlers require the live Core action context. Account selection is
server-held; the schema has no account selector. Domain reads revalidate the
Resource Registry object and compare its account/service to that context.
Monitor creation additionally revalidates the manage permission and requires a
verified, customer-associated domain. The existing monitor worker applies DNS
pinning and public-address checks before making requests.

Verification challenges and raw ownership tokens, cross-account domain
association, admin run-once probes, maintenance windows, notification settings
and migration/import/rollback operations are deliberately not actions here.
They need distinct Core policy/confirmation and/or have effects outside a
single resource. No production or DEV action was executed by this candidate.

Validation for this tranche: 49 plugin tests pass with a temporary SQLite store
and synthetic accounts/resources. The Core candidate PluginManager/broker
vertical passes 1/1, including account-scoped `domains.list`/`monitors.list`
using Core-discovered, bounded refs, account switch A/B, and denial of a
cross-tenant resource reference. A mismatched duplicate resource reference in
the MCP envelope is rejected. `monitor.create` has handler/schema tests only;
its end-to-end Core session+CSRF confirmation path and host policy review remain
pending. No external monitor probe was executed.

No action is approved or enabled in the host catalog, no wheel/DEV deployment
was produced, and no external probe was run.
