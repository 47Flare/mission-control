# Platform Context V1 (candidate Core API 1.1 extension)

## Purpose

A host-approved plugin service may operate on a dedicated platform-owned account (for example 47Flare internal finance) without accepting a customer account ID from a browser. This is not customer impersonation and does not create a user membership. It is an explicit host binding that produces a delegated `ClientContext` only after Core revalidates the caller and target.

## Host approval

The private standalone plugin catalog may declare `platform_contexts` for one plugin distribution, mapping only declared service keys to dedicated account IDs. The same entry must explicitly allow the `core.platform_context` port. This mapping is host-owned; manifests and request parameters cannot set it. The account must be active and have no rows at all in `core_memberships` (including suspended rows). The active service association, package entitlement, route permissions, resource type and per-resource authorization policy remain separate controls.

Example shape (illustrative, not an instruction to edit the live catalog):

```json
{
  "port_keys": ["core.platform_context"],
  "platform_contexts": {
    "accounting-manager.tenant-books": "<dedicated-host-account-id>"
  }
}
```

## Plugin contract

The host injects a plugin-scoped view. The only method is:

```python
context = services.plugin_ports["core.platform_context"].resolve(service_key)
# Returns ClientContext or None (fail closed).
```

The plugin cannot select an account, enumerate host bindings, or resolve another plugin's service. Core requires an authenticated Superadmin identity and `admin:accounts:view`, an active membership-free account, and the active service association for that exact plugin/service. Resolution emits sanitized audit metadata with a hashed actor reference and fixed reason code. Failure to audit is a denial. No account ID is returned in browser state.

After obtaining the delegated context, plugins must still apply ordinary route authorization, active service entitlement, Resource Registry lookup, declared operation policy, and short-lived Resource Authorization bound to exact account/resource/service/operation/session. `core.platform_context` is not a resource grant and does not bypass those checks.

## Accounting Manager 0.1.4 example

The plugin declares only `accounting-manager.tenant-books` and `accounting-manager.platform-billing`. The host binds the existing `accounting-manager.tenant-books` key to the dedicated internal account only when `core.platform_context.resolve("accounting-manager.tenant-books")` is used. Customer requests continue to resolve their own account through `core.account_context`; the internal ledger remains a distinct Registry resource with `ledger_scope=platform_internal`. The host must create/verify an active, membership-free internal account; associate `tenant-books` only with that account and a bounded entitlement; approve the new port and mapping; preserve the existing financial-ledger read scope; and retain the separate `platform-billing` policies. Resource creation remains the explicit CSRF-protected Superadmin POST. A normal GET never creates a resource.

Customers cannot select the internal service or account: a client request for `platform_internal` is denied server-side, and Superadmin requests that submit `account_id` in this scope are denied as tampering.

## Lifecycle

Keep this account and host mapping while the internal service is active. To retire the integration, first disable the plugin service/entitlement, revoke the resource authorization grants, then remove the mapping through the host's supported configuration workflow. Do not convert a customer account or attach memberships to the dedicated account.
