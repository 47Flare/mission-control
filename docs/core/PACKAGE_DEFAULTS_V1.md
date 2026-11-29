# Core package defaults and customer creation

## Versioned definition

A package version has four distinct policy fields:

- `capabilities`: the maximum permissions the package can authorize.
- `default_permissions`: the explicit initial grants for the first account manager; each value must be an installed customer permission and a member of that version's capability ceiling.
- `permission_defaults`: optional role-based defaults for `manager` and `member`; every value must be a customer permission in the package capability ceiling. Legacy `default_permissions` remains supported as the initial manager grants for compatibility.
- `default_service_keys`: active service catalog keys declared by the owning active plugin manifest. They create account-service associations in `unprovisioned` state; they do not provision mailboxes, databases, hosting, backups, or other physical resources.
- `contract_terms.storage_quota`: either `monitoring_only` with an explicit byte count and GB/GiB display unit, or `custom_per_account` requiring the operator to enter a concrete quota while creating the customer. Backups remain outside the quota under the current ledger contract.

`service_limits` remains the separate quantitative per-service limit contract. A service association, permission grant, plugin feature, and physical resource are separate states.

## Assignment behavior

Creating a customer with a package pins the newest immutable version in the same account-creation transaction. The package ceiling is copied to that assignment; only the version's selected default grants are issued to the account's initial manager. The Core records each grant in the normal permission tables and audit log. The account and grant remain scoped to the new account; no Superadmin or host-level permission can be a customer default.

For an active package assignment, `permission_defaults` are resolved against each active user's account membership role. Individual `allow`, `deny`, and `inherit` adjustments are scoped to one user and account, audited, and remain bounded by the assigned package ceiling. Account-level denials still take precedence. `inherit` removes the user's adjustment and explicit per-user grant for that permission.

Editing a package creates a new immutable version. Existing assignments and grants are unchanged. New customers receive the new version. The customer form displays package defaults, permits explicit per-account edits before submission, and falls back to the selected immutable definition if optional browser-side fields are absent. The backend revalidates all submitted choices.

The customer-creation operation is idempotent. A monitoring quota is applied through the existing Customer Storage port after the account transaction; a retry with the same operation key safely reapplies it if the ledger operation had failed. A custom-per-account package cannot be assigned to a new customer without a concrete quota value.

## Limits of the active catalog

Only permissions present in enabled plugin manifests can be placed in a ceiling or defaults. A service key must be both declared by its active plugin and present in the active Core service catalog with the matching plugin owner. Features are descriptive metadata and do not grant operations.

Some installed modules may expose a service entry without exposing a client permission or customer route. In that case the service association is only a contract/catalog record until that plugin provides a customer-facing capability. The package UI must not invent a capability or imply that association alone activates a resource.

`monitoring_only` quotas are informative. The current implementation does not enforce storage limits. SQL storage may be estimated by its provider and must remain labeled as estimated. Backup usage remains a separately reported category.
