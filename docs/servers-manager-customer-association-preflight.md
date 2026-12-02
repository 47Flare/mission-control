# Customer resource association preflight

**Status:** read-only investigation; no DEV writes or association changes.

## Account and Registry visibility

The official Mission Control MCP consent currently exposes one account, named
`SQL E2E Account A 20261122020702`. Its available services are two synthetic
Accounting Manager services and one synthetic SQL Manager service. Its
effective permissions do not include a Servers Manager permission. Authorized
Registry discovery for `hosting` and `site` returned no resources for the
available infrastructure/SFTP view permissions. Discovery using
`servers-manager:inventory.read` was unavailable for this account.

This consent does not expose Patrícia's account. These results therefore say
nothing about Patrícia's resources or current Core associations. The official
account-discovery API is consent-scoped (`available_accounts`); it is not an
administrative directory search. Do not enumerate other accounts or infer the
customer account from a name. A Superadmin-authorized AccountDirectory/Registry
view for the reconciled target account is required before preparing a concrete
resource preview.

## Existing association path

`InventoryApplication` has no semantic account-association operation. The
Dashboard edits a complete resource form and passes its selected account IDs to
the corresponding `InventoryStore.update_*` method. Those methods update the
resource and its Registry outbox edges together. The HTTP flow first validates
all selected accounts through the host `AccountDirectory` and account-context
resolver. This is full edit semantics, not an isolated association operation.

The composed Assistant Actions handler set currently includes only
`server.create` and `database_service.create` among writes. Association
handlers remain uncomposed; the new regression
`test_account_association_actions_remain_uncomposed_without_multi_account_authority`
guards that boundary. No association action is declared in the active manifest.

## Authorization gap and safe preparation

The current action context binds one Core-selected account. Its account
validation rejects any target other than that selected account. Resource
Authorization v1 grants are also bound to one account/resource/service scope;
the available Assistant Actions context does not provide an authoritative
decision covering every existing and proposed account edge. Consequently it
cannot safely authorize changing a shared resource's associations, including
the Registry effects on other accounts.

Before enabling an association action, Core must provide an approved
Superadmin flow that:

1. Discovers target accounts through an authorized administrative
   AccountDirectory view, without accepting account IDs as authority from the
   model or browser.
2. Resolves the resource and its existing associations through the authorized
   Registry/host context.
3. Issues a confirmation bound to the exact resource, existing and proposed
   account set, active service associations, operation, parameters, actor and
   idempotency key.
4. Revalidates that complete affected-account scope at execution and exposes a
   host-derived authorization decision to the plugin.

The plugin can then add a shared `InventoryApplication` association method
used by both the Dashboard and action handler, with atomic mutation/receipt/
outbox and post-commit audit/Registry sync. Until that Core contract exists,
the safe result is to keep association actions disabled. Synthetic fixture
coverage may prove that A/B rows remain isolated and that unauthorized
cross-account association is denied, but does not authorize an operation in
DEV. No target account or resources were mutated in this investigation.
