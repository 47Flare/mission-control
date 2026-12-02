# Core Authorization Coordinator — candidate

This local candidate implements the serialization point for host-authorized,
multi-target assistant actions. It is not an authorization provider: OAuth,
Resource Authorization, Core permissions, account/service state, and action
policy remain authoritative in their existing stores and callbacks.

## Claim and command identity

Before dispatch, the broker revalidates the live principal, OAuth family and
scopes, consented/selected account, Core permission, service and resource
bindings, target set, action version, and host policy revision while holding the
coordinator's SQLite `BEGIN IMMEDIATE` transaction. A successful claim is
durable before the handler runs. A later revocation prevents new claims, but
does not cancel a command already claimed; the Core confirmation UI must state
that boundary.

The confirmation ledger's operation reference is the coordinator's private
`request_ref`. The coordinator mints a separate random, durable `command_id`
and reuses it only for the same request reference and full binding digest. For
actions whose receipt is plugin-owned, the handler and receipt resolver may
receive that ID and immutable `AuthorizedActionTargets` as host-injected
keywords. For Registry account-edge actions, neither value reaches the
plugin: it receives only the short-lived no-argument Core capability below.
Neither form is an MCP input selector. The command ID must not appear in
action schemas, results, audit/log values, or model-visible errors. The broker
rejects a result that reflects that private handle. The client's idempotency
key remains distinct and is bound to the same digest.
An older local schema used the same `command_id` column for the request
reference. Startup therefore refuses migration when that legacy table has
claims: those identifiers may have been observable and cannot safely be
relabelled as private handles. Empty legacy stores migrate; non-empty stores
require controlled reconciliation before this candidate can start.

The PluginManager stages an optional, host-only receipt resolver beside the
registered handler. Its only inputs are `command_id` and `binding_digest`; its
closed output is `{status,binding_digest}` for `pending|uncertain|conflict|failed`
or `{status:"completed",binding_digest,result}`. Completed results must match
the action result schema and contain no private command handle. The broker
queries it only for the same dispatched/uncertain claim after live
reauthorization; it never redispatches that handler. A fresh handler result is
accepted only when the resolver reports the same completed result. Core then
audits and reconciles the durable ledger. If receipt lookup, validation, audit,
or state persistence fails, the operation stays uncertain and a later request
may only query the same receipt again. This API has synthetic tests; the
Servers Manager, SQL Manager, and Domain Watcher candidates exercise it in
synthetic PluginManager/MCP verticals. Host-owned action policies remain off.

For Resource Registry account-edge associations, the receipt is Core-owned and
the plugin-local resolver is not authoritative. The host composes an
action-scoped, no-argument `resource_account_edge_command.apply()` capability
only for the exact target action after the claim is dispatched. The capability
captures the Core-resolved targets and full claim binding, and expires when the
handler returns. The Core resolver reads the durable Registry receipt and
validates action ID/version/policy revision plus binding digest; it never
dispatches a handler. A receipt committed before a lost acknowledgement is
reconciled as completed without applying a second edge.

Each non-owner account edge records the exact host-approved `action_id` as its
provenance (`servers-manager.*.associate_account`, `sql-manager.database.associate`,
or `domain-watcher.domain.associate_account`). The resource's canonical provider
continues to come from the `core_resources` row. Legacy candidate rows using a
generic edge provenance are migrated only when their durable command receipt
proves the exact action and the action matches the canonical provider, resource
type, and relation; ambiguous rows stop startup for reconciliation.

The host target tuple is separate from the command action tuple. The private
composition mapping binds command plugin/service/capability/OAuth scope and
action version to the target provider/resource type/target service/relation and
ordered source/destination slots, under one policy revision. Target provider
and service are resolved from Core state, not inferred from the command plugin
or accepted from an action manifest. A command action for Servers Manager
cannot therefore authorize a Domain Watcher or SQL Manager resource unless a
separate owner-specific tuple is configured and reviewed.

## Participating authorization writers

The standalone composition supplies one coordinator to the SQLite stores that
can invalidate a claim: Administration, LocalAuth, password recovery, OAuth,
Resource Authorization, Resource Registry, and Domain Ownership. Their
immediate write transactions acquire the coordinator lock before committing
source changes. Runtime plugin disable is
not supported; plugin/action catalog and host policy are composition snapshots
and lifecycle changes take effect after a new composition/restart. Resource
Registry rows are revalidated in the Registry transaction when a resource or
edge command is applied.

When one thread has immediate write transactions open in multiple coordinated
source databases, the coordinator tracks every active writer. A commit or
rollback from an inner writer does not release the common lock while any
other source transaction in that thread remains open. The coordinator
generation may advance conservatively when at least one source writer commits;
authorization still always re-reads the canonical stores under the lock.

| Store / writer surface | Authorization facts it can change | Coordination path |
| --- | --- | --- |
| `AdministrationStore` | accounts, memberships, grants/denies, package assignments and service associations | `BEGIN IMMEDIATE` from its shared `_connect()` wrapper |
| `LocalAuthStore` and `local_auth_admin` | active status, role/session version, password and administrative session revocation | shared wrapper; CLI opens the same coordinator file |
| `PasswordRecoveryStore` | password recovery and session invalidation | shared `_connect()` wrapper |
| `OAuthStore` | client/family state, consent, issued/revoked access and refresh tokens | shared `_connect()` wrapper |
| `SQLiteResourceAuthorizationProvider` | resource/action grants and revocations | shared `_connect()` wrapper |
| `SQLiteResourceRegistry` | provider lifecycle, resource status/revision, relations and account edges | shared `_connect()` wrapper |
| `DomainOwnershipStore` | domain/account ownership and service links | shared `_connect()` wrapper |

There is no live writer for the plugin/action catalog or its host policy in the
current PluginManager: disable is unsupported in a running composition. Those
values are immutable snapshots for that process and are reloaded on composition
restart. Any future hot-reload or policy writer must acquire the same
coordinator lock before changing the active snapshot, or multi-target claims
must remain unavailable. This candidate has not yet been reviewed as an
exhaustive repository-wide writer audit.

## Other SQLite writers assessed

- `ApplicationGatewayStore.revoke_binding`, `activate_binding`,
  `change_binding_account`, and `invalidate_binding_sessions` change Gateway
  session bindings and Gateway broker receipts. The MCP broker obtains its
  actor/client/family/scopes/account from Core LocalAuth, External OAuth, and
  the server-held Core account context; neither Gateway binding nor Gateway
  session rows are read by the claim validator. Gateway revoke therefore does
  not revoke an MCP OAuth family or change the account/permission/resource facts
  claimed here. If an action is later exposed through Gateway identity, this
  exclusion no longer applies and these writers must coordinate first.
- OAuth authorization-state rows are pending login/consent protocol state.
  Once a family exists, action identity and scope are read from `OAuthStore`,
  which is coordinated. OAuth-state writes do not update a live family.
- `SQLitePluginStateStore.request_state` persists requested desired state and
  dependency revisions; `record_applied_snapshot` records a later composition
  result. Neither changes `PluginManager.states`, registered handlers, or the
  active action/policy snapshot in this process. `SQLitePluginLifecycleStore`
  journals install/enable/disable operations for a future applied composition;
  it does not hot-disable a handler. The action catalog and host policy used by
  claims are immutable for this manager lifetime. A future hot-reload/live
  disable must acquire the coordinator before changing the active snapshot.
- `SQLitePluginConfigurationStore.save` changes plugin runtime settings and
  secrets, but not host action allowlists, action versions/policy revisions,
  Core permissions, OAuth consent, or Registry ownership. If an action policy
  or authorization predicate is later derived from plugin settings, that
  setting writer must join coordination before exposure.
- `SQLitePluginScheduler` changes task declarations, leadership leases, task
  claims, and task outcomes. These rows do not grant/revoke Core permissions,
  OAuth families, selected accounts, Resource Authorization grants, or Registry
  edges. A scheduled task that changes a Registry predicate still goes through
  the coordinated Registry writer; a future task path that bypasses those
  providers is outside this coverage and blocks the action.
- `SQLiteOAuthStateStore` consumes pending OAuth login/consent state before a
  token family exists. Issued/revoked family, consent and scopes used by action
  claims live in the coordinated `OAuthStore`; consuming an authorization state
  does not mutate an existing family.
- `UserPreferencesStore` changes language/theme preferences only. Those values
  do not participate in identity, account consent, permissions, service
  entitlements, resource binding, or action policy.
- `NotificationStore` changes delivery preferences, mutes, queues, and read
  markers. None is used as an authorization predicate by the current
  Servers Manager edge command; notification delivery cannot grant action
  authority. If notification consent becomes an action eligibility rule, its
  relevant writers must coordinate before that action is approved.

This classification covers the named stores in this candidate composition, not
all repository writers or arbitrary plugin-owned databases. In particular, the
Servers Manager owner must make its command receipt and any business relation
predicate durable and prove that its writers cannot invalidate the Core claim
without the approved command protocol.

`authorization_generation` is advisory only. Because the authoritative stores
are separate SQLite databases, a process failure can happen after a source
store commit but before the coordinator commits its generation counter. A
subsequent claim always consults the live source stores under the common lock;
no authorization or replay decision may rely only on generation equality.
This crash window is covered by a synthetic fault-injection regression.

## Status

Local candidate only. No target-association callback or host action policy is
wired, no association action is enabled in a real plugin catalog, and no
association has been deployed. The Core focused suite passes 170 tests with
one skip. Synthetic PluginManager/OAuth/CSRF/Registry edge receipt recovery
verticals pass for Servers Manager site/hosting, SQL Manager database, and
Domain Watcher domain against this local candidate. These are separate owner
fixtures, not a combined frozen release. The owner branches and Core candidate
still require final SHA review, exact host policy composition, integrated
preflight, DEV backup/rollback and deployment-concurrency gates. No real
account or resource has been queried or changed.
