# Customer Storage Accounting v1

Status: Published in DEV release `atlas-customer-storage-01-7580fb4`
from source commit `7580fb472b86b2add002e1a30bcb54114cea3a46`.
Provider-port binding hardening is active in follow-up release
`atlas-customer-storage-01-scope-a3178ad` from commit
`a3178ada0bae34f51799f79c134d9b7b7b1d413d`.
This contract does not modify or activate any plugin provider by itself.

## Source of resources and storage

Resource Registry remains the only resource inventory. Measurements are stored
in an additive ledger table in the same private `resource-registry.sqlite3`
file, keyed by the canonical Registry `resource_id`; the ledger never stores
provider endpoint, file path, SQL credentials, mailbox names, or a second copy
of resource identity. Registry status, provider epoch, active plugin, active
service association and account status are revalidated before every write and
when account totals are read.

The current host recognizes these resource types for contracted storage:
`site`, `hosting`, `database`, `mailbox`, `email_box`, and `maily.mailbox`.
Domains are not storage resources. `backup`, `backup_set`, and
`backup_archive` are displayed separately and excluded from the contracted
customer total in v1. Multiple providers reporting one canonical Registry
resource update the same row; only the provider that owns that Registry
resource may report it.

The mutable table is the current projection, keyed by canonical `resource_id`.
Every accepted report is also appended transactionally to
`core_customer_storage_measurement_history`, using a monotonic event ID. The
history table has no Registry foreign key, so removing a resource cannot erase
its prior measurements. On first startup after this extension, an idempotent
additive migration copies each pre-existing current row into history once.
The latest accepted event replaces the current projection, including a later
`unavailable` event; readers never fall back to an older value. An unavailable
event for one resource cannot invalidate a newer valid event for another.

Only resources whose Registry status is active, provider is active at the
current epoch, plugin is applied, and service association is active enter the
current consumption aggregates. Revoked, stale, unavailable, or otherwise
inactive Registry resources remain outside current totals. Fresh `measured`
values alone enter measured subtotals; a measured zero remains a known value.
Fresh `estimated` database values are shown separately and do not reduce the
global contracted quota or make measured consumption appear complete.

## Provider port

Host code exposes `plugin_ports["core.customer_storage"]` as a scoped port.
The host catalog must explicitly allowlist this key for each provider that is
approved to report measurements. The provider receives only its bound port:

```python
port = context.services.plugin_ports["core.customer_storage"]
port.record(resource_id=registry_resource.id,
            usage_bytes=123456,
            assigned_bytes=1000000,
            state="measured",
            measured_at="2026-11-28T12:00:00+00:00")
```

`resource_id` is resolved by Core. The call deliberately accepts no
`account_id`, provider ID, storage path, or quota policy from the plugin. Core
derives account, resource type, service and owner from the Registry. The
provider may report only a Registry resource it owns and an active service in
an active account. Each write updates the canonical resource row, so duplicate
reporting cannot double-count it. Repeated reports append history while the
single canonical projection keeps the most recently accepted report.

For an active Registry relation between `site` and `hosting`, the contracted
roll-up treats the hosting as one storage unit and the linked sites as its
alternate breakdown. It prefers one fresh measured hosting total. If that is
not available, it may use the sum of all linked site readings only when every
linked site has a fresh measured value. A multiply-linked site makes the
hosting unit unknown rather than summing ambiguous totals. Known child values
remain a labelled known subtotal when the group is incomplete; they do not make
the contracted total complete.

`usage_bytes` and `assigned_bytes` are nullable non-negative integers up to
SQLite's signed 64-bit maximum. `state` is `measured`, `estimated`, `stale`, or
`unavailable`. `measured` and `estimated` require a value; `stale` and
`unavailable` require a null value. Missing, non-measured, future-dated, or
older-than-seven-day readings are unknown for total-consumption purposes;
they are never converted to zero. Providers must not mark an estimate as
`measured`.

The host source catalog's `port_keys` remains the approval boundary. The
plugin manifest cannot approve itself. In the DEV host composition, Maily is
approved in the static source catalog; SQL Manager and Backup Manager require
the same port to be explicitly approved in their private standalone catalog.
Servers Manager remains unapproved until it has a real byte-measurement source
and provider implementation. Approval is rechecked on every write, and plugin
lifecycle, Registry ownership, provider epoch, account, and service are also
checked before storage changes.

The candidate host measurement extension is documented in
[`HOSTING_STORAGE_MEASUREMENT_V1.md`](HOSTING_STORAGE_MEASUREMENT_V1.md). It
adds `measure(resource_id=...)` to the same scoped provider port, restricted in
Core to Servers Manager and current owned `hosting` resources. It remains
unavailable until a Filer agent and private Registry-to-agent bindings are
deployed and approved in DEV.

## Contracted and assigned quota

The Superadmin account infrastructure view stores one contracted limit per
account. The form accepts decimal `GB` (1 GB = 1,000,000,000 bytes) or binary
`GiB` (1 GiB = 1,073,741,824 bytes). Core stores integer bytes and retains the
selected display unit. The supported administrative write is:

`POST /dashboard/admin/core/accounts/{account_id}/storage/quota`

It requires the normal authenticated Superadmin authorization and Core CSRF
token. It updates only the contracted account value and emits
`customer_storage.quota_updated` into the existing `core_admin_audit` sink,
which MC-LOGS-02 projects in the existing Central Logs and Audit. It does not
alter package, service, or plugin limits.

Assigned service quota is the sum of current `assigned_bytes` readings and is
reported separately. It is unknown if any counted resource lacks a current
assigned reading. Remaining bytes are shown only when a contracted quota exists
and every counted resource has a fresh `measured` consumption value. The
summary also shows the known subtotal and count of unknown resources.
The customer infrastructure sheet shows mailbox count, assigned mailbox
quota, measured mailbox use and available mailbox space separately. Database
logical estimates have a separate subtotal. The global summary labels measured
and estimated values separately; a resource without a fresh measured value
keeps the global measured total incomplete. Type-to-category labels have one
central Core mapping, including `maily.mailbox` under Email and
`backup_archive` under Backups.

Providers should obtain an assigned service limit through the existing
`core.service_entitlements` capability and their own declared service key. The
provider contract uses the stable limit name `storage` with unit `bytes` when
that package limit exists; it must report `assigned_bytes` as null otherwise.
Core does not infer consumption from a service limit, and package limits do not
replace the separately configured account-wide contracted quota.

Backups have their own total and freshness completeness; policy is fixed to
`excluded_from_customer_quota` in v1. No automatic suspension or write blocking
is performed. The displayed enforcement value is always `monitoring_only`:
none of the current providers has been changed or certified to impose this
cross-service limit.

## Provider integration responsibilities

- **Servers Manager / Hosting:** report measured site/hosting bytes only after
  resolving an owned Registry resource and checking whether the site and its
  containing hosting resource represent distinct billable storage. Shared
  directories must map to one canonical storage resource ID; do not report the
  same bytes independently under both IDs.
- **SQL Manager:** report actual database allocation/usage in bytes for the
  selected, active Registry database. A granted server connection does not
  authorize reporting a database from another account.
- **Maily:** report per-mailbox byte usage from its provider's authoritative
  data; domain totals are not mailbox totals.
- **Backup Manager:** report backup bytes as `backup*` resources; v1 displays
  these separately and excludes them from the contracted quota.

Maily mailbox measurements use the canonical Resource Registry type
`maily.mailbox`; this Core compatibility does not change Registry metadata or
automatically make a measurement fresh. The SQL Manager provider is bound to
canonical database resources and must derive account, service and ownership
from the Registry on every write. Backup Manager may report only registered
backup resources; `backup_archive` is accepted as a separately displayed,
quota-excluded type by Core, but the currently installed Backup Manager
distribution does not declare or report it. Its candidate manifest change
must pass the official plugin deployment preflight before that provider is
installed or considered operational. Servers Manager has no approved storage
port or verified source of real byte counts, so it is not an operational
measurement provider yet. Until providers submit valid fresh measurements,
resources remain unknown and account aggregates remain incomplete.

## DEV host approvals (2026-11-28)

The approved Core port is `core.customer_storage`. The static Maily source
catalog binds it to Maily, and the standalone host catalog binds it only to
the named optional plugins after operator approval. The approved DEV entries
are SQL Manager (canonical `database` resources) and Backup Manager (backup
resources only; displayed separately and excluded from customer quota). No
port is granted to Servers Manager. These grants expose only the provider's
Registry-owner-scoped measurement operation; they do not grant resource
discovery, SQL privileges, storage paths, or quota enforcement.

Publication record: active Core release is
`atlas-storage-maily-port-fd096ef-r3`. The host catalog was updated atomically
under the deployment and plugin-operation locks. SQL Manager retains its
existing `database` Registry read scope; Backup Manager received only the
additional `backup_archive` Registry type. Servers Manager's entry is
unchanged. The previous catalog is backed up at
`/opt/47flare-core-standalone/private-backups/mc-storage-host-approvals-01/plugins.json.before-20261128T122157Z`
(mode 0600); its SHA-256 is
`e65df854bc320a8671a9f37cace6d74cb9a91fce72f49d76c27838f2bb388c08`.

Core promotion backups are under
`/opt/47flare-core-standalone/private-backups/`, and each promoted release has
a `current-rollback-*` reference. The immediate code rollback target is
`atlas-storage-approval-resolver-8a7b1d9`; restore the catalog backup only
under the deployment/operation locks, then restart Core and worker together.
No plugin wheel, plugin state, Registry record, MariaDB, or Stalwart data was
changed by this publication.

Validation used MC-DEVOPS-CORE-01 and 70 focused Core tests covering storage
accounting, source catalog, standalone composition, Registry ownership and
service entitlements. The post-change check returned Core and Gateway health
200, worker active/heartbeat, and all eight installed plugins
Desired=Applied. No real provider measurement was submitted as part of this
host-approval change.

Provider readiness remains distinct from permission:

- **SQL Manager 0.7.21:** the port is approved for its existing canonical
  `database` resources. Its agent may now validate an actual synthetic
  measurement; no MariaDB data or measurement was written here.
- **Maily 1.7.5:** Core accepts `maily.mailbox` and allowlists the port. The
  installed plugin has no reporting path yet, so real mailbox measurement
  remains pending with the Maily agent.
- **Backup Manager 1.3.2:** the port and `backup_archive` Registry scope are
  approved. That installed version does not declare/report `backup_archive`.
  Candidate 1.3.3 must still pass the official deployment preflight, which
  currently rejects this manifest contract delta as
  `wheel_contract_change_requires_host_approval`. No wheel was installed and
  that preflight was not bypassed.
- **Servers Manager 1.5.11:** no storage port is granted. Its real-byte source
  is still absent; it must not be reported as an operational meter.

The authorization boundary is the provider ID injected by the host plus the
canonical Registry resource. Core rejects a provider mismatch, inactive
account/plugin/service/resource, stale provider epoch, unsupported resource
type, missing port approval, and cross-account writes. Unknown or unavailable
measurements remain null/stateful; approval alone does not create a reading.
The global quota remains `monitoring_only`; no provider is certified to
enforce a cross-service limit.

## Security and audit

All customer reads and quota changes remain behind the existing authenticated
Superadmin account infrastructure route and backend `admin:core` authorization;
the selected account is rechecked as active. Provider writes are bound by the
host-allowlisted port, active plugin, owned Registry resource, provider epoch,
active account, and active service. Raw resource IDs and measurement payloads
are not written to `core_admin_audit`. Quota and measurement events use the
existing Core audit sink and appear in MC-LOGS-02; event entity is the account,
with the central audit view applying its normal reference hashing.

## Synthetic validation

`tests/test_customer_storage.py` creates three sites, two databases, six
mailboxes, a domain, a backup and a second account using SQLite fixtures. It
checks decimal/binary conversion, per-resource aggregation, canonical ID
deduplication, backup separation, unsupported types, provider ownership,
unknown/missing measurements and plugin-port allowlisting. It performs no
network or external storage operations.
