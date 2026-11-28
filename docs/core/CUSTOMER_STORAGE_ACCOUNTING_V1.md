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
reporting cannot double-count it.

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
plugin manifest cannot approve itself. Maily is approved in the Core source
catalog; Backup Manager is approved separately in the private standalone
plugin catalog only for its exact `backup_archive` contract. No other plugin
receives this port. Approval is rechecked on every write, and plugin lifecycle,
Registry ownership, provider epoch, account, and service are also checked
before storage changes.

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

The host allowlist approves `core.customer_storage` only for Maily and Backup
Manager. Maily mailbox measurements use the canonical Resource Registry type
`maily.mailbox`; this does not change Registry metadata or automatically make
a measurement fresh. Backup Manager's `backup_archive` resources remain
separate from the contracted quota. Until a provider submits a valid fresh
measurement, the resource remains unknown and the account's aggregate is
incomplete.

The standalone composition may request a provider-bound port before the
Plugin Manager publishes its newly constructed runtime reference. Port binding
therefore checks the immutable host source allowlist; every write rechecks the
live plugin state, port approval, active account/service, provider epoch, and
Registry ownership. A previously issued port loses write authority as soon as
any of those live checks fails.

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
