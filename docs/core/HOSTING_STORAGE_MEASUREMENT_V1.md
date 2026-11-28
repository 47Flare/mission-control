# Hosting Storage Measurement v1

Status: Core support and the fixed synthetic measure-only Filer runner are in
the active standalone DEV release `atlas-hosting-storage-unblock-1e0607f`.
The Servers Manager host catalog also approves `core.customer_storage` for
that plugin. No Filer endpoint or private A/B resource binding is installed in
CT 47001 yet, so DEV does not currently produce a live hosting measurement.

## Public provider contract

The host exposes the existing host-owned port only to explicitly allowlisted
providers:

```python
measurement = context.services.plugin_ports["core.customer_storage"].measure(
    resource_id=hosting_resource.id,
)
```

The Core accepts a canonical Registry `hosting` resource ID, never a path,
hostname, endpoint, account ID, server ID, or agent-local ID from the plugin.
`servers-manager` is the only provider allowed to call this operation. Core
rechecks the active plugin, `core.customer_storage` approval, active account,
Registry provider epoch, active service, and resource ownership on every call.
The configured binding must also match the same Registry account, hosting, and
the unique active Registry relation to a server/VM/container.

Response:

```json
{
  "resource_id": "<canonical Registry hosting ID>",
  "usage_bytes": 123456,
  "measured_at": "2026-11-28T12:00:00+00:00",
  "completeness": "complete",
  "error_code": null
}
```

`completeness` is `complete`, `partial`, or `unavailable`. A partial result may
carry the known subtotal, but it is not a billable total. An unavailable result
has `usage_bytes: null`. The Servers Manager must write only `complete` as
`state="measured"`; partial/unavailable must be recorded as
`state="unavailable", usage_bytes=None`. A complete empty tree is a legitimate
zero-byte measurement. Core never translates an error or missing reading to 0.

The Core writes only sanitized account-level events to the existing audit
sink: `customer_storage.measurement_requested` and
`customer_storage.measurement_failed`. No paths, credentials, or measurement
contents are logged.

## Filer protocol

The existing Filer HMAC v2 `/v1/files` request adds one operation: `measure`.
It accepts only the empty relative path and no arguments. It cannot list or
return filenames. The root remains pinned in each Filer process's trusted
configuration; the Core host resolves the Registry resource and selects an
agent-local root through its private binding. HMAC signature, timestamp window,
durable nonce replay protection, HTTPS CA verification, bounded response,
concurrency limit, and agent audit remain required.

The Filer traverses from a pre-opened root descriptor using streaming directory
iteration and non-following directory-relative metadata calls. It does not read, write, or change customer
files. Symlinks, mount/device boundaries, special files, inaccessible entries,
timeouts, and node/byte limits yield a partial status with a sanitized reason.
Allocated file blocks (`st_blocks * 512`) are used, and hard-linked inodes are
counted once within that root. The Filer returns no file paths or names.

## Private host binding

When a Filer agent is deployed and verified, the standalone instance may have
`hosting-storage-agents.json`, mode `0600`, owned by the Core service user. Its
format is:

```json
{
  "format": 1,
  "agents": {
    "agent-ref": {
      "endpoint": "https://10.50.0.20:9443/v1/files",
      "ca_bundle": "/etc/47flare/filer/agent-ca.pem",
      "key_file": "/var/lib/47flare-core-standalone/filer/agent.key",
      "hosting_ids": ["<agent-local 32-hex root ID>"]
    }
  },
  "bindings": [
    {
      "account_id": "<Registry account ID>",
      "resource_id": "<Registry hosting ID>",
      "server_resource_id": "<Registry server/VM/container ID>",
      "agent_id": "agent-ref",
      "agent_hosting_id": "<configured agent-local root ID>",
      "status": "active"
    }
  ]
}
```

The endpoint must be a private literal-IP HTTPS URL pinned to `/v1/files`. The
CA path must name a regular file; the HMAC key path must be a regular file
private to the Core service user. One Filer root may bind to only one canonical
Registry hosting resource. Missing or invalid configuration disables
measurement. No public configuration route is provided.

The synthetic deployment candidate provides two fixed profiles only:
`a` on `10.50.0.101:9450` and `b` on `10.50.0.101:9451`. Each has a separate
UID, HMAC key, TLS key, nonce database, audit file, and fixed root. The roots
are root-owned, group-readable and non-writable (`0550`); service state is
private to its dedicated UID (`0700`). The runner rejects paths, profiles,
operations, and arguments outside this fixed configuration. It does not
provide a generic Filer installer or customer-configurable endpoint.

The Core audit validator accepts canonical account IDs (`acc_` plus 32 lower
case hexadecimal characters) as well as the legacy bare 32-character form.
Hosting IDs remain strict 32-character hexadecimal identifiers. This is
required because the Registry's real account IDs use the `acc_` prefix.

## Canonical accounting unit

Measure the complete hosting root once. Sites contained within that hosting
are an alternate breakdown, not additional storage units. The existing
`SQLiteCustomerStorage.account_summary()` already prefers a hosting measurement
and falls back to the complete set of related site measurements only if the
hosting aggregate is absent; it never sums both. A shared physical root must
not be bound to multiple Registry resources.

## Validation and operational status

The synthetic tests cover allocated bytes, empty and nested trees, symlink and
device skips, inaccessible subdirectories, timeout/node bounds, hard-link
deduplication, response validation, host allowlisting, and cross-account/server
binding rejection. Linux descriptor-walk tests must run on Linux before
claiming actual Filer filesystem validation. The active Mission Control DEV
must also have supervised Filer endpoints and the private bindings above;
without those, the Core correctly returns `storage_measurement_unavailable`
and no usage value may be advertised as measured.
