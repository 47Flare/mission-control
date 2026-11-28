# Backup Manager 1.3.3 — Customer Storage Accounting provider

## Implemented

- Declares `backup_archive` as a Backup Manager Resource Registry resource.
- Reports each active ZIP's current file length through the host-scoped `core.customer_storage` port with a UTC `measured_at` value and no assigned quota.
- Registers the resource under the active `backup-manager.archives` service for the artifact's account. The external reference is a SHA-256 pseudonym, not the download identifier.
- Reports absent ZIP files as `unavailable`/`None`, retries pending measurements in the existing periodic task, and revokes Registry resources on expiration or administrative revocation.
- Stores only the canonical Registry resource ID, revision, and provider service ID alongside the existing artifact record; no new table or inventory was added.
- Core v1 classifies `backup_archive` separately and excludes it from contracted customer quota. The plugin does not enforce or declare a global customer quota.

## Host-owned approval required

The active DEV catalog entry for `backup-manager` currently has `port_keys: []`. The manifest also changes `resource_registry`, and the active MC-DEVOPS-01 preflight compares that field and rejects unapproved contract changes with `wheel_contract_change_requires_host_approval`. The host owner must approve the manifest's `backup_archive` resource type and add `core.customer_storage` to the host distribution's `port_keys`. The plugin cannot grant either approval to itself. Until then the integration fails closed and does not register or report measurements.

## Validation

Local synthetic provider tests cover measured ZIP bytes, pseudonymous resource references, unavailable files as unknown, no-port behavior, account A/B isolation, and Registry revocation on expiration. The existing Backup Manager suite is also run. No production/customer resources are used. Core sink acceptance and customer-account display require the host approval and cannot be claimed from the current catalog.
