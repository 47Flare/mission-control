# Core plugin lock stability — DEV release

## Cause

The Core startup composition and worker callback batches both requested the
same exclusive plugin-operation lock. A legitimate holder therefore made
startup wait until `PluginOperationBusy` escaped, which could fail the Core
service and produce HTTP 502 during its restart cycle. The worker had the same
failure mode when composing during a valid operation. Historical logs proved
the lock timeout and service failures, but did not preserve enough metadata to
identify the original holder with certainty.

## Change

Release `atlas-core-stability-02-7646408` applies a five-file overlay on the
runtime that was active at promotion (`atlas-mc-logs-02-a4c7ea7`). It adds a
writer-preferring shared/exclusive lock for plugin operations, a separate
exclusive composition lock, sanitized owner/mode/wait/duration/result events,
and worker retry on expected lock contention. State mutations and artifact
promotion remain exclusive. No database migration, plugin code change, or
host configuration change was made.

Changed files:

- `core/plugin_admin.py`
- `core/plugin_artifact_executor.py`
- `core/plugin_operation_lock.py`
- `core/plugin_worker.py`
- `core/standalone.py`

## Validation

- Local lock and worker tests: 47 passed; 5 platform-specific skips.
- Linux CT 47000 lock and worker tests: 12 run, 11 passed and 1 privileged
  ownership case skipped under the service account; that ownership case then
  passed separately as root.
- Candidate Python compilation: passed.
- Active release diff: exactly the five files above; no additions or removals.
- Post-promotion HTTPS health: 200.
- Core and worker: active/running, `NRestarts=0`.
- Last ten minutes of worker journal: 30 `plugin_task_finished`, zero startup
  lock-wait, zero operation-lock-busy, and zero task-failure events.
- During promotion, systemd also hit its `StartLimitBurst=3` / five-minute
  guard after closely spaced worker start requests. The worker had already
  composed the candidate and entered callbacks; the journal showed no lock
  contention or composition error. Recovery cleared only the worker's
  `start-limit-hit` state and started that service, without restarting Core.
  Follow-up checks showed the worker active/running, `NRestarts=0`, 70 callback
  lock acquisitions in three minutes, and zero startup waits, lock-busy,
  task-failure, or start-limit events.
- Plugin Manager: eight plugins Desired=Applied=Active in one composition:
  Backup Manager 1.3.1, Core2 Reference 1.0.0, Domain Watcher 0.2.5, Maily
  1.7.4, Servers Manager 1.5.8, SFTP Manager 0.3.5, SQL Manager 0.7.20, and
  Ticker 1.4.4.
- Unauthenticated HTTP checks: login 200; Logs and Audit and SFTP routes
  returned 401 as protected pages, not 502. The browser automation could not
  attach to the existing tab debugger; the native Chrome window was then used
  to confirm that the authenticated Logs and Audit page and SFTP hosting detail
  loaded without errors.

## Backup and rollback

Consistent SQLite Online Backup API snapshot:
`/opt/47flare-core-standalone/private-backups/mc-core-stability-02-20261128T0447Z`

All 13 database backups passed `PRAGMA integrity_check`. Backup manifest
SHA-256: `cef99147ab537c2d8ff493d5d1000a7815e1fc959160a73a026745b36a01fcc7`.

The previous release is preserved by
`/opt/47flare-core-standalone/current-rollback-atlas-core-stability-02-7646408`,
pointing to `atlas-mc-logs-02-a4c7ea7`. Rollback is code-only: atomically point
`current` back to that release and restart the Core standalone and plugin
worker. Do not restore the SQLite snapshot over later writes; this release has
no schema or data changes.

## Source

Branch: `fix/mc-core-stability-02`
Source commit: `7646408654dd51f6582e4f1f2876d80f467dc412`
