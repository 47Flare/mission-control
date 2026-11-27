# SFTP Manager multi-agent host configuration — DEV

**Release:** `atlas-sftp-multiprofile-b3e3715`  
**Source branch:** `feature/mc-sftp-multiprofile-01`  
**Code commit:** `b3e3715ee9379cee11c19c7b7753c4a851dd8ff5`  
**Base release:** `atlas-sftp-registry-id-01-d174fe3`

## Change

The candidate was made from the complete active Core release, not by replacing
it with an older checkout. The application tree differs in exactly one file:
`app/core/sftp_manager_host.py`. The host adapter now accepts the original v1
demo6 configuration and an explicit v2 allowlist of multiple agents and
profiles. Each request selects one exact account/hosting/server binding and
passes only that binding and its configured agent projection to the official
Servers Manager Registry resolver. Registry identity, current account context,
resource relation and permission checks remain in that resolver.

The v2 config contract and limits are documented in
[`SFTP_MULTIPROFILE_HOST_CONFIG_V2.md`](../SFTP_MULTIPROFILE_HOST_CONFIG_V2.md).
The private operational config was not changed: it remains format 1 with one
active demo6 binding. No second agent was configured or contacted.

## Validation and deployment

- Focused host tests: 13 passed, covering v1 compatibility, two configured
  agents, binding selection, cross-account rejection, unknown agent/profile,
  Registry identity mismatch, endpoint constraints, and unauthorized
  capabilities.
- `py_compile` and `git diff --check` passed.
- The candidate module was preflighted as `flarecore` against the exact private
  live configuration before and after activation; it normalized the existing
  demo6 config to one agent, one profile and one active binding.
- The release tree was cloned from the active release and overlaid with the
  source module whose SHA-256 is
  `3dddce7636fbb05cf328be37d6a105d2093a8c9b8d2e61003a96355ca57f2da3`.
- Final Core and Gateway health checks returned HTTP 200. Core and worker are
  active; the worker heartbeat is `ok`. The Plugin Manager reports eight
  plugins Desired=Applied, with versions unchanged: Backup Manager 1.2.1,
  Core2 Reference 1.0.0, Domain Watcher 0.2.5, Maily 1.7.3, Servers Manager
  1.5.7, SFTP Manager 0.3.0, SQL Manager 0.7.18 and Ticker 1.4.3.

Two earlier promotion attempts rolled back automatically while deployment
checks were being corrected: one checked the worker heartbeat in the wrong
SQLite file; another treated a transient startup health response as final.
The final run reads the heartbeat from `plugin-events.sqlite3`, waits for
health to become 200, and completed without rollback.

## Backup and rollback

- Consistent SQLite Online Backup API snapshots: 13 databases, each passed
  `PRAGMA integrity_check`, foreign-key check, and SHA-256 verification.
- Backup directory:
  `/opt/47flare-core-standalone/private-backups/mc-sftp-multiprofile-b3e3715-20261127T230315384423915Z`
- Rollback symlink:
  `/opt/47flare-core-standalone/current-rollback-atlas-sftp-multiprofile-b3e3715`
  → `atlas-sftp-registry-id-01-d174fe3`.
- A code rollback must keep current operational databases and restore only the
  `current` symlink, then restart Core and worker through the host-owned release
  procedure. Do not restore the SQLite snapshot for a code-only rollback.

## Remaining validation

The new multi-agent schema and resolver isolation are covered locally. A second
synthetic agent/profile, its Registry binding, and real SFTP key, transfer and
revocation tests were deliberately not created in this Core publication. Those
operations belong to the SFTP agent and require a separately authorized
synthetic lab profile. The existing demo6 endpoint and binding were not
modified.
