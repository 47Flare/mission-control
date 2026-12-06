# MCP 0.3.0 runtime recovery and bootstrap boundary

## Recovery transaction

`host_runtime.py install` and `rollback-install` use the shared exclusive lock
`/run/lock/47flare-plugin-deploy.lock`. Before mutating the unit, release link,
or runtime, the operation records the prior `current` target, unit bytes, mode,
UID/GID, active/enabled state, and a private recovery journal under the
root-only MCP backup directory. A root-only marker blocks another install while
recovery is pending.

Recovery stops the candidate service; restores the exact unit bytes, owner and
mode atomically; reloads systemd; restores `current` atomically through
`.current-rollback`; restores and verifies the previous active/enabled state;
then verifies the unit and target before deleting candidate/staging data or
transition files. Backups and the journal are retained. The candidate release
is not removed when any recovery step fails.

An incomplete attempt is reported as `recovery_required`, with separate
sanitized original and recovery reason codes. `recovery-state` reports the
pending transaction (without arguments it reads the root-owned marker).
`recover-install <backup_id> <release>` resumes that same idempotent recovery;
`rollback-install <backup_id> <release>` starts the same transaction for an
explicit rollback. A successful install preserves its backup and journal for
later rollback. Recovered and installed states are distinct.

### Operator recovery procedure

These commands are for an authorized host operator after the helper has been
provisioned through an approved path. They are documentation only; this change
does not run them against CT 47000.

1. If install reports `mcp_install_failed_recovery_required`, run
   `47flare-mcp-host-runtime.py recovery-state` and record the backup/release
   identifiers and sanitized original/recovery codes.
2. Retry only the bounded command
   `47flare-mcp-host-runtime.py recover-install <backup_id> <release>`.
3. Repeat `recovery-state <backup_id>` and require `status=recovered`. If it
   remains `recovery_required`, stop and use the host administrator's approved
   recovery process. Preserve the backup directory, recovery marker, candidate
   release, and `.current-rollback`; do not delete or hand-edit them.
4. For a deliberate rollback after a successful install, use
   `47flare-mcp-host-runtime.py rollback-install <backup_id> <release>` and
   verify the reported recovery state. This is the same recovery engine, not a
   second sequence of systemd/symlink mutations.

## Bootstrap boundary

The supported plugin development wrapper exposes `status`, `verify`,
`publish`, and `deploy`; the Core release promoter is restricted to `core/`
overlays; the plugin executor updater updates the plugin executor only. None is
a bounded updater for `/usr/local/sbin/47flare-mcp-host-runtime.py`. The MCP
runtime installer cannot securely bootstrap itself because its trust anchor is
the helper being installed. A generic container executor or arbitrary root
command is not an acceptable substitute.

Therefore an initial administrative provisioning operation is still required
unless DevOps supplies a separately reviewed host-owned bootstrap action. Such
an action must use a fixed source ref/blob SHA-256 and fixed destination, the
shared deployment lock, private root-only backup, atomic write, owner/mode and
installed-hash verification, and automatic rollback on failure. Its interface
must not accept caller-controlled paths, commands, or URLs. No such mechanism
is added here.

## Release and provenance semantics

The MCP wheel SHA-256, runtime bundle SHA-256, and GitHub artifact ZIP digest
are separate subjects and must remain separately reported. The receipt binds
the approved source commit and installed wheel/payload inventory to the
approved bundle pin. It continues to state `archive_hash_attested=false`:
recording a bundle digest locally does not prove a trusted external archive
attestation.

## systemd unit comparison

The previously observed active unit SHA-256
`464ee32a18c688783338f997bd02b058695a955a286e89a3c7b48b990777fa52` matches
the repository unit at commit `16a99e1e3dd5f5d0b5d9b06cc37a3e8127f1a95c`.
The candidate unit SHA-256 is
`a83b304d6d17df065b71a711f41a8ebc279fc335de8bc377c0e8c1e9dda34766`. A
semantic diff against that source shows exactly one textual change:

| Directive | Previously active | Candidate | Effect |
|---|---|---|---|
| `Description` | `47Flare Mission Control MCP (read-only)` | `47Flare Mission Control MCP (versioned release)` | systemd display text only |

`User=flarecore`, `Group=flarecore`, `WorkingDirectory`, `EnvironmentFile`,
`ExecStartPre`, `ExecStart`, `ExecStartPost`, all hardening/capability
directives, restart policy/timers, timeouts, signal, umask, logging, unit
dependencies, start limits, and `WantedBy` are byte-identical. The rollback
backup records the prior unit bytes, mode, UID, and GID and restores them
through an atomic same-directory replacement. The unit backup has not been
modified or discarded.

The active-unit hash was re-confirmed in the authorized read-only preflight on
2026-12-05. The current CT status, lock inode/contract, MCP release, backup
inventory, Core/Gateway health and composition are recorded in
[HOST_BOOTSTRAP_DEV_PREFLIGHT_2026-12-05.md](HOST_BOOTSTRAP_DEV_PREFLIGHT_2026-12-05.md).
No changes were made to CT 47000. The helper is absent and Host Lifecycle
services are inactive, so the file-level unit comparison is not approval to
install or restart anything.

## M2 predecessor: live check, no retroactive receipt

The host-owned rollback catalog now has a dedicated M2 predecessor entry for
`mcp-bde35ee`, restricted to `rollback` and `verify`. Its lifecycle artifact
field is the **observed MCP 0.2.0 wheel digest**, not a historic bundle digest.
The expected source commit is `bde35ee4e9902201896ddb19e6645064e8bfc59e`;
the installed wheel digest is
`cb64b1a0a9b134a95b3f26519e6924203a28337e96438db254788fd9440b2653`; the
requirements-lock digest is
`1eb258842436bc78a2097256d8688b9bd037b415c71dca94a213ca994cf78979`; and
the previously observed unit digest is
`464ee32a18c688783338f997bd02b058695a955a286e89a3c7b48b990777fa52`.

The read-only CT preflight independently checked the live M2 lock, all 30
wheelhouse entries against that lock, the M2 wheel digest, its seven non-RECORD
members against installed files, the installed RECORD rows, and three MCP
source members against the exact Git source commit. The candidate verifier
performs the same class of live check and also checks effective systemd,
service state, current-link stability, and the absence of interrupted
transitions. Its result is explicitly `legacy_live_check`,
`receipt_present=false`, `archive_hash_attested=false`. It does not write a
receipt and does not claim the historic M2 bundle SHA was attested on-host.

This M2 approval is not an installable release and cannot be selected as an
install target. After explicit M3 rollback or automatic M3 recovery, the
adapter must pass the M2 live check before reporting success. If the journal is
missing, reconciliation may report `no_mutation_verified` only when the
current M2 release, unit and service verify and no marker, temporary symlink,
orphaned M3 release, or M3 staging directory exists. A mismatch remains
`recovery_required`; it is never converted into the empty baseline.

The M2 predecessor/catalog changes passed permanent Linux CI #27 on commit
`1746ea76af40e6ce4593b526194fd3ada3cca043`; all 260 workflow tests passed
with zero skips. This validates Linux temporary-directory suites, not a real
CT/systemd lifecycle. The host helper is still absent on CT 47000 and the Host
Lifecycle units are inactive. No M3 operation has been run there.
