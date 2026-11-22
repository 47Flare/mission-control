# SQL Signon canonical redirect across Gateway mounts

## Cause

phpMyAdmin 5.2.3 uses an absolute `SignonURL`. The SQL Manager can launch the
same phpMyAdmin upstream under either the read target
`sql-manager.database` or the write-enabled target
`sql-manager.database.write`. The configured SignonURL points at the read
mount. A browser session established for the write target is intentionally
bound to that target, so following the unchanged read-mount redirect correctly
received HTTP 401 from the Gateway.

## Fix

The proxy now rewrites an absolute public Gateway redirect from a sibling mount
to the current mount only when both mounts have the same normalized public
origin, the same exact upstream origin and base path, and non-overlapping,
non-empty prefixes. The suffix, query, and fragment are preserved. Redirects to
another configured target or a different upstream are left untouched. The
session remains target-bound and the Core authorization check still runs on
every request.

No `SignonURL`, broker, SQL credential, phpMyAdmin, or authorization policy is
weakened or changed by this correction.

## Regression coverage

The HTTP proxy test launches a write-target session, follows an absolute
SignonURL under the read mount, and verifies the redirect is kept under the
write mount and reaches the synthetic Signon handler. A second case confirms a
redirect to another target backed by a different upstream is not rewritten.

Run `python -m unittest tests.test_application_gateway -q` from the Core
worktree.

## Rollback checkpoint

The pre-change DEV release and its private backup remain the rollback point.
Rollback restores that release as `current` and restarts the Core and Gateway
proxy services. It does not touch the SQL Manager distribution, lab MariaDB,
phpMyAdmin configuration, or CT 247.

Deployment release and backup identifiers are recorded here after the DEV
validation is complete.
