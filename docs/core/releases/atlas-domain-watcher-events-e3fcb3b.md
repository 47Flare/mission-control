# Atlas DEV — Domain Watcher events to Core Notifications

- Active release: `atlas-domain-watcher-events-e3fcb3b`
- Core branch: `feature/atlas-notification-dispatcher`
- Core commits: `742618b` (worker service resolution by declared key), `e3fcb3b` (notification service query binding fix)
- Previous known-good release: `atlas-notification-dispatcher-00eeb25`
- Date: 2026-11-15 UTC

## Changes

- The host catalog approves only the additional `core.events` capability for `domain-watcher`; all other plugin entries and capabilities remain unchanged.
- The supervised worker resolves a notification's active service association using the `service_key` in that event's validated manifest policy. The host still checks the active account and service immediately before accepting publication. A concrete `service_id` remains compatible and must match the declared association when the host resolver is available. Missing or ambiguous associations fail closed.
- Fixed the host notification service lookup binding, which supplied three SQL values to a statement with four placeholders.
- No Domain Watcher code, plugin database, grants, SMTP settings, or other plugin configuration was changed.

## Validation

- Core suite: 197 tests passed after the final SQL fix.
- Focused event, administration, notification and route suite: 51 tests passed after the final SQL fix.
- Full Core repository suite: 1,178 tests passed, 18 skipped before the final SQL binding correction; the corrected code then passed the focused and full Core suites above.
- HTTPS `/core/health`: HTTP 200; TLS verification result 0.
- Chrome Plugin Manager: Domain Watcher 0.2.4 displayed Current, Desired and Applied as Active. Other installed plugins remained Active.
- The worker accepted and delivered three Domain Watcher events to the dispatcher. Three in-app notifications appeared in the administrative inbox for the active synthetic account. Notification and accepted-event counts remained three after service restart; no duplicate records appeared.
- The worker heartbeat is `ok`. Email remains disabled and no email deliveries were recorded.
- The administrative in-app preferences for the four declared Domain Watcher event types were enabled. Automated tests cover opt-out preferences, account isolation, permission revocation and service deactivation.
- The synthetic account currently has no eligible client recipients. Client-session preferences and revocation were therefore validated in the automated synthetic tests, not through a live client login.

## Historical outbox items

Ten older Domain Watcher outbox rows have no usable account/service context. They remain pending in the plugin's private store and are rejected by the host; the Core does not infer an account, alter plugin data, or create notifications for these rows. The three context-complete rows were accepted and acknowledged. The Domainer agent should provide a safe migration or retirement policy for those legacy rows.

## Backup and rollback

Private online SQLite backups, configuration copies, integrity results and SHA-256 records are stored outside Git:

- `/opt/47flare-core-standalone/private-backups/atlas-domain-watcher-events-20261115T174147Z` — before capability promotion.
- `/opt/47flare-core-standalone/private-backups/atlas-domain-watcher-events-fix-20261115T175602Z` — before the final Core correction.

All nine SQLite copies in each backup passed `integrity_check=ok` with zero foreign-key violations. Operational databases, configuration keys and their private hashes are not stored in Git.

Rollback code release: `/opt/47flare-core-standalone/current-rollback-atlas-domain-watcher-events-742618b` points to `atlas-notification-dispatcher-00eeb25`; the previous intermediate release and its rollback link remain preserved. Restore the `current` symlink atomically and restart only `47flare-core-standalone.service` and `47flare-core-plugin-worker.service`. Keep current databases during a code rollback; restore a database backup only for a specific data-integrity need.
