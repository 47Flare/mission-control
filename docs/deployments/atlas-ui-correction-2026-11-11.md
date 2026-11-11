# Atlas UI correction — 2026-11-11

- UTC: 2026-11-11 12:30
- Source commit: `54e6c434fa45d979c514ada171940cf7a3ed9e2e` (UI work: `26ed464`, autofill correction: `54e6c43`)
- Release: `atlas-dock-superadmins-54e6c43-v4`
- Previous stable release / rollback target: `atlas-dock-superadmins-3dcacd3-v2`
- Intermediate candidate preserved on disk: `atlas-dock-superadmins-26ed464-v3`
- Reason: restore the existing launcher presentation; keep theme, locale and logout controls inside the tool-menu footer; compact Superadmins; prevent Chrome from pre-filling invitation/promotion fields before use.
- Preserved files and data: prior code/releases, standalone SQLite, plugin-state SQLite, session/config files and systemd unit/drop-ins. No database migration or customer-data mutation is part of this UI correction.
- Private consistent backup directory: `/opt/47flare-core-standalone/backups/atlas-ui-fix-20261111T123000Z` (not stored in Git).
- SHA-256 `standalone.sqlite3`: `728b49550ad3e670088c841331af5333304866b572ad4c166251ebdd7c9dd81a`
- SHA-256 `plugin-state.sqlite`: `c5c7ff34df7319ec73242ea462622e734f5ab4629961d113ccd17729482b96ae`
- SHA-256 `systemd-config.tar.gz`: `b9790db5139e56308a74de31688b4c4d8795feeb90196af2ab9aa49a381887f9`
- Integrity checks: both SQLite backups returned `ok`.
- Operational features before this update: Superadmin login, Core dashboard, customer/accounts, users, servers, permissions, audit, plugin manager, theme/language/logout preferences.
- Verification: targeted identity/admin tests; synthetic browser preview; real Chrome on HTTPS; desktop and mobile layout; theme and PT/EN switch; logout; exactly one dock; local brand SVG; last-Superadmin revoke unavailable; autofill issue reproduced and guarded while retaining `autocomplete="current-password"` on reauthentication fields.
- Rollback: remove `/etc/systemd/system/47flare-core-standalone.service.d/zzzzz-atlas-ui-fix.conf`, run `systemctl daemon-reload`, then restart `47flare-core-standalone.service`. The existing later drop-in selects release `atlas-dock-superadmins-3dcacd3-v2`. Leave live SQLite and private backup files untouched for this code-only rollback.
