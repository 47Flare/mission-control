# SFTP Manager host integration — DEV status

Release Core: `atlas-sftp-host-02-5f9b9bf`  
Branch: `feature/mc-sftp-host-02`  
SFTP Manager: `0.3.0`  
Servers Manager: `1.5.4`

## Published host integration

- Core composes the approved `hosting_target_resolver` port using the existing Servers Manager resolver and the SFTP agent.
- The private host configuration is `/opt/47flare-core-standalone/instance/sftp-manager-host.json`. It contains explicit Registry-to-agent bindings and the pinned SFTP endpoint; it is not part of Git.
- The approved agent remains the existing DEV `demo6` profile. No second SFTP server was created.
- The service catalog entry `sftp-manager.access` is associated only with the synthetic account `Atlas Servers Manager Test A 20261114`.
- The Plugin Manager reports all seven plugins `Current/Desired/Applied=Active`; Core HTTPS health is 200 and Core/worker are active.
- Focused host integration and contract-transition tests: 14 passed.

## Operational validation and remaining blocker

Through the authenticated Superadmin UI, a synthetic server anchor and development hosting were created and associated only with account A. Both records showed `Registry=synced`; the A infrastructure view showed both resources active. The SFTP Manager listed the new hosting, while account B showed no available hostings.

The new A hosting still displayed `Não configurado`. The host resolver requires an explicit tuple of **Registry** account, hosting, and server resource IDs. The SFTP Manager UI exposes the hosting Registry ID in its route, but the current Superadmin infrastructure view and Servers Manager detail pages do not expose the parent server Registry ID. Their local Servers Manager IDs are not interchangeable with Registry IDs. Guessing or reading the plugin/Core SQLite directly would bypass the supported lookup boundary, so no such lookup was performed.

The attempted private binding update was rolled back atomically from its protected backup after it did not resolve the hosting. The original single binding remains active in the private config; its mode and `flarecore` ownership were verified. The protected backup is retained under `/opt/47flare-core-standalone/private-backups/` as `sftp-host-rebind-20261127T2204Z.json`.

No SFTP key/access was created; no upload, download, authentication, or revoke test was run. The newly created synthetic A server and hosting remain active and contain no customer data. Account B has no SFTP service association or hosting binding.

### Minimum follow-up

Provide an authorized, account-scoped way for a Superadmin to obtain the Registry IDs returned by the official resource view (for example, display the IDs in the existing account infrastructure view). Then add an explicit A-only binding for the two returned resource IDs and repeat the key-authentication, restricted transfer, audit, and revocation checks. Do not infer resource identity from names or local IDs.

## Backups and rollback

- Core rollback symlink: `/opt/47flare-core-standalone/current-rollback-atlas-sftp-host-02-5f9b9bf`.
- Core release backup: `/opt/47flare-core-standalone/private-backups/mc-sftp-host-02-release-20261127T212438Z`.
- Prior host configuration backup: `/opt/47flare-core-standalone/private-backups/mc-sftp-host-02-20261127T211021Z`.
- Plugin deploy backup: `/opt/47flare-core-standalone/backups/plugin-sftp-manager-20261127T211212Z`.
- Binding update rollback copy: `/opt/47flare-core-standalone/private-backups/sftp-host-rebind-20261127T2204Z.json`.

Rollback of the Core release or plugin distribution must use the documented host-owned release/plugin deployment procedure. Restore host configuration only from a protected backup, preserving owner and mode.
