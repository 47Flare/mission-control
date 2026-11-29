# MC-CUSTOMER-ACCESS-FUNCTIONAL-02

## Scope

This change connects the existing customer access panel to the Core's invitation, password recovery, Google OAuth, session, membership and permission services. It does not create a second identity or authorization store. Mutations remain behind the Superadmin-only Core administration route, CSRF validation and the existing audit layer.

## Operations in the customer account panel

- Invitation creation, retry and invalidation use the existing one-time activation token service. Tokens are stored as hashes, expire after 48 hours and are invalidated when a new link is issued. Delivery state is shown as sent, failed or uncertain; “sent” means the configured mail transport accepted the message, not proof of mailbox delivery.
- Password recovery uses the existing recovery store and configured transactional mailer. The panel never receives a password or raw recovery token. The normal recovery flow hashes and consumes its one-use token and advances the client's credential epoch, invalidating prior sessions. Temporary passwords are deliberately not issued.
- Google linking uses the existing OAuth `state`/session flow and requires Superadmin reauthentication. The callback accepts only a verified email matching the selected identity. Unlinking keeps the Core identity and requires a remaining local-password or WebAuthn method; it advances the session epoch.
- Membership suspension is scoped to the selected account and does not disable or delete the global identity. Reactivation changes only that membership. The active membership is rechecked by the Core on client context selection and authorization.
- Individual and all-session revocation use the Core session epoch/ledger. Session inventory is bounded to 50 records per identity and displays no IP address, user-agent, cookie or session bearer value. Only a SHA-256 session reference is submitted for individual revocation.
- Role and explicit permission changes continue to use the existing membership/grant services. The panel shows package availability separately from explicit grants and the current effective result from `has_permission`; package entitlement alone is not presented as a user grant.
- The last successful client sign-in is stored as UTC with the method (`password` or `google`). Legacy sessions are marked `unknown` until a subsequent login.

## Schema and lifecycle

Administration schema version 8 adds `core_membership_access`, `core_client_sessions` and the `core_users.last_login_at` / `last_login_method` columns. Startup accepts only the recognized v7→v8 upgrade and applies the existing transactional, additive schema initializer while holding the Core composition lock; it does not create a missing database or guess at an older schema. The session ledger stores only a SHA-256 digest of a random session identifier. Client session validation checks identity status, credential epoch, revocation and the configured permanent-session lifetime; the default lifetime remains four hours.

## Validation

The focused identity, invitation, recovery, Google configuration and client journey suites are recorded with the release commit. Tests use isolated SQLite instances and synthetic `example.test` identities. Mock mail transport proves token handling and UI states; it does not prove live SMTP delivery. A browser-based Google consent flow and real mailbox delivery require the existing synthetic account and an authorized test mailbox and are not simulated by these unit tests.

## Publication and rollback

The Core promoter packages only the changed runtime files as an overlay on the release active immediately before promotion. The promoter takes a consistent SQLite Online Backup, acquires the Core/plugin deployment locks, verifies the expected active release, health-checks Core and Gateway, and restores the prior release automatically if validation fails. Rollback is performed only through the official Core release promoter; do not restore an old SQLite backup over later writes.
