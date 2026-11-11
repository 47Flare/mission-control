# Atlas client invitation — candidate record

- Recorded: 2026-11-11 UTC
- Branch: `feature/atlas-client-invites-email`
- Source baseline: `3dd246e` (previous account-form correction)
- Previous standalone release observed on CT 47000: `atlas-account-form-6fef25d`
- Candidate: this branch commit; not installed on CT 47000
- Reason: require unique client email, avoid duplicate user/membership operations, and deliver one-use activation links through Core-owned transactional mail.
- Preserved: the live standalone database, existing Superadmin identity, existing account and pending client identity, and the active release. No production records, credentials, or mailboxes were changed.
- Tests: 31 targeted tests passed using synthetic SQLite, identities, and fake SMTP. Chrome local preview verified account association, invitation flow through fake SMTP, activation from the URL fragment, and client login.
- Live checks: read-only inspection found one matching active account and one pending client identity, without a membership or activation token. The audit does not record failed POST requests, so the precise failed operation cannot be proven; a repeated user submission rejected as a duplicate email is the most likely explanation.
- Mail transport: TLS and certificate hostname validation to `mx.47flare.com:465` succeeded from CT 47000. The standalone Core service has no SMTP username/password configured, and SMTP authentication was not attempted. No invitation was sent to a real person.
- Provisioning: `deploy/standalone/provision_core_smtp.py` prompts without echo, authenticates using verified TLS without submitting a message, and only on success writes a root-only systemd environment file outside the release plus a unit drop-in. It does not restart the service.
- Backup: no deployment was performed, so no new production backup was created and there is no backup hash for this candidate. Existing backups were left untouched.
- Rollback: no release switch or schema migration was applied. The prior release remains active; rollback consists of continuing to serve `atlas-account-form-6fef25d`.
- Publication gate: provision the existing `support@47flare.com` SMTP credential directly to the standalone service environment using the operator's private secret channel. Set `FLAREBO_SMTP_USERNAME=support@47flare.com` and `FLAREBO_SMTP_PASSWORD` outside Git. Verify SMTP authentication without sending a message; do not send any live invitation as part of this promotion. Then create a consistent SQLite backup and hash it before installing the candidate. Never put the secret or backup data in Git.

The durable commit containing this record and implementation is the candidate identifier. No customer data or operational backup is included in Git.
