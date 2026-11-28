# Maily 1.7.4 — MC-LOGS-02

- Mission Control DEV, 2026-11-28.
- Plugin Contract v1.0 / Core API 1.1.0; audit integration contract MC-LOGS-02.
- This release adapts Maily's existing audit port to the Core-owned structured
  audit facade. It creates no audit database, table, or private event queue.
- Durable audit events cover explicit domain/mailbox association and revocation,
  domain and mailbox creation/removal, mailbox quota/state operations, refused
  operations, and connection diagnostics. Stalwart communication failures use
  the Core technical-event stream on a best-effort basis.
- Event payloads contain only stable event names, allowlisted operation/service
  metadata and a one-way hash of the resource reference. Actor and request
  correlation are derived by the Core. Caller text, addresses, IDs, exception
  details, passwords, tokens, and secrets are not copied to event payloads.
- DKIM selectors and status are read-only in this Maily release. There is no
  DKIM configuration write operation to audit; the page continues to display
  Stalwart DKIM state and DNS diagnostics. No Stalwart writes were used for
  validation.
- Historical Maily private audit rows are not backfilled. Central visibility
  applies to events emitted after deployment.
