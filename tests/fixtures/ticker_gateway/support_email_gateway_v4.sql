BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_email_outbox_recipients (
  outbox_id INTEGER NOT NULL REFERENCES ticket_email_outbox(id) ON DELETE RESTRICT,
  email TEXT NOT NULL COLLATE NOCASE,
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sent','failed')),
  failure_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(outbox_id,email)
);
CREATE TABLE IF NOT EXISTS ticket_email_gateway_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_key TEXT NOT NULL UNIQUE,
  action TEXT NOT NULL,
  ticket_id TEXT REFERENCES tickets(id) ON DELETE RESTRICT,
  detail TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_email_gateway_state (
  mailbox TEXT PRIMARY KEY,
  state_token TEXT,
  updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(4, datetime('now'));
COMMIT;
