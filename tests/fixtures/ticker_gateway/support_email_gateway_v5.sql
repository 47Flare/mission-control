BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_email_delivery_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  outbox_id INTEGER NOT NULL REFERENCES ticket_email_outbox(id) ON DELETE RESTRICT,
  recipient TEXT NOT NULL COLLATE NOCASE,
  attempt_key TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('claimed','uncertain','accepted','rejected')),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  FOREIGN KEY(outbox_id,recipient) REFERENCES ticket_email_outbox_recipients(outbox_id,email) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX IF NOT EXISTS ticket_email_one_open_attempt
  ON ticket_email_delivery_attempts(outbox_id,recipient)
  WHERE state IN ('claimed','uncertain','accepted');
INSERT OR IGNORE INTO support_schema_versions VALUES(5,datetime('now'));
COMMIT;
