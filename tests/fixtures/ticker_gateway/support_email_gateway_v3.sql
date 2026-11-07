BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_email_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_message_id INTEGER NOT NULL UNIQUE REFERENCES ticket_messages(id) ON DELETE RESTRICT,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
  request_key TEXT NOT NULL,
  public_number INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sent','failed')),
  failure_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(ticket_id,request_key)
);
CREATE TABLE IF NOT EXISTS ticket_email_outbox_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  outbox_id INTEGER NOT NULL REFERENCES ticket_email_outbox(id) ON DELETE RESTRICT,
  old_state TEXT,
  new_state TEXT NOT NULL CHECK(new_state IN ('pending','sent','failed')),
  failure_code TEXT,
  created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(3, datetime('now'));
COMMIT;
