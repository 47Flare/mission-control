BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS support_schema_versions (
  version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(1, datetime('now'));
CREATE TABLE IF NOT EXISTS ticket_triage_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  triage_id INTEGER NOT NULL UNIQUE REFERENCES ticket_email_triage(id) ON DELETE RESTRICT,
  action TEXT NOT NULL CHECK(action IN ('associate','create','reject','archive')),
  ticket_id TEXT REFERENCES tickets(id) ON DELETE RESTRICT,
  owner_client_id TEXT REFERENCES clients(id) ON DELETE RESTRICT,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  CHECK((action IN ('associate','create') AND ticket_id IS NOT NULL AND owner_client_id IS NOT NULL)
     OR (action IN ('reject','archive') AND ticket_id IS NULL AND owner_client_id IS NULL))
);
CREATE TABLE IF NOT EXISTS ticket_triage_headers (
  triage_id INTEGER PRIMARY KEY REFERENCES ticket_email_triage(id) ON DELETE CASCADE,
  in_reply_to TEXT, message_references TEXT
);
INSERT OR IGNORE INTO support_schema_versions VALUES(2, datetime('now'));
COMMIT;
