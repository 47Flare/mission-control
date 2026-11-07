-- Apply only after backup and review. Additive and repeatable; no transport.
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_public_numbers (
  number INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_id TEXT NOT NULL UNIQUE REFERENCES tickets(id) ON DELETE CASCADE
);
INSERT INTO ticket_public_numbers(ticket_id)
  SELECT id FROM tickets WHERE NOT EXISTS
    (SELECT 1 FROM ticket_public_numbers WHERE ticket_id=tickets.id)
  ORDER BY created_at,id;
CREATE TRIGGER IF NOT EXISTS ticket_public_number_insert AFTER INSERT ON tickets
BEGIN
  INSERT INTO ticket_public_numbers(ticket_id) VALUES(NEW.id);
END;
CREATE TABLE IF NOT EXISTS ticket_internal_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 6000),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_email_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_message_id INTEGER UNIQUE REFERENCES ticket_messages(id) ON DELETE RESTRICT,
  message_id TEXT UNIQUE,
  in_reply_to TEXT,
  message_references TEXT,
  direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
  delivery_status TEXT NOT NULL CHECK(delivery_status IN ('received','pending','sent','failed','unknown')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_email_triage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_key TEXT NOT NULL UNIQUE,
  message_id TEXT,
  reason TEXT NOT NULL,
  sender TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','resolved','discarded')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_email_processed (
  source_key TEXT PRIMARY KEY,
  message_id TEXT UNIQUE,
  processed_at TEXT NOT NULL
);
COMMIT;
