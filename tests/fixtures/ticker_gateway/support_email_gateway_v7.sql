BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_email_imap_state (
 mailbox TEXT PRIMARY KEY,
 uidvalidity TEXT NOT NULL,
 last_uid INTEGER NOT NULL DEFAULT 0 CHECK(last_uid >= 0),
 updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_email_imap_items (
 mailbox TEXT NOT NULL,
 uidvalidity TEXT NOT NULL,
 uid INTEGER NOT NULL CHECK(uid > 0),
 source_key TEXT NOT NULL,
 triage_id INTEGER REFERENCES ticket_email_triage(id) ON DELETE RESTRICT,
 outcome TEXT NOT NULL CHECK(outcome IN ('triage','duplicate','vanished')),
 processed_at TEXT NOT NULL,
 PRIMARY KEY(mailbox,uidvalidity,uid)
);
INSERT OR IGNORE INTO support_schema_versions VALUES(7,datetime('now'));
COMMIT;
