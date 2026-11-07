BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS support_email_verification_outbox (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 token_id TEXT NOT NULL UNIQUE REFERENCES support_email_contact_tokens(id) ON DELETE RESTRICT,
 contact_id TEXT NOT NULL REFERENCES support_email_contacts(id) ON DELETE RESTRICT,
 recipient TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','claimed','sent','failed','uncertain')),
 attempt_key TEXT UNIQUE,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_support_email_verification_outbox_state ON support_email_verification_outbox(state,created_at);
CREATE TABLE IF NOT EXISTS support_email_verification_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 outbox_id INTEGER NOT NULL REFERENCES support_email_verification_outbox(id) ON DELETE RESTRICT,
 event TEXT NOT NULL CHECK(event IN ('queued','claimed','accepted','failed','uncertain','uncertain_after_interruption')),
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_email_confirmation_rate (
 ip_hash TEXT PRIMARY KEY,
 window_started_at TEXT NOT NULL,
 attempts INTEGER NOT NULL CHECK(attempts >= 0),
 updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(9,datetime('now'));
COMMIT;
