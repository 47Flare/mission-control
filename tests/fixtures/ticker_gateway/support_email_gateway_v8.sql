BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS support_email_contacts (
 id TEXT PRIMARY KEY,
 client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
 email TEXT NOT NULL COLLATE NOCASE,
 verified_at TEXT,
 verification_method TEXT,
 can_open_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_open_tickets IN (0,1)),
 can_reply_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_reply_tickets IN (0,1)),
 revoked_at TEXT,
 created_at TEXT NOT NULL,
 created_by TEXT NOT NULL,
 UNIQUE(client_id,email),
 CHECK((verified_at IS NULL AND verification_method IS NULL) OR (verified_at IS NOT NULL AND verification_method IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_support_email_contacts_email ON support_email_contacts(email COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS support_email_contact_tokens (
 id TEXT PRIMARY KEY,
 contact_id TEXT NOT NULL REFERENCES support_email_contacts(id) ON DELETE RESTRICT,
 token_hash TEXT NOT NULL UNIQUE,
 expires_at TEXT NOT NULL,
 used_at TEXT,
 created_at TEXT NOT NULL,
 created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_email_contact_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 contact_id TEXT NOT NULL REFERENCES support_email_contacts(id) ON DELETE RESTRICT,
 action TEXT NOT NULL CHECK(action IN ('created','permissions_changed','verification_issued','verified','revoked')),
 actor TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(8,datetime('now'));
COMMIT;
