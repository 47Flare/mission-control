BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS ticket_email_reconciliation (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 attempt_id INTEGER NOT NULL REFERENCES ticket_email_delivery_attempts(id) ON DELETE RESTRICT,
 decision TEXT NOT NULL CHECK(decision IN ('accepted','rejected','unknown')),
 evidence TEXT NOT NULL CHECK(length(evidence) BETWEEN 1 AND 500),
 actor TEXT NOT NULL, created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO support_schema_versions VALUES(6,datetime('now'));
COMMIT;
