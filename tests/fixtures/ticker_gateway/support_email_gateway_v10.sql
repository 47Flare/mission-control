-- Laboratory-only hardening migration. Historical migrations v1-v9 remain unchanged.
BEGIN IMMEDIATE;
CREATE TEMP TABLE _ticker_v10_preflight(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO _ticker_v10_preflight
SELECT CASE WHEN EXISTS (
  SELECT 1 FROM ticket_triage_decisions d
  LEFT JOIN tickets t ON t.id=d.ticket_id
  WHERE d.ticket_id IS NOT NULL AND (t.id IS NULL OR t.owner_client_id IS NOT d.owner_client_id)
) OR EXISTS (
  SELECT 1 FROM ticket_email_outbox o
  LEFT JOIN ticket_messages m ON m.id=o.ticket_message_id
  LEFT JOIN ticket_public_numbers p ON p.ticket_id=o.ticket_id
  WHERE m.id IS NULL OR m.ticket_id<>o.ticket_id OR p.number IS NULL OR p.number<>o.public_number
) THEN 0 ELSE 1 END;
DROP TABLE _ticker_v10_preflight;

-- Rebuild historical tables so Message-ID remains metadata, not a uniqueness key.
CREATE TABLE ticket_email_messages_v10 (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_message_id INTEGER UNIQUE REFERENCES ticket_messages(id) ON DELETE RESTRICT,
  message_id TEXT,
  in_reply_to TEXT,
  message_references TEXT,
  direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
  delivery_status TEXT NOT NULL CHECK(delivery_status IN ('received','pending','sent','failed','unknown')),
  created_at TEXT NOT NULL
);
INSERT INTO ticket_email_messages_v10(id,ticket_message_id,message_id,in_reply_to,message_references,direction,delivery_status,created_at)
  SELECT id,ticket_message_id,message_id,in_reply_to,message_references,direction,delivery_status,created_at
  FROM ticket_email_messages;
DROP TABLE ticket_email_messages;
ALTER TABLE ticket_email_messages_v10 RENAME TO ticket_email_messages;
CREATE INDEX IF NOT EXISTS ticket_email_messages_message_id ON ticket_email_messages(message_id);

CREATE TABLE ticket_email_processed_v10 (
  source_key TEXT PRIMARY KEY,
  message_id TEXT,
  processed_at TEXT NOT NULL
);
INSERT INTO ticket_email_processed_v10(source_key,message_id,processed_at)
  SELECT source_key,message_id,processed_at FROM ticket_email_processed;
DROP TABLE ticket_email_processed;
ALTER TABLE ticket_email_processed_v10 RENAME TO ticket_email_processed;
CREATE INDEX IF NOT EXISTS ticket_email_processed_message_id ON ticket_email_processed(message_id);

CREATE TABLE IF NOT EXISTS ticket_email_ingest_sources (
  mailbox TEXT NOT NULL,
  uidvalidity TEXT NOT NULL,
  uid INTEGER NOT NULL CHECK(uid > 0),
  source_key TEXT NOT NULL UNIQUE,
  message_id TEXT,
  state TEXT NOT NULL DEFAULT 'stored' CHECK(state IN ('stored','triage','associated','duplicate','failed')),
  triage_id INTEGER UNIQUE REFERENCES ticket_email_triage(id) ON DELETE RESTRICT,
  first_seen_at TEXT NOT NULL,
  PRIMARY KEY(mailbox, uidvalidity, uid)
);
CREATE TRIGGER IF NOT EXISTS ticket_email_ingest_triage_source_insert
BEFORE INSERT ON ticket_email_ingest_sources
WHEN NEW.triage_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM ticket_email_triage tr
  WHERE tr.id=NEW.triage_id AND tr.source_key=NEW.source_key
)
BEGIN
  SELECT RAISE(ABORT, 'ingest source and triage source mismatch');
END;
CREATE TRIGGER IF NOT EXISTS ticket_email_ingest_triage_source_update
BEFORE UPDATE OF source_key, triage_id ON ticket_email_ingest_sources
WHEN NEW.triage_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM ticket_email_triage tr
  WHERE tr.id=NEW.triage_id AND tr.source_key=NEW.source_key
)
BEGIN
  SELECT RAISE(ABORT, 'ingest source and triage source mismatch');
END;
CREATE TRIGGER IF NOT EXISTS ticket_email_ingest_identity_immutable
BEFORE UPDATE OF mailbox, uidvalidity, uid, source_key ON ticket_email_ingest_sources
WHEN NEW.mailbox<>OLD.mailbox OR NEW.uidvalidity<>OLD.uidvalidity
  OR NEW.uid<>OLD.uid OR NEW.source_key<>OLD.source_key
BEGIN
  SELECT RAISE(ABORT, 'ingest source identity is immutable');
END;
CREATE INDEX IF NOT EXISTS ticket_email_ingest_message_id
  ON ticket_email_ingest_sources(message_id);

CREATE TRIGGER IF NOT EXISTS ticket_triage_decision_owner_insert
BEFORE INSERT ON ticket_triage_decisions
WHEN NEW.ticket_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM tickets t
  WHERE t.id=NEW.ticket_id AND t.owner_client_id IS NEW.owner_client_id
)
BEGIN
  SELECT RAISE(ABORT, 'triage ticket owner mismatch');
END;
CREATE TRIGGER IF NOT EXISTS ticket_triage_decision_owner_update
BEFORE UPDATE OF ticket_id, owner_client_id ON ticket_triage_decisions
WHEN NEW.ticket_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM tickets t
  WHERE t.id=NEW.ticket_id AND t.owner_client_id IS NEW.owner_client_id
)
BEGIN
  SELECT RAISE(ABORT, 'triage ticket owner mismatch');
END;
CREATE TRIGGER IF NOT EXISTS ticket_owner_change_respects_triage_decisions
BEFORE UPDATE OF owner_client_id ON tickets
WHEN NEW.owner_client_id IS NOT OLD.owner_client_id AND (
  EXISTS (SELECT 1 FROM ticket_triage_decisions d WHERE d.ticket_id=OLD.id)
  OR EXISTS (SELECT 1 FROM ticket_email_outbox o WHERE o.ticket_id=OLD.id)
  OR EXISTS (
    SELECT 1 FROM ticket_email_messages e
    JOIN ticket_messages m ON m.id=e.ticket_message_id
    WHERE m.ticket_id=OLD.id
  )
  OR EXISTS (SELECT 1 FROM ticket_email_gateway_audit a WHERE a.ticket_id=OLD.id)
)
BEGIN
  SELECT RAISE(ABORT, 'ticket owner conflicts with gateway-associated ticket');
END;

CREATE TRIGGER IF NOT EXISTS ticket_message_move_respects_email_association
BEFORE UPDATE OF ticket_id ON ticket_messages
WHEN NEW.ticket_id<>OLD.ticket_id AND (
  EXISTS (SELECT 1 FROM ticket_email_outbox o
          WHERE o.ticket_message_id=OLD.id AND o.ticket_id<>NEW.ticket_id)
  OR EXISTS (SELECT 1 FROM ticket_email_messages e
             WHERE e.ticket_message_id=OLD.id)
)
BEGIN
  SELECT RAISE(ABORT, 'ticket message move conflicts with email association');
END;

CREATE TRIGGER IF NOT EXISTS ticket_public_number_update_respects_outbox
BEFORE UPDATE OF ticket_id, number ON ticket_public_numbers
WHEN EXISTS (
  SELECT 1 FROM ticket_email_outbox o
  WHERE (o.ticket_id=OLD.ticket_id OR o.public_number=OLD.number)
    AND NOT (o.ticket_id=NEW.ticket_id AND o.public_number=NEW.number)
)
BEGIN
  SELECT RAISE(ABORT, 'public number update conflicts with outbox');
END;
CREATE TRIGGER IF NOT EXISTS ticket_public_number_delete_respects_outbox
BEFORE DELETE ON ticket_public_numbers
WHEN EXISTS (
  SELECT 1 FROM ticket_email_outbox o
  WHERE o.ticket_id=OLD.ticket_id OR o.public_number=OLD.number
)
BEGIN
  SELECT RAISE(ABORT, 'public number delete conflicts with outbox');
END;

CREATE TRIGGER IF NOT EXISTS ticket_triage_source_update_respects_ingest
BEFORE UPDATE OF source_key ON ticket_email_triage
WHEN EXISTS (
  SELECT 1 FROM ticket_email_ingest_sources i
  WHERE i.triage_id=OLD.id AND i.source_key<>NEW.source_key
)
BEGIN
  SELECT RAISE(ABORT, 'triage source update conflicts with ingest source');
END;

CREATE TRIGGER IF NOT EXISTS ticket_email_outbox_coherence_insert
BEFORE INSERT ON ticket_email_outbox
WHEN NOT EXISTS (
  SELECT 1 FROM ticket_messages m
  JOIN tickets t ON t.id=m.ticket_id
  JOIN ticket_public_numbers p ON p.ticket_id=t.id
  WHERE m.id=NEW.ticket_message_id AND t.id=NEW.ticket_id AND p.number=NEW.public_number
)
BEGIN
  SELECT RAISE(ABORT, 'outbox ticket/message/public number mismatch');
END;
CREATE TRIGGER IF NOT EXISTS ticket_email_outbox_coherence_update
BEFORE UPDATE OF ticket_message_id, ticket_id, public_number ON ticket_email_outbox
WHEN NOT EXISTS (
  SELECT 1 FROM ticket_messages m
  JOIN tickets t ON t.id=m.ticket_id
  JOIN ticket_public_numbers p ON p.ticket_id=t.id
  WHERE m.id=NEW.ticket_message_id AND t.id=NEW.ticket_id AND p.number=NEW.public_number
)
BEGIN
  SELECT RAISE(ABORT, 'outbox ticket/message/public number mismatch');
END;

INSERT OR IGNORE INTO support_schema_versions(version, applied_at)
VALUES(10, datetime('now'));
COMMIT;
