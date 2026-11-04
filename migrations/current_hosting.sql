-- Reference schema from published application; application initializer remains authoritative.
CREATE TABLE IF NOT EXISTS hosting_assignments (
          hosting_id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id),
          assigned_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hosting_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
          actor TEXT NOT NULL, action TEXT NOT NULL, hosting_id TEXT NOT NULL,
          client_id TEXT, previous_client_id TEXT
        );
