-- Reference schema from published application; application initializer remains authoritative.
CREATE TABLE IF NOT EXISTS clients (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
          active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), google_sub TEXT UNIQUE,
          session_version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assignments (
          domain TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id),
          scope TEXT NOT NULL CHECK(scope IN ('local','external'))
        );
        CREATE TABLE IF NOT EXISTS assignment_services (
          domain TEXT NOT NULL REFERENCES assignments(domain) ON DELETE CASCADE,
          service TEXT NOT NULL CHECK(service IN ('monitoring','hosting','email','maintenance')),
          PRIMARY KEY(domain,service)
        );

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

-- Reference schema from published application; application initializer remains authoritative.
CREATE TABLE IF NOT EXISTS servers (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('local','external')), integration TEXT NOT NULL CHECK(integration IN ('sharedhost','pending')), services TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS server_domains (domain TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), source TEXT NOT NULL DEFAULT 'manual');
        CREATE TABLE IF NOT EXISTS server_hostings (hosting_id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id));
        CREATE TABLE IF NOT EXISTS server_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, server_id TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS backup_catalog (id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id), hosting_id TEXT NOT NULL, server_id TEXT NOT NULL REFERENCES servers(id), created_at TEXT NOT NULL, kind TEXT NOT NULL, source_ref TEXT NOT NULL, state TEXT NOT NULL);

-- Reference schema from published application; application initializer remains authoritative.
CREATE TABLE IF NOT EXISTS database_sources(server_id TEXT PRIMARY KEY REFERENCES servers(id), state TEXT NOT NULL CHECK(state IN ('pending','available','unavailable')), observed_at TEXT, last_attempt TEXT);
  CREATE TABLE IF NOT EXISTS database_catalog(id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), name TEXT NOT NULL, engine TEXT NOT NULL, version TEXT NOT NULL, technical_user TEXT, size_bytes INTEGER, storage_engines TEXT NOT NULL DEFAULT '', observed_at TEXT NOT NULL, UNIQUE(server_id,name));
  CREATE TABLE IF NOT EXISTS database_hostings(database_id TEXT NOT NULL REFERENCES database_catalog(id), hosting_id TEXT NOT NULL, visible INTEGER NOT NULL DEFAULT 0 CHECK(visible IN (0,1)), PRIMARY KEY(database_id,hosting_id));
  CREATE TABLE IF NOT EXISTS database_audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, database_id TEXT, hosting_id TEXT, detail TEXT NOT NULL DEFAULT '');
