-- Reference schema from published application; application initializer remains authoritative.
CREATE TABLE IF NOT EXISTS servers (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('local','external')), integration TEXT NOT NULL CHECK(integration IN ('sharedhost','pending')), services TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS server_domains (domain TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), source TEXT NOT NULL DEFAULT 'manual');
        CREATE TABLE IF NOT EXISTS server_hostings (hosting_id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id));
        CREATE TABLE IF NOT EXISTS server_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, server_id TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS backup_catalog (id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id), hosting_id TEXT NOT NULL, server_id TEXT NOT NULL REFERENCES servers(id), created_at TEXT NOT NULL, kind TEXT NOT NULL, source_ref TEXT NOT NULL, state TEXT NOT NULL);
