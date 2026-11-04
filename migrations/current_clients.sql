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
