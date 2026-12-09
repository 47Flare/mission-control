"""Plugin-owned, forward-only SQLite migrations."""


def migration_1(db):
    statements = """
        CREATE TABLE products (
            product_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            vendor TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            custom INTEGER NOT NULL DEFAULT 0 CHECK(custom IN (0,1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE product_aliases (
            product_id TEXT NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
            alias TEXT NOT NULL,
            normalized_alias TEXT NOT NULL,
            source_id TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
            PRIMARY KEY(product_id, normalized_alias, source_id)
        );
        CREATE INDEX product_alias_lookup ON product_aliases(normalized_alias, source_id);
        CREATE TABLE product_packages (
            product_id TEXT NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
            ecosystem TEXT NOT NULL,
            package_name TEXT NOT NULL,
            source_id TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
            PRIMARY KEY(product_id, ecosystem, package_name, source_id)
        );
        CREATE TABLE product_identifiers (
            product_id TEXT NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
            identifier_type TEXT NOT NULL,
            identifier TEXT NOT NULL,
            source_id TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
            PRIMARY KEY(product_id, identifier_type, identifier, source_id)
        );
        CREATE TABLE vulnerabilities (
            cve_id TEXT PRIMARY KEY,
            disclosed_at TEXT,
            state TEXT NOT NULL DEFAULT 'UNKNOWN',
            first_imported_at TEXT NOT NULL,
            last_imported_at TEXT NOT NULL
        );
        CREATE TABLE security_advisories (
            advisory_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            external_key TEXT NOT NULL,
            title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            url TEXT,
            disclosed_at TEXT,
            source_published_at TEXT,
            source_modified_at TEXT,
            first_imported_at TEXT NOT NULL,
            last_imported_at TEXT NOT NULL,
            UNIQUE(source_id, external_key)
        );
        CREATE INDEX advisory_published ON security_advisories(source_published_at DESC);
        CREATE TABLE advisory_vulnerabilities (
            advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
            linked_source_id TEXT NOT NULL,
            linked_at TEXT NOT NULL,
            PRIMARY KEY(advisory_id, cve_id)
        );
        CREATE INDEX advisory_cve_lookup ON advisory_vulnerabilities(cve_id, advisory_id);
        CREATE TABLE vulnerability_observations (
            observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
            source_id TEXT NOT NULL,
            source_key TEXT NOT NULL,
            source_published_at TEXT,
            source_modified_at TEXT,
            observed_at TEXT NOT NULL,
            raw_sha256 TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            normalized_json TEXT NOT NULL,
            UNIQUE(cve_id, source_id, raw_sha256)
        );
        CREATE INDEX vuln_observation_latest ON vulnerability_observations(cve_id, source_id, observed_at DESC);
        CREATE TABLE advisory_observations (
            observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
            observed_at TEXT NOT NULL,
            raw_sha256 TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            normalized_json TEXT NOT NULL,
            UNIQUE(advisory_id, raw_sha256)
        );
        CREATE TABLE affected_versions (
            assertion_id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
            product_id TEXT REFERENCES products(product_id) ON DELETE SET NULL,
            package_ecosystem TEXT,
            package_name TEXT,
            release_name TEXT,
            status TEXT NOT NULL,
            version_introduced TEXT,
            version_start_excluding TEXT,
            version_fixed TEXT,
            version_last_affected TEXT,
            version_end_excluding TEXT,
            source_id TEXT NOT NULL,
            source_key TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            claim_json TEXT NOT NULL,
            UNIQUE(cve_id, source_id, source_key, package_ecosystem, package_name,
                   release_name, claim_json, product_id)
        );
        CREATE INDEX affected_product_lookup ON affected_versions(product_id, status, cve_id);
        CREATE TABLE score_observations (
            score_id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
            source_id TEXT NOT NULL,
            score_kind TEXT NOT NULL CHECK(score_kind IN ('CVSS','EPSS')),
            score_version TEXT NOT NULL DEFAULT '',
            score_value REAL,
            severity TEXT,
            percentile REAL,
            vector TEXT,
            score_date TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            UNIQUE(cve_id, source_id, score_kind, score_version, score_date)
        );
        CREATE INDEX score_latest ON score_observations(cve_id, score_kind, score_date DESC);
        CREATE TABLE known_exploitation (
            cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
            source_id TEXT NOT NULL,
            date_added TEXT,
            due_date TEXT,
            ransomware_use TEXT,
            required_action TEXT,
            observed_at TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            PRIMARY KEY(cve_id, source_id)
        );
        CREATE TABLE advisory_changes (
            change_id INTEGER PRIMARY KEY AUTOINCREMENT,
            advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
            source_id TEXT NOT NULL,
            changed_at TEXT NOT NULL,
            changed_fields_json TEXT NOT NULL,
            source_observation_sha256 TEXT NOT NULL
        );
        CREATE INDEX advisory_change_history ON advisory_changes(advisory_id, changed_at DESC);
        CREATE TABLE user_advisory_state (
            subject_id TEXT NOT NULL,
            advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
            is_read INTEGER NOT NULL DEFAULT 0 CHECK(is_read IN (0,1)),
            is_favorite INTEGER NOT NULL DEFAULT 0 CHECK(is_favorite IN (0,1)),
            is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0,1)),
            relevance TEXT,
            note TEXT NOT NULL DEFAULT '',
            read_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(subject_id, advisory_id)
        );
        CREATE TABLE user_advisory_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_id TEXT NOT NULL,
            advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
            changed_at TEXT NOT NULL,
            change_json TEXT NOT NULL
        );
        CREATE INDEX personal_history_lookup ON user_advisory_history(subject_id, advisory_id, changed_at DESC);
        CREATE TABLE source_sync_state (
            source_id TEXT PRIMARY KEY,
            cursor TEXT,
            last_attempt_at TEXT,
            last_success_at TEXT,
            last_duration_ms INTEGER,
            last_error_code TEXT,
            force_requested_at TEXT,
            records_seen INTEGER NOT NULL DEFAULT 0,
            records_changed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE source_health (
            source_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            checked_at TEXT,
            last_success_at TEXT,
            last_error_at TEXT,
            error_code TEXT,
            records_seen INTEGER NOT NULL DEFAULT 0,
            records_changed INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER
        );
    """
    # sqlite3.executescript() commits an active migration transaction; execute
    # each fixed DDL statement separately so Core storage can roll back atomically.
    for statement in statements.split(";"):
        if statement.strip():
            db.execute(statement)


def migration_2(db):
    db.execute("""CREATE TABLE cve_program_delta_queue (
        cve_id TEXT PRIMARY KEY REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
        source_modified_at TEXT NOT NULL,
        queued_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX cve_program_delta_order ON cve_program_delta_queue(source_modified_at,cve_id)")


def migration_3(db):
    db.execute("""CREATE TABLE advisory_products (
        advisory_id TEXT NOT NULL REFERENCES security_advisories(advisory_id) ON DELETE CASCADE,
        product_id TEXT NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        linked_at TEXT NOT NULL,
        PRIMARY KEY(advisory_id,product_id,source_id)
    )""")
    db.execute("CREATE INDEX advisory_product_lookup ON advisory_products(product_id,advisory_id)")


def migration_4(db):
    db.execute("""CREATE TABLE source_import_queue (
        queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id TEXT NOT NULL,
        external_key TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        queued_at TEXT NOT NULL,
        UNIQUE(source_id, external_key)
    )""")
    db.execute("CREATE INDEX source_import_queue_order ON source_import_queue(source_id,queue_id)")


def migration_5(db):
    db.execute("CREATE INDEX affected_source_product_key ON affected_versions(source_id,product_id,source_key)")


def migration_6(db):
    db.execute("ALTER TABLE source_import_queue ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0")
    db.execute("ALTER TABLE source_import_queue ADD COLUMN available_at TEXT NOT NULL DEFAULT ''")
    db.execute("CREATE INDEX source_import_queue_ready ON source_import_queue(source_id,available_at,queue_id)")


def migration_7(db):
    db.execute("ALTER TABLE security_advisories ADD COLUMN source_status TEXT NOT NULL DEFAULT 'active'")
    db.execute("CREATE INDEX advisory_source_status ON security_advisories(source_id,source_status,external_key)")


def migration_8(db):
    db.execute("""CREATE TABLE source_advisory_index (
        source_id TEXT NOT NULL,
        external_key TEXT NOT NULL,
        upstream_sha TEXT NOT NULL,
        PRIMARY KEY(source_id,external_key)
    )""")


MIGRATIONS = {1: migration_1, 2: migration_2, 3: migration_3, 4: migration_4, 5: migration_5, 6: migration_6, 7: migration_7, 8: migration_8}
