"""Persistence for the plugin's private store; never accepts a path from requests."""

from __future__ import annotations

from dataclasses import asdict
import json
from typing import Any, Mapping

from .models import Advisory, Vulnerability, canonical_json, stable_advisory_id, utc_now
from .schema import MIGRATIONS


class SecurityWatcherRepository:
    def __init__(self, store):
        self.store = store

    def migrate(self):
        return self.store.migrate(MIGRATIONS)

    def seed_products(self, products):
        now = utc_now()
        with self.store.transaction() as db:
            for product in products:
                inserted = db.execute("""INSERT OR IGNORE INTO products
                    (product_id,name,vendor,custom,created_at,updated_at)
                    VALUES (?,?,?,?,?,?)""",
                           (product.product_id, product.name, product.vendor, 0, now, now))
                # Built-in mappings are a first-install baseline. Re-running
                # initialize must not overwrite edits made by a Superadmin.
                if inserted.rowcount != 1:
                    continue
                for alias in product.aliases:
                    normalized = " ".join(alias.casefold().split())
                    db.execute("""INSERT OR IGNORE INTO product_aliases
                        (product_id,alias,normalized_alias,source_id,verified)
                        VALUES (?,?,?,?,0)""",
                               (product.product_id, alias, normalized, "catalog"))
                for ecosystem, package_name in product.packages:
                    db.execute("""INSERT OR IGNORE INTO product_packages
                        (product_id,ecosystem,package_name,source_id,verified)
                        VALUES (?,?,?,?,0)""",
                               (product.product_id, ecosystem, package_name, "catalog"))
                for cpe_prefix in product.cpe_prefixes:
                    db.execute("""INSERT OR IGNORE INTO product_identifiers
                        (product_id,identifier_type,identifier,source_id,verified)
                        VALUES (?,?,?,?,0)""",
                               (product.product_id, "cpe-prefix", cpe_prefix, "catalog"))

    def list_products(self):
        db = self.store.connect()
        try:
            products = []
            for row in db.execute("SELECT product_id,name,vendor,enabled,custom FROM products ORDER BY name"):
                item = dict(row)
                item["aliases"] = [dict(value) for value in db.execute(
                    "SELECT alias,source_id,verified FROM product_aliases WHERE product_id=? ORDER BY alias",
                    (row["product_id"],))]
                item["packages"] = [dict(value) for value in db.execute(
                    "SELECT ecosystem,package_name,source_id,verified FROM product_packages WHERE product_id=? ORDER BY ecosystem,package_name",
                    (row["product_id"],))]
                item["identifiers"] = [dict(value) for value in db.execute(
                    "SELECT identifier_type,identifier,source_id,verified FROM product_identifiers WHERE product_id=? ORDER BY identifier_type,identifier",
                    (row["product_id"],))]
                products.append(item)
            return products
        finally:
            db.close()

    def update_product_mapping(self, product_id, *, aliases, packages, identifiers):
        """Replace explicit mappings for a known catalog product."""
        if not isinstance(aliases, list) or not isinstance(packages, list) or not isinstance(identifiers, list):
            raise ValueError("product_mapping_invalid")
        if len(aliases) > 100 or len(packages) > 200 or len(identifiers) > 100:
            raise ValueError("product_mapping_too_large")
        for value in aliases:
            if not isinstance(value, dict) or set(value) - {"alias", "source_id"}:
                raise ValueError("product_alias_invalid")
            if not isinstance(value.get("alias"), str) or not 1 <= len(value["alias"].strip()) <= 255:
                raise ValueError("product_alias_invalid")
            if value.get("source_id") not in {"catalog", "nvd", "debian", "ubuntu", "cve-program"}:
                raise ValueError("product_source_invalid")
        for value in packages:
            if not isinstance(value, dict) or set(value) - {"ecosystem", "package_name", "source_id"}:
                raise ValueError("product_package_invalid")
            if (value.get("ecosystem") not in {"debian", "ubuntu", "generic"}
                    or not isinstance(value.get("package_name"), str)
                    or not 1 <= len(value["package_name"].strip()) <= 255
                    or value.get("source_id") not in {"catalog", "debian", "ubuntu"}):
                raise ValueError("product_package_invalid")
        for value in identifiers:
            if not isinstance(value, dict) or set(value) - {"identifier_type", "identifier", "source_id"}:
                raise ValueError("product_identifier_invalid")
            if (value.get("identifier_type") != "cpe-prefix"
                    or not isinstance(value.get("identifier"), str)
                    or not 1 <= len(value["identifier"]) <= 255
                    or value.get("source_id") not in {"catalog", "nvd"}):
                raise ValueError("product_identifier_invalid")
        now = utc_now()
        with self.store.transaction() as db:
            if db.execute("SELECT 1 FROM products WHERE product_id=?", (product_id,)).fetchone() is None:
                raise LookupError("product_not_found")
            for table in ("product_aliases", "product_packages", "product_identifiers"):
                db.execute(f"DELETE FROM {table} WHERE product_id=?", (product_id,))
            for item in aliases:
                alias = item["alias"].strip()
                db.execute("INSERT OR REPLACE INTO product_aliases VALUES (?,?,?,?,1)",
                           (product_id, alias, " ".join(alias.casefold().split()), item["source_id"]))
            for item in packages:
                db.execute("INSERT OR REPLACE INTO product_packages VALUES (?,?,?,?,1)",
                           (product_id, item["ecosystem"], item["package_name"].strip(), item["source_id"]))
            for item in identifiers:
                db.execute("INSERT OR REPLACE INTO product_identifiers VALUES (?,?,?,?,1)",
                           (product_id, item["identifier_type"], item["identifier"].strip(), item["source_id"]))
            db.execute("UPDATE products SET updated_at=? WHERE product_id=?", (now, product_id))

    def tracked_packages(self, ecosystem):
        db = self.store.connect()
        try:
            return [dict(row) for row in db.execute("""SELECT p.product_id,p.name,p.vendor,
                pp.package_name,pp.ecosystem FROM product_packages pp JOIN products p USING(product_id)
                WHERE p.enabled=1 AND pp.ecosystem=? ORDER BY p.product_id,pp.package_name""", (ecosystem,))]
        finally:
            db.close()

    def product_identifier_map(self, identifier_type="cpe-prefix"):
        db = self.store.connect()
        try:
            rows = db.execute("""
                SELECT i.identifier,p.product_id FROM product_identifiers i
                JOIN products p USING(product_id) WHERE p.enabled=1 AND i.identifier_type=?
                ORDER BY i.verified DESC,p.product_id,i.source_id""", (identifier_type,)).fetchall()
            output = {}
            for row in rows:
                output.setdefault(row["identifier"].casefold(), row["product_id"])
            return output
        finally:
            db.close()

    def product_alias_map(self, source_id):
        db = self.store.connect()
        try:
            rows = db.execute("""SELECT a.normalized_alias,a.product_id
                FROM product_aliases a JOIN products p USING(product_id)
                WHERE p.enabled=1 AND a.source_id IN (?, 'catalog')
                ORDER BY a.verified DESC,a.product_id""", (source_id,)).fetchall()
            output = {}
            for row in rows:
                output.setdefault(row["normalized_alias"], row["product_id"])
            return output
        finally:
            db.close()

    def upsert_vulnerability(self, item: Vulnerability, *, source_id: str,
                             source_key: str, raw: Mapping[str, Any],
                             normalized: Mapping[str, Any], source_published_at=None,
                             source_modified_at=None, observed_at=None):
        observed_at = observed_at or utc_now()
        raw_json = canonical_json(raw)
        normalized_json = canonical_json(normalized)
        from hashlib import sha256
        raw_hash = sha256(raw_json.encode("utf-8")).hexdigest()
        with self.store.transaction() as db:
            db.execute("""INSERT INTO vulnerabilities
                (cve_id,disclosed_at,state,first_imported_at,last_imported_at)
                VALUES (?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                disclosed_at=COALESCE(vulnerabilities.disclosed_at, excluded.disclosed_at),
                state=CASE WHEN excluded.state='REJECTED' THEN excluded.state
                           WHEN vulnerabilities.state='REJECTED' THEN vulnerabilities.state
                           ELSE excluded.state END,
                last_imported_at=excluded.last_imported_at""",
                       (item.cve_id, item.disclosed_at, item.state, observed_at, observed_at))
            db.execute("""INSERT OR IGNORE INTO vulnerability_observations
                (cve_id,source_id,source_key,source_published_at,source_modified_at,
                 observed_at,raw_sha256,raw_json,normalized_json)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                       (item.cve_id, source_id, source_key, source_published_at,
                        source_modified_at, observed_at, raw_hash, raw_json, normalized_json))
        return raw_hash

    def upsert_debian_batch(self, records, *, observed_at=None):
        """Atomically ingest a bounded Debian tracker batch with one SQLite transaction."""
        from hashlib import sha256
        from .models import canonical_json

        observed_at = observed_at or utc_now()
        prepared = []
        for record in records:
            vulnerability = record["vulnerability"]
            advisory = record["advisory"]
            package_name = record["package_name"]
            raw_vulnerability = {"advisory_id": advisory.advisory_id,
                                 "package": package_name}
            normalized = {"advisory_id": advisory.advisory_id,
                          "package": package_name}
            vulnerability_raw_json = canonical_json(raw_vulnerability)
            vulnerability_raw_hash = sha256(vulnerability_raw_json.encode("utf-8")).hexdigest()
            advisory_raw_json = advisory.raw_json
            advisory_raw_hash = sha256(advisory_raw_json.encode("utf-8")).hexdigest()
            prepared.append((vulnerability, advisory, package_name,
                             record.get("source_modified_at"), normalized,
                             vulnerability_raw_json, vulnerability_raw_hash,
                             canonical_json(normalized), advisory_raw_json,
                             advisory_raw_hash, record.get("affected", ())))

        with self.store.transaction() as db:
            for (vulnerability, advisory, package_name, source_modified_at, normalized,
                 vulnerability_raw_json, vulnerability_raw_hash, normalized_json,
                 advisory_raw_json, advisory_raw_hash, affected) in prepared:
                cve_id = vulnerability.cve_id
                db.execute("""INSERT INTO vulnerabilities
                    (cve_id,disclosed_at,state,first_imported_at,last_imported_at)
                    VALUES (?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                    disclosed_at=COALESCE(vulnerabilities.disclosed_at, excluded.disclosed_at),
                    state=CASE WHEN excluded.state='REJECTED' THEN excluded.state
                               WHEN vulnerabilities.state='REJECTED' THEN vulnerabilities.state
                               ELSE excluded.state END,
                    last_imported_at=excluded.last_imported_at""",
                           (cve_id, vulnerability.disclosed_at, vulnerability.state,
                            observed_at, observed_at))
                db.execute("""INSERT OR IGNORE INTO vulnerability_observations
                    (cve_id,source_id,source_key,source_published_at,source_modified_at,
                     observed_at,raw_sha256,raw_json,normalized_json)
                    VALUES (?,'debian',?,?,?,?,?,?,?)""",
                           (cve_id, f"{package_name}:{cve_id}",
                            advisory.source_published_at, source_modified_at,
                            observed_at, vulnerability_raw_hash, vulnerability_raw_json,
                            normalized_json))

                existing = db.execute("""SELECT title,summary,url,disclosed_at,
                    source_published_at,source_modified_at FROM security_advisories
                    WHERE advisory_id=?""", (advisory.advisory_id,)).fetchone()
                db.execute("""INSERT INTO security_advisories
                    (advisory_id,source_id,external_key,title,summary,url,disclosed_at,
                     source_published_at,source_modified_at,first_imported_at,last_imported_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(advisory_id) DO UPDATE SET
                    title=excluded.title,summary=excluded.summary,url=excluded.url,
                    disclosed_at=COALESCE(security_advisories.disclosed_at,excluded.disclosed_at),
                    source_published_at=COALESCE(excluded.source_published_at,security_advisories.source_published_at),
                    source_modified_at=COALESCE(excluded.source_modified_at,security_advisories.source_modified_at),
                    last_imported_at=excluded.last_imported_at""",
                           (advisory.advisory_id, advisory.source_id, advisory.external_key,
                            advisory.title, advisory.summary, advisory.url, advisory.disclosed_at,
                            advisory.source_published_at, advisory.source_modified_at,
                            observed_at, observed_at))
                db.execute("""INSERT OR IGNORE INTO advisory_observations
                    (advisory_id,observed_at,raw_sha256,raw_json,normalized_json)
                    VALUES (?,?,?,?,?)""",
                           (advisory.advisory_id, observed_at, advisory_raw_hash,
                            advisory_raw_json, canonical_json({"cve_ids": advisory.cve_ids})))
                if existing is not None:
                    changed = [key for key, value in {
                        "title": advisory.title, "summary": advisory.summary,
                        "url": advisory.url, "disclosed_at": advisory.disclosed_at,
                        "source_published_at": advisory.source_published_at,
                        "source_modified_at": advisory.source_modified_at,
                    }.items() if existing[key] != value]
                    if changed:
                        db.execute("""INSERT INTO advisory_changes
                            (advisory_id,source_id,changed_at,changed_fields_json,
                             source_observation_sha256) VALUES (?,'debian',?,?,?)""",
                                   (advisory.advisory_id, observed_at,
                                    canonical_json(changed), advisory_raw_hash))
                db.execute("""INSERT OR IGNORE INTO advisory_vulnerabilities
                    (advisory_id,cve_id,linked_source_id,linked_at)
                    VALUES (?,?,'debian',?)""",
                           (advisory.advisory_id, cve_id, observed_at))
                for assertion in affected:
                    db.execute("""INSERT OR IGNORE INTO affected_versions
                        (cve_id,product_id,package_ecosystem,package_name,release_name,status,
                         version_introduced,version_start_excluding,version_fixed,
                         version_last_affected,version_end_excluding,source_id,
                         source_key,observed_at,claim_json)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?, 'debian',?,?,?)""",
                               (cve_id, assertion.get("product_id"), "debian",
                                package_name, assertion.get("release_name"),
                                assertion.get("status", "unknown"), None,
                                assertion.get("start_excluding"),
                                assertion.get("fixed_version"), None,
                                assertion.get("end_excluding"),
                                f"{package_name}:{assertion.get('release_name','')}",
                                observed_at, canonical_json(assertion.get("claim", {}))))

    def upsert_advisory(self, item: Advisory, *, observed_at=None,
                        replace_cve_links=False, vendor_severity=None,
                        source_status="active"):
        if source_status not in {"active", "unpublished", "withdrawn"}:
            raise ValueError("advisory_source_status_invalid")
        observed_at = observed_at or utc_now()
        raw_json = item.raw_json
        from hashlib import sha256
        digest = sha256(raw_json.encode("utf-8")).hexdigest()
        aid = item.advisory_id
        with self.store.transaction() as db:
            if replace_cve_links:
                if item.cve_ids:
                    placeholders = ",".join("?" for _ in item.cve_ids)
                    db.execute(f"DELETE FROM advisory_vulnerabilities WHERE advisory_id=? AND cve_id NOT IN ({placeholders})",
                               (aid, *item.cve_ids))
                else:
                    db.execute("DELETE FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,))
            existing = db.execute("SELECT title,summary,url,disclosed_at,source_published_at,source_modified_at,source_status FROM security_advisories WHERE advisory_id=?", (aid,)).fetchone()
            db.execute("""INSERT INTO security_advisories
                (advisory_id,source_id,external_key,title,summary,url,disclosed_at,
                 source_published_at,source_modified_at,first_imported_at,last_imported_at,source_status)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(advisory_id) DO UPDATE SET
                title=excluded.title, summary=excluded.summary, url=excluded.url,
                disclosed_at=COALESCE(security_advisories.disclosed_at,excluded.disclosed_at),
                source_published_at=COALESCE(excluded.source_published_at,security_advisories.source_published_at),
                source_modified_at=COALESCE(excluded.source_modified_at,security_advisories.source_modified_at),
                last_imported_at=excluded.last_imported_at,source_status=excluded.source_status""",
                       (aid, item.source_id, item.external_key, item.title, item.summary,
                        item.url, item.disclosed_at, item.source_published_at,
                        item.source_modified_at, observed_at, observed_at, source_status))
            if vendor_severity is None:
                vendor_severity = item.raw.get("vendor_severity")
            if vendor_severity not in {"critical", "high", "important", "moderate", "low"}:
                vendor_severity = None
            db.execute("""INSERT OR IGNORE INTO advisory_observations
                (advisory_id,observed_at,raw_sha256,raw_json,normalized_json)
                VALUES (?,?,?,?,?)""",
                       (aid, observed_at, digest, raw_json,
                        canonical_json({"cve_ids": item.cve_ids,
                            "vendor_severity": vendor_severity,
                            "source_status": source_status})))
            if existing is not None:
                changed = [key for key, value in {
                    "title": item.title, "summary": item.summary, "url": item.url,
                    "disclosed_at": item.disclosed_at,
                    "source_published_at": item.source_published_at,
                    "source_modified_at": item.source_modified_at,
                    "source_status": source_status,
                }.items() if existing[key] != value]
                if changed:
                    db.execute("""INSERT INTO advisory_changes
                        (advisory_id,source_id,changed_at,changed_fields_json,source_observation_sha256)
                        VALUES (?,?,?,?,?)""",
                               (aid, item.source_id, observed_at,
                                __import__("json").dumps(changed), digest))
            for cve_id in item.cve_ids:
                db.execute("""INSERT INTO vulnerabilities
                    (cve_id,state,first_imported_at,last_imported_at)
                    VALUES (?,'UNKNOWN',?,?) ON CONFLICT(cve_id) DO UPDATE SET
                    last_imported_at=excluded.last_imported_at""",
                           (cve_id, observed_at, observed_at))
                db.execute("""INSERT OR IGNORE INTO advisory_vulnerabilities
                    (advisory_id,cve_id,linked_source_id,linked_at) VALUES (?,?,?,?)""",
                           (aid, cve_id, item.source_id, observed_at))
        return aid

    def link_advisory_product(self, advisory_id, product_id, source_id, *, linked_at=None):
        linked_at = linked_at or utc_now()
        with self.store.transaction() as db:
            db.execute("""INSERT OR IGNORE INTO advisory_products
                (advisory_id,product_id,source_id,linked_at) VALUES (?,?,?,?)""",
                       (advisory_id, product_id, source_id, linked_at))

    def unlink_advisory_product(self, advisory_id, product_id, source_id):
        """Remove a current source-owned product match while retaining advisory history."""
        with self.store.transaction() as db:
            db.execute("""DELETE FROM advisory_products
                WHERE advisory_id=? AND product_id=? AND source_id=?""",
                       (advisory_id, product_id, source_id))

    def advisory_product_ids(self, advisory_id, source_id):
        db = self.store.connect()
        try:
            return [row[0] for row in db.execute("""SELECT product_id FROM advisory_products
                WHERE advisory_id=? AND source_id=? ORDER BY product_id""",
                (advisory_id, source_id)).fetchall()]
        finally:
            db.close()

    def source_advisory_external_keys(self, source_id):
        db = self.store.connect()
        try:
            return {row[0] for row in db.execute(
                "SELECT external_key FROM security_advisories WHERE source_id=?", (source_id,))}
        finally:
            db.close()

    def source_advisory_active_external_keys(self, source_id):
        db = self.store.connect()
        try:
            return {row[0] for row in db.execute(
                "SELECT external_key FROM security_advisories WHERE source_id=? AND source_status='active'",
                (source_id,))}
        finally:
            db.close()

    def mark_advisory_inactive(self, source_id, external_key, *, source_status, raw,
                               observed_at=None):
        if source_status not in {"unpublished", "withdrawn"}:
            raise ValueError("advisory_source_status_invalid")
        observed_at = observed_at or utc_now()
        advisory_id = stable_advisory_id(source_id, external_key)
        raw_json = canonical_json(raw)
        from hashlib import sha256
        digest = sha256(raw_json.encode("utf-8")).hexdigest()
        normalized_json = canonical_json({"cve_ids": [], "vendor_severity": None,
                                          "source_status": source_status})
        with self.store.transaction() as db:
            existing = db.execute("SELECT source_id,external_key,source_status FROM security_advisories WHERE advisory_id=?",
                                  (advisory_id,)).fetchone()
            if existing is None:
                return False
            if existing["source_id"] != source_id or existing["external_key"] != external_key:
                raise ValueError("advisory_source_identity_mismatch")
            db.execute("UPDATE security_advisories SET source_status=?,last_imported_at=? WHERE advisory_id=?",
                       (source_status, observed_at, advisory_id))
            db.execute("""INSERT OR IGNORE INTO advisory_observations
                (advisory_id,observed_at,raw_sha256,raw_json,normalized_json)
                VALUES (?,?,?,?,?)""",
                (advisory_id, observed_at, digest, raw_json, normalized_json))
            if existing["source_status"] != source_status:
                db.execute("""INSERT INTO advisory_changes
                    (advisory_id,source_id,changed_at,changed_fields_json,source_observation_sha256)
                    VALUES (?,?,?,?,?)""",
                    (advisory_id, source_id, observed_at,
                     json.dumps(["source_status"]), digest))
            db.execute("DELETE FROM advisory_vulnerabilities WHERE advisory_id=? AND linked_source_id=?",
                       (advisory_id, source_id))
            db.execute("DELETE FROM advisory_products WHERE advisory_id=? AND source_id=?",
                       (advisory_id, source_id))
        return True

    def source_advisory_last_imported(self, source_id):
        """Return the last successful observation time for source-owned advisories."""
        db = self.store.connect()
        try:
            return {row[0]: row[1] for row in db.execute(
                "SELECT external_key,last_imported_at FROM security_advisories WHERE source_id=?",
                (source_id,)).fetchall()}
        finally:
            db.close()

    def save_affected_assertions(self, *, source_id, product_id, source_key_prefix,
                                 assertions, observed_at=None):
        """Append a complete source snapshot and tombstone omitted old claims."""
        if (not source_id or not product_id or not isinstance(source_key_prefix, str)
                or not source_key_prefix or len(source_key_prefix) > 512
                or not isinstance(assertions, list) or len(assertions) > 5000):
            raise ValueError("affected_snapshot_invalid")
        observed_at = observed_at or utc_now()
        desired = set()
        inserts = []
        for item in assertions:
            cve_id, source_key = item.get("cve_id"), item.get("source_key")
            if (not isinstance(cve_id, str) or not isinstance(source_key, str)
                    or not source_key.startswith(source_key_prefix) or len(source_key) > 512):
                raise ValueError("affected_snapshot_claim_invalid")
            desired.add((cve_id, source_key))
            inserts.append((cve_id, source_key, item))
        with self.store.transaction() as db:
            for cve_id, source_key, item in inserts:
                db.execute("""INSERT INTO vulnerabilities
                    (cve_id,state,first_imported_at,last_imported_at)
                    VALUES (?,'UNKNOWN',?,?) ON CONFLICT(cve_id) DO UPDATE SET
                    last_imported_at=excluded.last_imported_at""", (cve_id, observed_at, observed_at))
                claim_value = dict(item.get("claim") or {})
                previous = db.execute("""SELECT status FROM affected_versions WHERE cve_id=?
                    AND source_id=? AND source_key=? AND product_id=?
                    ORDER BY observed_at DESC,assertion_id DESC LIMIT 1""",
                                      (cve_id, source_id, source_key, product_id)).fetchone()
                if previous is not None and previous["status"] == "withdrawn":
                    claim_value["source_observed_at"] = observed_at
                claim_json = canonical_json(claim_value, max_bytes=1_000_000)
                db.execute("""INSERT OR IGNORE INTO affected_versions
                    (cve_id,product_id,package_ecosystem,package_name,release_name,status,
                     version_introduced,version_start_excluding,version_fixed,
                     version_last_affected,version_end_excluding,source_id,source_key,
                     observed_at,claim_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (cve_id, product_id, item.get("package_ecosystem"),
                            item.get("package_name"), item.get("release_name"),
                            item.get("status", "affected"), item.get("introduced"),
                            item.get("start_excluding"), item.get("fixed"),
                            item.get("last_affected"), item.get("end_excluding"),
                            source_id, source_key, observed_at, claim_json))
            rows = db.execute("""SELECT * FROM affected_versions WHERE source_id=?
                AND product_id=? AND source_key>=? AND source_key<?
                ORDER BY observed_at,assertion_id""",
                              (source_id, product_id, source_key_prefix,
                               source_key_prefix + "\uffff")).fetchall()
            latest = {}
            for row in rows:
                latest[(row["cve_id"], row["source_key"])] = row
            for key, row in latest.items():
                if key in desired or row["status"] == "withdrawn":
                    continue
                claim = __import__("json").loads(row["claim_json"])
                tombstone = canonical_json({"superseded": True, "withdrawn_at": observed_at,
                                            "previous_claim": claim})
                db.execute("""INSERT OR IGNORE INTO affected_versions
                    (cve_id,product_id,package_ecosystem,package_name,release_name,status,
                     version_introduced,version_start_excluding,version_fixed,
                     version_last_affected,version_end_excluding,source_id,source_key,
                     observed_at,claim_json) VALUES (?,?,?,?,?,'withdrawn',?,?,?,?,?,?,?,?,?)""",
                           (row["cve_id"], row["product_id"], row["package_ecosystem"],
                            row["package_name"], row["release_name"], row["version_introduced"],
                            row["version_start_excluding"], row["version_fixed"],
                            row["version_last_affected"], row["version_end_excluding"],
                            source_id, row["source_key"], observed_at, tombstone))

    def stage_source_import_queue(self, source_id, records, *, queued_at=None):
        """Durably stage a bounded snapshot before processing it across worker leases."""
        from hashlib import sha256
        queued_at = queued_at or utc_now()
        values = []
        for item in records:
            external_key = item.get("advisory_id")
            payload = canonical_json(item, max_bytes=1_000_000)
            if not isinstance(external_key, str) or not external_key or len(external_key) > 512:
                raise ValueError("source_queue_identity_invalid")
            values.append((source_id, external_key, payload,
                           sha256(payload.encode("utf-8")).hexdigest(), queued_at))
        with self.store.transaction() as db:
            db.executemany("""INSERT OR IGNORE INTO source_import_queue
                (source_id,external_key,payload_json,payload_sha256,queued_at)
                VALUES (?,?,?,?,?)""", values)
        return len(values)

    def stage_source_advisory_index(self, source_id, records, *, queued_at=None):
        """Atomically record an immutable upstream index and queue new/revised advisories."""
        from hashlib import sha256
        if (not isinstance(records, list) or len(records) > 10_000
                or not isinstance(source_id, str) or not source_id):
            raise ValueError("source_advisory_index_invalid")
        queued_at = queued_at or utc_now()
        seen = set()
        staged = []
        with self.store.transaction() as db:
            for item in records:
                if not isinstance(item, dict):
                    raise ValueError("source_advisory_index_entry_invalid")
                key, upstream_sha = item.get("advisory_id"), item.get("blob_sha")
                if (not isinstance(key, str) or len(key) > 512 or key in seen
                        or not isinstance(upstream_sha, str) or len(upstream_sha) != 40
                        or any(char not in "0123456789abcdef" for char in upstream_sha)):
                    raise ValueError("source_advisory_index_entry_invalid")
                seen.add(key)
                previous = db.execute("""SELECT upstream_sha FROM source_advisory_index
                    WHERE source_id=? AND external_key=?""", (source_id, key)).fetchone()
                queued = db.execute("""SELECT payload_json FROM source_import_queue
                    WHERE source_id=? AND external_key=?""", (source_id, key)).fetchone()
                upstream_changed = previous is None or previous[0] != upstream_sha
                queued_sha_missing = False
                prior_payload = None
                if queued:
                    try:
                        prior_payload = json.loads(queued[0])
                    except (TypeError, ValueError):
                        raise ValueError("source_queue_payload_invalid") from None
                    queued_sha_missing = (not isinstance(prior_payload, dict)
                        or prior_payload.get("blob_sha") != upstream_sha)
                if upstream_changed or (queued and queued_sha_missing):
                    queue_item = dict(item)
                    if isinstance(prior_payload, dict):
                        # Keep richer RSS metadata while attaching the indexed
                        # revision SHA before any queued detail can be fetched.
                        for field in ("title", "url", "source_published_at"):
                            if prior_payload.get(field) is not None:
                                queue_item[field] = prior_payload[field]
                    payload = canonical_json(queue_item, max_bytes=1_000_000)
                    staged.append((source_id, key, payload,
                        sha256(payload.encode("utf-8")).hexdigest(), queued_at))
                    if upstream_changed:
                        db.execute("""INSERT INTO source_advisory_index(source_id,external_key,upstream_sha)
                            VALUES (?,?,?) ON CONFLICT(source_id,external_key) DO UPDATE
                            SET upstream_sha=excluded.upstream_sha""", (source_id, key, upstream_sha))
            db.executemany("""INSERT INTO source_import_queue
                (source_id,external_key,payload_json,payload_sha256,queued_at)
                VALUES (?,?,?,?,?) ON CONFLICT(source_id,external_key) DO UPDATE SET
                payload_json=excluded.payload_json,payload_sha256=excluded.payload_sha256,
                queued_at=excluded.queued_at,attempt_count=0,available_at=''""", staged)
        return len(staged)

    def replace_source_import_queue_snapshot(self, source_id, records, *, queued_at=None):
        """Atomically replace a source's pending snapshot after an upstream change."""
        from hashlib import sha256
        if (not isinstance(source_id, str) or not source_id or len(source_id) > 80
                or not isinstance(records, list) or len(records) > 10_000):
            raise ValueError("source_queue_snapshot_invalid")
        queued_at = queued_at or utc_now()
        values = []
        seen = set()
        for item in records:
            external_key = item.get("external_key")
            payload = canonical_json(item, max_bytes=1_000_000)
            if (not isinstance(external_key, str) or not external_key or len(external_key) > 512
                    or external_key in seen):
                raise ValueError("source_queue_identity_invalid")
            seen.add(external_key)
            values.append((source_id, external_key, payload,
                sha256(payload.encode("utf-8")).hexdigest(), queued_at))
        with self.store.transaction() as db:
            db.execute("DELETE FROM source_import_queue WHERE source_id=?", (source_id,))
            db.executemany("""INSERT INTO source_import_queue
                (source_id,external_key,payload_json,payload_sha256,queued_at)
                VALUES (?,?,?,?,?)""", values)
        return len(values)

    def save_source_sync_cursor(self, source_id, cursor):
        if (not isinstance(source_id, str) or not source_id or len(source_id) > 80
                or not isinstance(cursor, str) or len(cursor) > 4096):
            raise ValueError("source_sync_cursor_invalid")
        with self.store.transaction() as db:
            db.execute("""INSERT INTO source_sync_state(source_id,cursor) VALUES (?,?)
                ON CONFLICT(source_id) DO UPDATE SET cursor=excluded.cursor""",
                (source_id, cursor))

    def source_import_queue_batch(self, source_id, *, limit=8, not_before=None, ready_only=True):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("source_queue_limit_invalid")
        not_before = not_before or utc_now()
        db = self.store.connect()
        try:
            if not_before is not None and (not isinstance(not_before, str) or len(not_before) > 64):
                raise ValueError("source_queue_timestamp_invalid")
            ready_clause = "AND (available_at='' OR available_at<=?)" if ready_only else ""
            params = (source_id, not_before, limit) if ready_only else (source_id, limit)
            return [dict(row) for row in db.execute(f"""SELECT external_key,payload_json,payload_sha256,
                attempt_count,available_at FROM source_import_queue WHERE source_id=? {ready_clause}
                ORDER BY queue_id LIMIT ?""", params)]
        finally:
            db.close()

    def source_import_queue_count(self, source_id):
        db = self.store.connect()
        try:
            return db.execute("SELECT COUNT(*) FROM source_import_queue WHERE source_id=?",
                              (source_id,)).fetchone()[0]
        finally:
            db.close()

    def source_import_queue_ready_count(self, source_id, *, not_before=None):
        not_before = not_before or utc_now()
        db = self.store.connect()
        try:
            return db.execute("""SELECT COUNT(*) FROM source_import_queue
                WHERE source_id=? AND (available_at='' OR available_at<=?)""",
                (source_id, not_before)).fetchone()[0]
        finally:
            db.close()

    def defer_source_import_queue_item(self, source_id, external_key, payload_sha256, *, available_at):
        if (not isinstance(available_at, str) or len(available_at) > 64
                or not source_id or not external_key or not payload_sha256):
            raise ValueError("source_queue_defer_invalid")
        with self.store.transaction() as db:
            db.execute("""UPDATE source_import_queue SET attempt_count=attempt_count+1,available_at=?
                WHERE source_id=? AND external_key=? AND payload_sha256=?""",
                (available_at, source_id, external_key, payload_sha256))

    def complete_source_import_queue_item(self, source_id, external_key, payload_sha256):
        with self.store.transaction() as db:
            db.execute("""DELETE FROM source_import_queue
                WHERE source_id=? AND external_key=? AND payload_sha256=?""",
                       (source_id, external_key, payload_sha256))

    def advisory_observation_exists(self, source_id, external_key, payload_sha256):
        db = self.store.connect()
        try:
            row = db.execute("""SELECT 1 FROM security_advisories a
                JOIN advisory_observations o USING(advisory_id)
                WHERE a.source_id=? AND a.external_key=? AND o.raw_sha256=? LIMIT 1""",
                (source_id, external_key, payload_sha256)).fetchone()
            return row is not None
        finally:
            db.close()

    def save_user_state(self, subject_id: str, advisory_id: str,
                        changes: Mapping[str, Any], *, changed_at=None):
        allowed = {"is_read", "is_favorite", "is_archived", "relevance", "note"}
        if not subject_id or len(subject_id) > 512 or set(changes) - allowed or not changes:
            raise ValueError("invalid_personal_state")
        for key in {"is_read", "is_favorite", "is_archived"} & changes.keys():
            if type(changes[key]) is not bool:
                raise ValueError("invalid_personal_state")
        if "note" in changes and (not isinstance(changes["note"], str) or len(changes["note"]) > 10_000):
            raise ValueError("invalid_personal_note")
        if "relevance" in changes and changes["relevance"] not in {None, "relevant", "not_relevant", "review"}:
            raise ValueError("invalid_personal_relevance")
        changed_at = changed_at or utc_now()
        with self.store.transaction() as db:
            if db.execute("SELECT 1 FROM security_advisories WHERE advisory_id=?",
                          (advisory_id,)).fetchone() is None:
                raise LookupError("advisory_not_found")
            db.execute("""INSERT OR IGNORE INTO user_advisory_state
                (subject_id,advisory_id,created_at,updated_at) VALUES (?,?,?,?)""",
                       (subject_id, advisory_id, changed_at, changed_at))
            previous = db.execute("""SELECT is_read,is_favorite,is_archived,relevance,note
                FROM user_advisory_state WHERE subject_id=? AND advisory_id=?""",
                                  (subject_id, advisory_id)).fetchone()
            updated = dict(previous)
            updated.update({key: int(value) if key in {"is_read", "is_favorite", "is_archived"} else value
                            for key, value in changes.items()})
            updated_at = changed_at
            read_at = changed_at if updated["is_read"] else None
            db.execute("""UPDATE user_advisory_state SET is_read=?,is_favorite=?,is_archived=?,
                relevance=?,note=?,read_at=CASE WHEN ? THEN COALESCE(read_at,?) ELSE NULL END,
                updated_at=? WHERE subject_id=? AND advisory_id=?""",
                       (updated["is_read"], updated["is_favorite"], updated["is_archived"],
                        updated["relevance"], updated["note"], updated["is_read"], read_at,
                        updated_at, subject_id, advisory_id))
            db.execute("INSERT INTO user_advisory_history(subject_id,advisory_id,changed_at,change_json) VALUES (?,?,?,?)",
                       (subject_id, advisory_id, changed_at,
                        __import__("json").dumps({"before": dict(previous), "after": updated},
                                                  ensure_ascii=False, sort_keys=True)))

    def list_advisories(self, *, limit=50, offset=0, search="", subject_id=None,
                        state_filter="active"):
        clauses, params = [], []
        if search:
            escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("(a.title LIKE ? ESCAPE '\\' OR a.summary LIKE ? ESCAPE '\\' OR a.external_key LIKE ? ESCAPE '\\')")
            params.extend([f"%{escaped}%"] * 3)
        if state_filter == "active":
            clauses.append("a.source_status='active' AND COALESCE(s.is_archived,0)=0")
        elif state_filter == "favorite":
            clauses.append("COALESCE(s.is_favorite,0)=1 AND COALESCE(s.is_archived,0)=0")
        elif state_filter == "unread":
            clauses.append("COALESCE(s.is_read,0)=0 AND COALESCE(s.is_archived,0)=0")
        elif state_filter == "archived":
            clauses.append("COALESCE(s.is_archived,0)=1")
        elif state_filter != "all":
            raise ValueError("invalid_advisory_filter")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        db = self.store.connect()
        try:
            rows = db.execute("""SELECT a.advisory_id,a.source_id,a.external_key,a.title,
                a.summary,a.url,a.disclosed_at,a.source_published_at,a.source_modified_at,
                a.first_imported_at,a.last_imported_at,a.source_status,
                COALESCE(group_concat(DISTINCT av.cve_id), '') AS cve_ids,
                COALESCE(group_concat(DISTINCT ap.product_id), '') AS product_ids,
                COALESCE(s.is_read,0) AS is_read,COALESCE(s.is_favorite,0) AS is_favorite,
                COALESCE(s.is_archived,0) AS is_archived,COALESCE(s.relevance,'') AS relevance,
                COALESCE(s.note,'') AS note
                FROM security_advisories a
                LEFT JOIN advisory_vulnerabilities av ON av.advisory_id=a.advisory_id
                LEFT JOIN advisory_products ap ON ap.advisory_id=a.advisory_id
                LEFT JOIN user_advisory_state s ON s.advisory_id=a.advisory_id AND s.subject_id=?""" +
                             where + " GROUP BY a.advisory_id ORDER BY COALESCE(a.disclosed_at,a.source_published_at,a.first_imported_at) DESC,a.advisory_id LIMIT ? OFFSET ?",
                             [subject_id or "", *params, limit, offset]).fetchall()
            return [dict(row, cve_ids=[v for v in row["cve_ids"].split(",") if v],
                         product_ids=[v for v in row["product_ids"].split(",") if v]) for row in rows]
        finally:
            db.close()

    def advisory_risk_details(self, advisory_ids):
        if not advisory_ids:
            return {}
        db = self.store.connect()
        try:
            result = {advisory_id: {"scores": [], "exploited": [], "fixed_versions": []}
                      for advisory_id in advisory_ids}
            for advisory_id in result:
                rating = db.execute("""SELECT normalized_json FROM advisory_observations
                    WHERE advisory_id=? ORDER BY observed_at DESC,observation_id DESC LIMIT 1""",
                                    (advisory_id,)).fetchone()
                normalized = json.loads(rating["normalized_json"]) if rating else {}
                result[advisory_id]["vendor_severity"] = ([{
                    "source_id": db.execute("SELECT source_id FROM security_advisories WHERE advisory_id=?",
                                             (advisory_id,)).fetchone()[0],
                    "severity": normalized["vendor_severity"]}]
                    if normalized.get("vendor_severity") in {"critical", "high", "important", "moderate", "low"} else [])
                rows = db.execute("""SELECT s.cve_id,s.source_id,s.score_kind,s.score_version,
                    s.score_value,s.severity,s.percentile,s.vector,s.score_date
                    FROM advisory_vulnerabilities av JOIN score_observations s USING(cve_id)
                    WHERE av.advisory_id=? ORDER BY s.score_date DESC,s.source_id""",
                                  (advisory_id,)).fetchall()
                result[advisory_id]["scores"] = [dict(row) for row in rows]
                result[advisory_id]["exploited"] = [dict(row) for row in db.execute("""SELECT
                    ke.cve_id,ke.date_added,ke.due_date,ke.ransomware_use,ke.required_action
                    FROM advisory_vulnerabilities av JOIN known_exploitation ke USING(cve_id)
                    WHERE av.advisory_id=? ORDER BY ke.date_added""", (advisory_id,)).fetchall()]
                result[advisory_id]["fixed_versions"] = [dict(row) for row in db.execute("""WITH ranked AS (
                    SELECT assertion_id,cve_id,product_id,package_ecosystem,package_name,release_name,
                           status,version_fixed,version_last_affected,version_end_excluding,
                           source_id,source_key,observed_at,claim_json,
                           ROW_NUMBER() OVER (PARTITION BY cve_id,source_id,source_key,
                               COALESCE(product_id,''),COALESCE(package_ecosystem,''),
                               COALESCE(package_name,''),COALESCE(release_name,'')
                               ORDER BY observed_at DESC,assertion_id DESC) AS position
                    FROM affected_versions)
                    SELECT DISTINCT r.cve_id,r.product_id,r.package_ecosystem,r.package_name,
                        r.release_name,r.version_fixed,r.version_last_affected,r.version_end_excluding,
                        r.source_id,r.source_key,r.observed_at,r.claim_json
                    FROM advisory_vulnerabilities av JOIN ranked r USING(cve_id)
                    WHERE av.advisory_id=? AND r.position=1 AND r.status!='withdrawn'
                    AND (r.version_fixed IS NOT NULL OR r.version_last_affected IS NOT NULL
                         OR r.version_end_excluding IS NOT NULL) ORDER BY r.package_name,r.release_name""",
                                        (advisory_id,)).fetchall()]
            return result
        finally:
            db.close()

    def list_source_health(self, source_ids):
        db = self.store.connect()
        try:
            existing = {row["source_id"]: dict(row) for row in db.execute(
                "SELECT * FROM source_health WHERE source_id IN (%s)" %
                ",".join("?" for _ in source_ids), tuple(source_ids))}
            return [{"source_id": source, **existing.get(source, {
                "status": "not_yet_synced", "checked_at": None,
                "last_success_at": None, "last_error_at": None,
                "error_code": None, "records_seen": 0,
                "records_changed": 0, "duration_ms": None,
            })} for source in source_ids]
        finally:
            db.close()

    def request_sync(self, source_ids, *, requested_at=None):
        requested_at = requested_at or utc_now()
        with self.store.transaction() as db:
            for source_id in source_ids:
                db.execute("""INSERT INTO source_sync_state(source_id,force_requested_at)
                    VALUES (?,?) ON CONFLICT(source_id) DO UPDATE SET
                    force_requested_at=excluded.force_requested_at""",
                           (source_id, requested_at))

    def source_sync_states(self, source_ids):
        db = self.store.connect()
        try:
            if not source_ids:
                return {}
            return {row["source_id"]: dict(row) for row in db.execute(
                "SELECT * FROM source_sync_state WHERE source_id IN (%s)" %
                ",".join("?" for _ in source_ids), tuple(source_ids))}
        finally:
            db.close()

    def vulnerability_ids(self, *, limit=500):
        db = self.store.connect()
        try:
            return [row["cve_id"] for row in db.execute(
                "SELECT cve_id FROM vulnerabilities ORDER BY cve_id LIMIT ?",
                (limit,)).fetchall()]
        finally:
            db.close()

    def vulnerability_ids_after(self, last_cve_id="", *, limit=200):
        db = self.store.connect()
        try:
            return [row["cve_id"] for row in db.execute(
                "SELECT cve_id FROM vulnerabilities WHERE cve_id>? ORDER BY cve_id LIMIT ?",
                (last_cve_id, limit)).fetchall()]
        finally:
            db.close()

    def linux_kernel_cve_ids_after(self, last_cve_id="", *, limit=9):
        """List CVEs with an existing explicit Linux kernel product claim."""
        if (not isinstance(last_cve_id, str) or len(last_cve_id) > 32
                or type(limit) is not int or not 1 <= limit <= 100):
            raise ValueError("linux_kernel_cve_query_invalid")
        db = self.store.connect()
        try:
            return [row["cve_id"] for row in db.execute("""SELECT DISTINCT cve_id
                FROM affected_versions WHERE product_id='linux-kernel' AND source_id='nvd' AND cve_id>?
                ORDER BY cve_id LIMIT ?""", (last_cve_id, limit)).fetchall()]
        finally:
            db.close()

    def vulnerability_ids_missing_source(self, source_id, *, limit=100, after_cve_id=""):
        db = self.store.connect()
        try:
            return [row["cve_id"] for row in db.execute("""SELECT v.cve_id
                FROM vulnerabilities v WHERE v.cve_id>? AND NOT EXISTS (
                    SELECT 1 FROM vulnerability_observations o
                    WHERE o.cve_id=v.cve_id AND o.source_id=? AND o.source_key=v.cve_id)
                ORDER BY v.cve_id LIMIT ?""", (after_cve_id, source_id, limit)).fetchall()]
        finally:
            db.close()

    def enqueue_cve_program_candidates(self, candidates):
        """Queue only delta IDs already discovered from an authoritative source."""
        candidates = [(cve_id, modified_at, utc_now()) for cve_id, modified_at in candidates]
        if not candidates:
            return 0
        inserted = 0
        with self.store.transaction() as db:
            for offset in range(0, len(candidates), 400):
                batch = candidates[offset:offset + 400]
                for cve_id, modified_at, queued_at in batch:
                    result = db.execute("""INSERT OR IGNORE INTO cve_program_delta_queue
                        (cve_id,source_modified_at,queued_at)
                        SELECT cve_id,?,? FROM vulnerabilities WHERE cve_id=?""",
                                        (modified_at, queued_at, cve_id))
                    inserted += max(0, result.rowcount)
        return inserted

    def cve_program_delta_pending(self, *, limit=8):
        db = self.store.connect()
        try:
            return [dict(row) for row in db.execute("""SELECT cve_id,source_modified_at
                FROM cve_program_delta_queue ORDER BY source_modified_at,cve_id LIMIT ?""",
                                                   (limit,)).fetchall()]
        finally:
            db.close()

    def cve_program_delta_count(self):
        db = self.store.connect()
        try:
            return db.execute("SELECT COUNT(*) FROM cve_program_delta_queue").fetchone()[0]
        finally:
            db.close()

    def complete_cve_program_delta(self, cve_id):
        with self.store.transaction() as db:
            db.execute("DELETE FROM cve_program_delta_queue WHERE cve_id=?", (cve_id,))


    def product_package_map(self, ecosystem):
        db = self.store.connect()
        try:
            return {(row["package_name"].casefold(), row["ecosystem"]): row["product_id"]
                    for row in db.execute("""SELECT product_id,ecosystem,package_name
                        FROM product_packages WHERE ecosystem IN (?, 'generic')""",
                                          (ecosystem,)).fetchall()}
        finally:
            db.close()

    def product_package_ids(self, ecosystem, package_name):
        db = self.store.connect()
        try:
            product_ids = {row["product_id"] for row in db.execute("""SELECT DISTINCT product_id
                FROM product_packages WHERE ecosystem IN (?, 'generic') AND lower(package_name)=lower(?)
                ORDER BY product_id""", (ecosystem, package_name)).fetchall()}
            if ecosystem in {"debian", "ubuntu"}:
                distro = db.execute("SELECT 1 FROM products WHERE product_id=? AND enabled=1",
                                    (ecosystem,)).fetchone()
                if distro is not None:
                    product_ids.add(ecosystem)
            return sorted(product_ids)
        finally:
            db.close()

    def save_affected_assertion(self, *, cve_id, source_id, source_key,
                                package_ecosystem, package_name, release_name,
                                status, introduced=None, fixed=None,
                                last_affected=None, start_excluding=None,
                                end_excluding=None, claim=None, observed_at=None,
                                product_id=None):
        observed_at = observed_at or utc_now()
        mappings = self.product_package_map(package_ecosystem) if package_name else {}
        product_id = (product_id or (mappings.get((package_name.casefold(), package_ecosystem)
                                                   if package_name else None)
                                    or mappings.get((package_name.casefold(), "generic")
                                                    if package_name else None)))
        from .models import canonical_json
        claim_json = canonical_json(claim or {}, max_bytes=1_000_000)
        with self.store.transaction() as db:
            db.execute("""INSERT INTO vulnerabilities
                (cve_id,state,first_imported_at,last_imported_at)
                VALUES (?,'UNKNOWN',?,?) ON CONFLICT(cve_id) DO UPDATE SET
                last_imported_at=excluded.last_imported_at""", (cve_id, observed_at, observed_at))
            db.execute("""INSERT OR IGNORE INTO affected_versions
                (cve_id,product_id,package_ecosystem,package_name,release_name,status,
                 version_introduced,version_start_excluding,version_fixed,
                 version_last_affected,version_end_excluding,source_id,
                 source_key,observed_at,claim_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (cve_id, product_id, package_ecosystem, package_name, release_name,
                        status, introduced, start_excluding, fixed, last_affected,
                        end_excluding, source_id, source_key, observed_at, claim_json))

    def save_score(self, cve_id, *, source_id, kind, score_date,
                   score, severity=None, percentile=None, version=None, vector=None, raw=None,
                   observed_at=None):
        if (kind not in {"CVSS", "EPSS"} or not isinstance(score_date, str)
                or not 1 <= len(score_date) <= 64):
            raise ValueError("score_observation_invalid")
        if version is not None and (not isinstance(version, str) or len(version) > 128):
            raise ValueError("score_version_invalid")
        if vector is not None and (not isinstance(vector, str) or len(vector) > 2048):
            raise ValueError("score_vector_invalid")
        if severity is not None and (not isinstance(severity, str) or len(severity) > 40):
            raise ValueError("score_severity_invalid")
        if score is not None and (isinstance(score, bool) or not 0 <= float(score) <= (10 if kind == "CVSS" else 1)):
            raise ValueError("score_value_invalid")
        if percentile is not None and not 0 <= float(percentile) <= 1:
            raise ValueError("score_percentile_invalid")
        observed_at = observed_at or utc_now()
        with self.store.transaction() as db:
            db.execute("""INSERT INTO vulnerabilities
                (cve_id,state,first_imported_at,last_imported_at)
                VALUES (?,'UNKNOWN',?,?) ON CONFLICT(cve_id) DO UPDATE SET
                last_imported_at=excluded.last_imported_at""", (cve_id, observed_at, observed_at))
            db.execute("""INSERT INTO score_observations
                (cve_id,source_id,score_kind,score_version,score_value,percentile,
                 severity,vector,score_date,observed_at,raw_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cve_id,source_id,score_kind,score_version,score_date)
                DO UPDATE SET score_value=excluded.score_value,severity=excluded.severity,percentile=excluded.percentile,
                vector=excluded.vector,observed_at=excluded.observed_at,raw_json=excluded.raw_json""",
                       (cve_id, source_id, kind, version or "", score, percentile, severity, vector,
                        score_date, observed_at, canonical_json(raw or {})))

    def save_kev(self, item, *, observed_at=None):
        observed_at = observed_at or utc_now()
        cve_id = item["cve_id"]
        with self.store.transaction() as db:
            db.execute("""INSERT INTO vulnerabilities
                (cve_id,state,first_imported_at,last_imported_at)
                VALUES (?,'UNKNOWN',?,?) ON CONFLICT(cve_id) DO UPDATE SET
                last_imported_at=excluded.last_imported_at""", (cve_id, observed_at, observed_at))
            db.execute("""INSERT INTO known_exploitation
                (cve_id,source_id,date_added,due_date,ransomware_use,required_action,observed_at,raw_json)
                VALUES (?,'cisa-kev',?,?,?,?,?,?) ON CONFLICT(cve_id,source_id) DO UPDATE SET
                date_added=excluded.date_added,due_date=excluded.due_date,
                ransomware_use=excluded.ransomware_use,required_action=excluded.required_action,
                observed_at=excluded.observed_at,raw_json=excluded.raw_json""",
                       (cve_id, item.get("date_added"), item.get("due_date"),
                        item.get("ransomware_use"), item.get("required_action"), observed_at,
                         canonical_json(item.get("raw", {}))))

    def record_source_start(self, source_id, *, started_at=None):
        started_at = started_at or utc_now()
        with self.store.transaction() as db:
            db.execute("""INSERT INTO source_sync_state(source_id,last_attempt_at)
                VALUES (?,?) ON CONFLICT(source_id) DO UPDATE SET last_attempt_at=excluded.last_attempt_at""",
                       (source_id, started_at))
            db.execute("""INSERT INTO source_health(source_id,status,checked_at)
                VALUES (?,'syncing',?) ON CONFLICT(source_id) DO UPDATE SET
                status='syncing',checked_at=excluded.checked_at,error_code=NULL""",
                       (source_id, started_at))

    def source_health_for(self, source_id):
        db = self.store.connect()
        try:
            row = db.execute("SELECT * FROM source_health WHERE source_id=?", (source_id,)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def record_source_result(self, source_id, *, status, duration_ms,
                             records_seen=0, records_changed=0, error_code=None,
                             cursor=None, finished_at=None, continue_requested=False):
        if status not in {"healthy", "degraded", "failed"}:
            raise ValueError("source_health_status_invalid")
        finished_at = finished_at or utc_now()
        with self.store.transaction() as db:
            db.execute("""INSERT INTO source_sync_state
                (source_id,last_attempt_at,last_success_at,last_duration_ms,last_error_code,
                 records_seen,records_changed,force_requested_at,cursor)
                VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET
                last_attempt_at=excluded.last_attempt_at,
                last_success_at=CASE WHEN ? THEN excluded.last_success_at ELSE source_sync_state.last_success_at END,
                last_duration_ms=excluded.last_duration_ms,last_error_code=excluded.last_error_code,
                records_seen=excluded.records_seen,records_changed=excluded.records_changed,
                force_requested_at=CASE WHEN ? AND ? THEN COALESCE(excluded.force_requested_at,
                    source_sync_state.force_requested_at)
                    WHEN ? THEN NULL ELSE source_sync_state.force_requested_at END,
                cursor=COALESCE(excluded.cursor,source_sync_state.cursor)""",
                       (source_id, finished_at, finished_at if status == "healthy" else None,
                        duration_ms, error_code, records_seen, records_changed,
                        finished_at if status == "healthy" and continue_requested else None,
                        cursor, status == "healthy", status == "healthy",
                        bool(continue_requested), status == "healthy"))
            db.execute("""INSERT INTO source_health
                (source_id,status,checked_at,last_success_at,last_error_at,error_code,
                 records_seen,records_changed,duration_ms)
                VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET
                status=excluded.status,checked_at=excluded.checked_at,
                last_success_at=CASE WHEN ? THEN excluded.last_success_at ELSE source_health.last_success_at END,
                last_error_at=CASE WHEN ? THEN excluded.last_error_at ELSE source_health.last_error_at END,
                error_code=excluded.error_code,records_seen=excluded.records_seen,
                records_changed=excluded.records_changed,duration_ms=excluded.duration_ms""",
                       (source_id, status, finished_at,
                        finished_at if status == "healthy" else None,
                        finished_at if status != "healthy" else None,
                        error_code, records_seen, records_changed, duration_ms,
                        status == "healthy", status != "healthy"))
