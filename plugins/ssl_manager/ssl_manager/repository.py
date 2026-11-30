"""Private plugin-owned certificate and alert repository.

The SQLite adapter is for synthetic tests and local development until Atlas
publishes and approves a plugin storage port. It never opens Core/other-plugin
databases and stores only public certificate metadata.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone

from .models import CertificateRecord, ManagerKind, OperationalState


class CertificateRepository:
    def __init__(self, connection: sqlite3.Connection):
        self.db = connection
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS ssl_certificates (
                certificate_id TEXT PRIMARY KEY,
                identity_key TEXT NOT NULL UNIQUE,
                primary_name TEXT NOT NULL,
                sans_json TEXT NOT NULL,
                manager TEXT NOT NULL,
                issuer TEXT,
                issued_at TEXT,
                expires_at TEXT,
                fingerprint_sha256 TEXT,
                chain_trusted INTEGER,
                auto_renewal INTEGER,
                last_checked_at TEXT,
                last_issued_at TEXT,
                operational_state TEXT NOT NULL,
                ownership_confirmed INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ssl_certificates_name ON ssl_certificates(primary_name);
            CREATE INDEX IF NOT EXISTS ssl_certificates_expiry ON ssl_certificates(expires_at);
            CREATE TABLE IF NOT EXISTS ssl_certificate_observations (
                observation_id TEXT PRIMARY KEY,
                certificate_id TEXT NOT NULL,
                server_ref TEXT NOT NULL,
                source TEXT NOT NULL,
                sni TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                observation_state TEXT NOT NULL DEFAULT 'current',
                metadata_json TEXT NOT NULL,
                UNIQUE(server_ref,source,sni,certificate_id),
                FOREIGN KEY(certificate_id) REFERENCES ssl_certificates(certificate_id)
            );
            CREATE INDEX IF NOT EXISTS ssl_observations_server ON ssl_certificate_observations(server_ref,observed_at);
            CREATE TABLE IF NOT EXISTS ssl_alerts (
                alert_id TEXT PRIMARY KEY,
                dedupe_key TEXT NOT NULL UNIQUE,
                certificate_id TEXT,
                domain_name TEXT NOT NULL,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                resolved_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY(certificate_id) REFERENCES ssl_certificates(certificate_id)
            );
            CREATE INDEX IF NOT EXISTS ssl_alerts_open ON ssl_alerts(status,severity,last_seen_at);
        """)

    def upsert_observation(self, record: CertificateRecord, *, _commit: bool = True,
                          identity_scope: str | None = None) -> str:
        identity_key = _identity_key(record, identity_scope=identity_scope)
        now = _iso(datetime.now(timezone.utc))
        existing = self.db.execute("SELECT certificate_id FROM ssl_certificates WHERE identity_key=?", (identity_key,)).fetchone()
        certificate_id = existing["certificate_id"] if existing else identity_key[:32]
        self.db.execute("""
            INSERT INTO ssl_certificates (
                certificate_id,identity_key,primary_name,sans_json,manager,issuer,issued_at,expires_at,fingerprint_sha256,
                chain_trusted,auto_renewal,last_checked_at,last_issued_at,
                operational_state,ownership_confirmed,source,metadata_json,updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(identity_key) DO UPDATE SET
                primary_name=excluded.primary_name, sans_json=excluded.sans_json,
                manager=excluded.manager, issuer=excluded.issuer, issued_at=excluded.issued_at,
                expires_at=excluded.expires_at, fingerprint_sha256=excluded.fingerprint_sha256,
                chain_trusted=excluded.chain_trusted, auto_renewal=excluded.auto_renewal,
                last_checked_at=excluded.last_checked_at, last_issued_at=excluded.last_issued_at,
                operational_state=excluded.operational_state, source=excluded.source,
                metadata_json=excluded.metadata_json, updated_at=excluded.updated_at
        """, (
            certificate_id, identity_key, record.primary_name, json.dumps(record.sans),
            record.manager.value, record.issuer, _optional_iso(record.issued_at), _optional_iso(record.expires_at),
            record.fingerprint_sha256, _bool(record.chain_trusted), _bool(record.auto_renewal),
            _optional_iso(record.last_checked_at), _optional_iso(record.last_issued_at),
            record.operational_state.value, int(record.ownership_confirmed), record.source,
            json.dumps(record.public_metadata(), sort_keys=True), now,
        ))
        if _commit:
            self.db.commit()
        return certificate_id

    def get(self, certificate_id: str) -> CertificateRecord | None:
        row = self.db.execute("SELECT * FROM ssl_certificates WHERE certificate_id=?", (certificate_id,)).fetchone()
        return _record(row) if row else None

    def list_all(self) -> tuple[CertificateRecord, ...]:
        """Service/admin-only helper; never expose directly to a client handler."""
        rows = self.db.execute("SELECT * FROM ssl_certificates ORDER BY primary_name,certificate_id").fetchall()
        return tuple(_record(row) for row in rows)

    def record_server_observation(self, record: CertificateRecord, *, server_ref: str,
                                  source: str, observed_at: datetime | None = None,
                                  sni: str | None = None) -> tuple[str, str]:
        """Persist metadata plus its server observation, without account ownership.

        The caller must obtain `server_ref` from an authorized Core resource
        relation. This repository never treats names/SANs as authorization.
        """
        if not isinstance(server_ref, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", server_ref):
            raise ValueError("invalid server resource reference")
        if source not in {"manager_inventory", "origin_tls"}:
            raise ValueError("invalid observation source")
        normalized_sni = (sni or record.primary_name).strip().rstrip(".").lower()
        if not normalized_sni or len(normalized_sni) > 253 or any(ch.isspace() for ch in normalized_sni):
            raise ValueError("invalid observation SNI")
        try:
            identity_scope = f"server:{server_ref}" if source == "manager_inventory" else None
            certificate_id = self.upsert_observation(record, _commit=False,
                                                     identity_scope=identity_scope)
            moment = _iso(observed_at or datetime.now(timezone.utc))
            import hashlib
            identity = "\0".join((server_ref, source, normalized_sni, certificate_id))
            observation_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
            metadata = {"fingerprint_sha256": record.fingerprint_sha256,
                        "manager": record.manager.value, "source": record.source}
            if source == "origin_tls":
                self.db.execute("""
                    UPDATE ssl_certificate_observations
                    SET observation_state='superseded'
                    WHERE server_ref=? AND source=? AND sni=? AND observation_state='current'
                      AND certificate_id<>?
                """, (server_ref, source, normalized_sni, certificate_id))
            self.db.execute("""
                INSERT INTO ssl_certificate_observations
                    (observation_id,certificate_id,server_ref,source,sni,observed_at,observation_state,metadata_json)
                VALUES (?,?,?,?,?,?, 'current',?)
                ON CONFLICT(server_ref,source,sni,certificate_id) DO UPDATE SET
                    observed_at=excluded.observed_at, observation_state='current', metadata_json=excluded.metadata_json
            """, (observation_id, certificate_id, server_ref, source, normalized_sni,
                  moment, json.dumps(metadata, sort_keys=True)))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return certificate_id, observation_id

    def list_server_observations(self, authorized_server_refs: Iterable[str], *,
                                 include_history: bool = False) -> tuple[dict[str, object], ...]:
        """Filter persisted observations using server refs freshly authorized by Core."""
        if type(include_history) is not bool:
            raise ValueError("include_history must be a boolean")
        refs = tuple(dict.fromkeys(authorized_server_refs))
        if len(refs) > 256 or any(not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", ref) for ref in refs):
            raise ValueError("invalid authorized server reference set")
        if not refs:
            return ()
        placeholders = ",".join("?" for _ in refs)
        history_clause = "" if include_history else " AND observation_state='current'"
        rows = self.db.execute(
            f"SELECT * FROM ssl_certificate_observations WHERE server_ref IN ({placeholders}){history_clause} ORDER BY observed_at DESC,observation_id",
            refs,
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def open_alert(self, *, dedupe_key: str, domain_name: str, code: str, severity: str,
                   summary: str, certificate_id: str | None = None,
                   now: datetime | None = None) -> str:
        if not dedupe_key or len(dedupe_key) > 240:
            raise ValueError("invalid alert deduplication key")
        if not code or len(code) > 80 or not code.replace("_", "").isalnum() or code.upper() != code:
            raise ValueError("alert code must be a stable uppercase identifier")
        if severity not in {"info", "warning", "error", "critical"}:
            raise ValueError("invalid alert severity")
        if len(summary) > 500:
            raise ValueError("alert summary is too long")
        moment = _iso(now or datetime.now(timezone.utc))
        existing = self.db.execute("SELECT alert_id FROM ssl_alerts WHERE dedupe_key=?", (dedupe_key,)).fetchone()
        alert_id = existing["alert_id"] if existing else dedupe_key.encode("utf-8").hex()[:32]
        self.db.execute("""
            INSERT INTO ssl_alerts VALUES (?,?,?,?,?,?,'open',?,?,?,NULL,1)
            ON CONFLICT(dedupe_key) DO UPDATE SET
                last_seen_at=excluded.last_seen_at,
                occurrence_count=ssl_alerts.occurrence_count+1,
                severity=excluded.severity, summary=excluded.summary
        """, (alert_id, dedupe_key, certificate_id, domain_name, code,
              severity, summary, moment, moment))
        self.db.commit()
        return alert_id

    def resolve_alert(self, dedupe_key: str, *, now: datetime | None = None) -> bool:
        cursor = self.db.execute(
            "UPDATE ssl_alerts SET status='resolved',resolved_at=?,last_seen_at=? WHERE dedupe_key=? AND status='open'",
            (_iso(now or datetime.now(timezone.utc)), _iso(now or datetime.now(timezone.utc)), dedupe_key),
        )
        self.db.commit()
        return cursor.rowcount == 1

    def list_open_alerts(self) -> tuple[dict[str, object], ...]:
        rows = self.db.execute("SELECT * FROM ssl_alerts WHERE status='open' ORDER BY severity,last_seen_at").fetchall()
        return tuple(dict(row) for row in rows)


def _identity_key(record: CertificateRecord, *, identity_scope: str | None = None) -> str:
    # Orphan discovery is stable on public certificate fingerprint; absent a
    # fingerprint, scope identity to public name + source + manager, not account.
    # A manager inventory object belongs to one server even if the public cert is
    # shared; retaining server scope avoids last-writer overwrite across servers.
    base = record.fingerprint_sha256 or f"{record.primary_name.lower()}\0{record.source}\0{record.manager.value}"
    raw = f"{identity_scope}\0{base}" if identity_scope else base
    import hashlib
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _record(row: sqlite3.Row) -> CertificateRecord:
    return CertificateRecord(
        primary_name=row["primary_name"], sans=tuple(json.loads(row["sans_json"])),
        manager=ManagerKind(row["manager"]), issuer=row["issuer"],
        issued_at=_parse_time(row["issued_at"]), expires_at=_parse_time(row["expires_at"]),
        fingerprint_sha256=row["fingerprint_sha256"], chain_trusted=_from_bool(row["chain_trusted"]),
        auto_renewal=_from_bool(row["auto_renewal"]), last_checked_at=_parse_time(row["last_checked_at"]),
        last_issued_at=_parse_time(row["last_issued_at"]),
        operational_state=OperationalState(row["operational_state"]),
        ownership_confirmed=bool(row["ownership_confirmed"]), source=row["source"],
        metadata=json.loads(row["metadata_json"]),
    )


def _bool(value: bool | None) -> int | None:
    return None if value is None else int(value)


def _from_bool(value: int | None) -> bool | None:
    return None if value is None else bool(value)


def _optional_iso(value: datetime | None) -> str | None:
    return _iso(value) if value else None


def _iso(value: datetime) -> str:
    value = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return value.isoformat()


def _parse_time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None
