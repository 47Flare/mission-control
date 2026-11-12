"""Versioned plain-text email templates with safely escaped HTML output.

The registry is host-composed. This module does not load files, execute
expressions, access a database, or send messages.
"""
from __future__ import annotations

from dataclasses import dataclass
from html import escape
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from string import Formatter
from types import MappingProxyType
from typing import Mapping

_TEMPLATE_ID = re.compile(r"[a-z][a-z0-9_-]{0,62}(?:\.[a-z][a-z0-9_-]{0,62}){1,5}\Z")
_VARIABLE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_LOCALES = frozenset({"pt", "en"})


class MailTemplateError(ValueError):
    """A template definition or render request violates the Core contract."""


@dataclass(frozen=True)
class MailTemplateLocale:
    subject: str
    text: str


@dataclass(frozen=True)
class MailTemplate:
    template_id: str
    version: int
    variables: tuple[str, ...]
    locales: Mapping[str, MailTemplateLocale]

    def __post_init__(self):
        if not isinstance(self.template_id, str) or not _TEMPLATE_ID.fullmatch(self.template_id):
            raise MailTemplateError("invalid template ID")
        if type(self.version) is not int or self.version < 1:
            raise MailTemplateError("invalid template version")
        if (not isinstance(self.variables, tuple)
                or len(set(self.variables)) != len(self.variables)
                or any(not isinstance(name, str) or not _VARIABLE.fullmatch(name)
                       for name in self.variables)):
            raise MailTemplateError("invalid template variables")
        if not isinstance(self.locales, Mapping) or not self.locales:
            raise MailTemplateError("template locales are required")
        if set(self.locales) - _LOCALES:
            raise MailTemplateError("unsupported template locale")
        for content in self.locales.values():
            if not isinstance(content, MailTemplateLocale):
                raise MailTemplateError("invalid localized template")
            self._validate_text(content.subject, "subject", 240)
            self._validate_text(content.text, "body", 20000)
            self._validate_fields(content.subject)
            self._validate_fields(content.text)
        object.__setattr__(self, "locales", MappingProxyType(dict(self.locales)))

    @staticmethod
    def _validate_text(value, label, maximum):
        if (not isinstance(value, str) or not value or len(value) > maximum
                or "\r" in value or "\x00" in value):
            raise MailTemplateError(f"invalid template {label}")

    def _validate_fields(self, source):
        try:
            fields = set()
            for _, field, format_spec, conversion in Formatter().parse(source):
                if field is None:
                    continue
                if not _VARIABLE.fullmatch(field) or format_spec or conversion:
                    raise MailTemplateError("template expressions are not allowed")
                fields.add(field)
        except ValueError as exc:
            raise MailTemplateError("invalid template syntax") from exc
        if fields - set(self.variables):
            raise MailTemplateError("template uses undeclared variables")


@dataclass(frozen=True)
class RenderedMailTemplate:
    template_id: str
    version: int
    locale: str
    subject: str
    text: str
    html: str


class CoreMailTemplateRegistry:
    """Host-owned registry; template versions are immutable once registered."""

    def __init__(self, templates=()):
        self._templates = {}
        for template in templates:
            self.register(template)

    def register(self, template: MailTemplate) -> None:
        if not isinstance(template, MailTemplate):
            raise TypeError("a validated Core Mail template is required")
        key = (template.template_id, template.version)
        if key in self._templates:
            raise MailTemplateError("template version already registered")
        self._templates[key] = template

    def render(self, template_id: str, *, version: int, locale: str,
               variables: Mapping[str, str]) -> RenderedMailTemplate:
        template = self._templates.get((template_id, version))
        if template is None:
            raise MailTemplateError("template version is unavailable")
        if locale not in template.locales:
            raise MailTemplateError("template locale is unavailable")
        if not isinstance(variables, Mapping) or set(variables) != set(template.variables):
            raise MailTemplateError("template variables do not match declaration")
        for value in variables.values():
            if (not isinstance(value, str) or len(value) > 8192
                    or any(ord(char) < 32 and char not in "\n\t" for char in value)):
                raise MailTemplateError("invalid template variable")
        localized = template.locales[locale]
        subject = localized.subject.format_map(variables)
        text = localized.text.format_map(variables)
        if (not subject or len(subject) > 240 or "\r" in subject or "\n" in subject
                or any(ord(char) < 32 for char in subject)):
            raise MailTemplateError("rendered subject is invalid")
        html = "<!doctype html><html><body><p>" + escape(text).replace("\n", "<br>\n") + "</p></body></html>"
        return RenderedMailTemplate(template_id, version, locale, subject, text, html)


class CoreMailTemplateStore:
    """Explicit SQLite store for immutable versions and an active pointer.

    Construction and reads never initialize the schema. The caller must
    explicitly provision this store against an existing Core database.
    """

    schema_version = 1

    def __init__(self, database):
        path = Path(database).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("mail template database must be an absolute non-symlink path")
        self.database = path.resolve(strict=False)

    def _connect(self):
        if self.database.is_symlink() or not self.database.is_file():
            raise RuntimeError("mail_template_database_unavailable")
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def initialize_schema(self):
        """Create additive template tables; never create or replace the DB file."""
        if self.database.is_symlink() or not self.database.is_file():
            raise RuntimeError("mail_template_database_unavailable")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_template_schema (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                version INTEGER NOT NULL)""")
            row = db.execute("SELECT version FROM core_mail_template_schema WHERE singleton=1").fetchone()
            if row is not None and row["version"] != self.schema_version:
                raise MailTemplateError("unsupported template schema version")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_template_versions (
                template_id TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
                variables_json TEXT NOT NULL, locales_json TEXT NOT NULL,
                created_at TEXT NOT NULL, actor_ref TEXT NOT NULL,
                PRIMARY KEY(template_id,version))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_template_active (
                template_id TEXT PRIMARY KEY, version INTEGER NOT NULL,
                updated_at TEXT NOT NULL, actor_ref TEXT NOT NULL,
                FOREIGN KEY(template_id,version)
                  REFERENCES core_mail_template_versions(template_id,version))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_template_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
                actor_ref TEXT NOT NULL, template_id TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('created','published','restored')),
                version INTEGER NOT NULL, previous_version INTEGER)""")
            if row is None:
                db.execute("INSERT INTO core_mail_template_schema(singleton,version) VALUES(1,?)",
                           (self.schema_version,))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def verify_schema(self):
        db = self._connect()
        try:
            self._verify_schema(db)
        finally:
            db.close()

    @staticmethod
    def _actor(actor_ref):
        if (not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 200
                or any(ord(char) < 32 for char in actor_ref)):
            raise MailTemplateError("invalid template actor")
        return actor_ref

    @staticmethod
    def _template_id(template_id):
        if not isinstance(template_id, str) or not _TEMPLATE_ID.fullmatch(template_id):
            raise MailTemplateError("invalid template ID")
        return template_id

    @staticmethod
    def _serialize(template):
        locales = {locale: {"subject": value.subject, "text": value.text}
                   for locale, value in template.locales.items()}
        return (json.dumps(template.variables, ensure_ascii=True, separators=(",", ":")),
                json.dumps(locales, ensure_ascii=False, sort_keys=True, separators=(",", ":")))

    @staticmethod
    def _decode(row):
        variables = json.loads(row["variables_json"])
        locale_data = json.loads(row["locales_json"])
        if not isinstance(locale_data, dict) or any(
                not isinstance(value, dict) or set(value) != {"subject", "text"}
                for value in locale_data.values()):
            raise MailTemplateError("stored template data is invalid")
        locales = {key: MailTemplateLocale(value["subject"], value["text"])
                   for key, value in locale_data.items()}
        return MailTemplate(row["template_id"], row["version"],
                            tuple(variables), locales)

    def publish(self, template_id, *, variables, locales, actor_ref,
                expected_active_version):
        template_id = self._template_id(template_id)
        actor_ref = self._actor(actor_ref)
        if (type(expected_active_version) is not int or expected_active_version < 0
                or not isinstance(variables, (tuple, list))):
            raise MailTemplateError("invalid expected template version")
        db = self._connect()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            active = db.execute("SELECT version FROM core_mail_template_active WHERE template_id=?",
                                (template_id,)).fetchone()
            current = active["version"] if active else 0
            if current != expected_active_version:
                raise MailTemplateError("active template version changed")
            latest = db.execute("SELECT MAX(version) FROM core_mail_template_versions WHERE template_id=?",
                                (template_id,)).fetchone()[0] or 0
            template = MailTemplate(template_id, latest + 1, tuple(variables), locales)
            variables_json, locales_json = self._serialize(template)
            db.execute("""INSERT INTO core_mail_template_versions
                (template_id,version,variables_json,locales_json,created_at,actor_ref)
                VALUES(?,?,?,?,?,?)""",
                (template_id, template.version, variables_json, locales_json, now, actor_ref))
            db.execute("""INSERT INTO core_mail_template_active
                (template_id,version,updated_at,actor_ref) VALUES(?,?,?,?)
                ON CONFLICT(template_id) DO UPDATE SET version=excluded.version,
                    updated_at=excluded.updated_at,actor_ref=excluded.actor_ref""",
                (template_id, template.version, now, actor_ref))
            action = "created" if current == 0 else "published"
            db.execute("""INSERT INTO core_mail_template_audit
                (occurred_at,actor_ref,template_id,action,version,previous_version)
                VALUES(?,?,?,?,?,?)""",
                (now, actor_ref, template_id, action, template.version, current or None))
            db.commit()
            return template.version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def restore(self, template_id, version, *, actor_ref, expected_active_version):
        template_id = self._template_id(template_id)
        actor_ref = self._actor(actor_ref)
        if (type(version) is not int or version < 1
                or type(expected_active_version) is not int or expected_active_version < 0):
            raise MailTemplateError("invalid template restore version")
        db = self._connect()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            target = db.execute("SELECT 1 FROM core_mail_template_versions WHERE template_id=? AND version=?",
                                (template_id, version)).fetchone()
            active = db.execute("SELECT version FROM core_mail_template_active WHERE template_id=?",
                                (template_id,)).fetchone()
            current = active["version"] if active else 0
            if target is None or current != expected_active_version:
                raise MailTemplateError("template restore conflict")
            db.execute("""INSERT INTO core_mail_template_active
                (template_id,version,updated_at,actor_ref) VALUES(?,?,?,?)
                ON CONFLICT(template_id) DO UPDATE SET version=excluded.version,
                    updated_at=excluded.updated_at,actor_ref=excluded.actor_ref""",
                (template_id, version, now, actor_ref))
            db.execute("""INSERT INTO core_mail_template_audit
                (occurred_at,actor_ref,template_id,action,version,previous_version)
                VALUES(?,?,?,?,?,?)""",
                (now, actor_ref, template_id, "restored", version, current or None))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def render(self, template_id, *, locale, variables, version=None):
        template_id = self._template_id(template_id)
        db = self._connect()
        try:
            self._verify_schema(db)
            if version is None:
                active = db.execute("SELECT version FROM core_mail_template_active WHERE template_id=?",
                                    (template_id,)).fetchone()
                if active is None:
                    raise MailTemplateError("active template is unavailable")
                version = active["version"]
            if type(version) is not int or version < 1:
                raise MailTemplateError("invalid template version")
            row = db.execute("""SELECT * FROM core_mail_template_versions
                WHERE template_id=? AND version=?""", (template_id, version)).fetchone()
            if row is None:
                raise MailTemplateError("template version is unavailable")
            template = self._decode(row)
        finally:
            db.close()
        return CoreMailTemplateRegistry((template,)).render(template_id,
            version=version, locale=locale, variables=variables)

    def versions(self, template_id):
        template_id = self._template_id(template_id)
        db = self._connect()
        try:
            self._verify_schema(db)
            rows = db.execute("""SELECT v.template_id,v.version,v.variables_json,
                v.locales_json,v.created_at,v.actor_ref,a.version AS active_version
                FROM core_mail_template_versions v LEFT JOIN core_mail_template_active a
                ON a.template_id=v.template_id WHERE v.template_id=? ORDER BY v.version""",
                (template_id,)).fetchall()
            return [{"template_id": row["template_id"], "version": row["version"],
                     "variables": json.loads(row["variables_json"]),
                     "locales": json.loads(row["locales_json"]),
                     "created_at": row["created_at"], "actor_ref": row["actor_ref"],
                     "active": row["version"] == row["active_version"]}
                    for row in rows]
        finally:
            db.close()

    def audit(self, template_id):
        template_id = self._template_id(template_id)
        db = self._connect()
        try:
            self._verify_schema(db)
            rows = db.execute("""SELECT occurred_at,actor_ref,template_id,action,
                version,previous_version FROM core_mail_template_audit
                WHERE template_id=? ORDER BY id""", (template_id,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()

    def seed_core_defaults(self, *, actor_ref="system:core-mail-templates"):
        """Explicitly seed built-ins once; no automatic seeding occurs on read."""
        actor_ref = self._actor(actor_ref)
        registry = core_mail_templates()
        seeded = []
        for (template_id, version), template in registry._templates.items():
            if version != 1:
                continue
            try:
                seeded.append(self.publish(template_id, variables=template.variables,
                    locales=template.locales, actor_ref=actor_ref,
                    expected_active_version=0))
            except MailTemplateError:
                existing = self.versions(template_id)
                if not existing:
                    raise
                seeded.append(next(item["version"] for item in existing if item["active"]))
        return tuple(seeded)

    @staticmethod
    def _verify_schema(db):
        try:
            row = db.execute("SELECT version FROM core_mail_template_schema WHERE singleton=1").fetchone()
        except sqlite3.Error as exc:
            raise MailTemplateError("template schema is unavailable") from exc
        if row is None or row["version"] != CoreMailTemplateStore.schema_version:
            raise MailTemplateError("template schema is unsupported")


def core_mail_templates() -> CoreMailTemplateRegistry:
    """Return the built-in versioned Core templates supported today."""
    invitation = MailTemplate(
        template_id="core.account_invitation", version=1,
        variables=("display_name", "activation_url"),
        locales={
            "pt": MailTemplateLocale(
                subject="Convite da 47Flare para o Mission Control",
                text=("Olá {display_name},\n\n"
                      "Recebeste um convite da 47Flare para ativar o Mission Control.\n"
                      "Define a tua password nesta ligação, válida durante 48 horas:\n"
                      "{activation_url}\n\n"
                      "Se não esperavas este convite, ignora esta mensagem.\n")),
            "en": MailTemplateLocale(
                subject="47Flare invitation to Mission Control",
                text=("Hello {display_name},\n\n"
                      "You have received an invitation from 47Flare to activate Mission Control.\n"
                      "Set your password using this link, valid for 48 hours:\n"
                      "{activation_url}\n\n"
                      "If you were not expecting this invitation, ignore this message.\n")),
        })
    return CoreMailTemplateRegistry((invitation,))
