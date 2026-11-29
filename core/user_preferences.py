"""Core-owned, identity-wide language and theme preferences."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re
import sqlite3
import time

from flask import g, has_request_context, request
from werkzeug.datastructures import LanguageAccept
from werkzeug.http import parse_accept_header

from .contracts import UserPreferencesSnapshot

_LANGUAGES = frozenset({"auto", "pt-PT", "en"})
_THEMES = frozenset({"system", "light", "dark"})
_SUBJECT = re.compile(r"[^\x00-\x1f\x7f]{1,512}\Z")


class UserPreferencesError(ValueError):
    """Stable, non-sensitive preference error code."""


def preferred_language(accept_language: str | None) -> str:
    """Resolve browser language to a supported locale, defaulting to pt-PT."""
    if not isinstance(accept_language, str):
        return "pt-PT"
    # Werkzeug parses quality values and handles malformed headers safely.
    try:
        header = (request.headers.get("Accept-Language", "")
                  if has_request_context() else accept_language or "")
        accepted = parse_accept_header(header, LanguageAccept)
        for locale, quality in accepted:
            if quality <= 0:
                continue
            primary = locale.lower().replace("_", "-").split("-", 1)[0]
            if primary == "en":
                return "en"
            if primary == "pt":
                return "pt-PT"
    except (TypeError, ValueError):
        pass
    # Defensive parser for calls outside a Flask request and tests.
    for item in accept_language.split(","):
        primary = item.split(";", 1)[0].strip().lower().replace("_", "-").split("-", 1)[0]
        if primary == "en":
            return "en"
        if primary == "pt":
            return "pt-PT"
    return "pt-PT"


def current_request_language() -> str:
    """Short locale code for Core templates, honoring the authenticated preference."""
    if has_request_context():
        saved = getattr(g, "core_preferences_language", None)
        if saved in {"pt", "en"}:
            return saved
        return "en" if preferred_language(request.headers.get("Accept-Language", "")) == "en" else "pt"
    return "pt"


def resolve_email_language(provider, subject_id, *, account_language=None,
                           accept_language=None) -> str:
    """Use recipient preference, then account setting, then supported browser fallback."""
    if provider is not None:
        try:
            return provider.email_language_for_subject(
                str(subject_id), account_language=account_language,
                accept_language=accept_language)
        except Exception:
            # Preference storage must not silently suppress security mail.
            pass
    if account_language in {"pt", "en"}:
        return account_language
    return "en" if preferred_language(accept_language) == "en" else "pt"


class SQLiteUserPreferences:
    """Small preferences table in the existing private Core event database."""

    def __init__(self, path, *, identity, audit=None):
        self.path = Path(path).expanduser().absolute()
        if self.path.is_symlink():
            raise UserPreferencesError("preferences_store_path_invalid")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._identity = identity
        self._audit = audit
        self.initialize()

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
        finally:
            db.close()

    def initialize(self):
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS core_user_preferences(
                subject_id TEXT PRIMARY KEY,
                language TEXT NOT NULL CHECK(language IN ('auto','pt-PT','en')),
                theme TEXT NOT NULL CHECK(theme IN ('system','light','dark')),
                resolved_language TEXT NOT NULL DEFAULT 'pt-PT' CHECK(resolved_language IN ('pt-PT','en')),
                updated_at REAL NOT NULL
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(core_user_preferences)")}
            if "resolved_language" not in columns:
                db.execute("ALTER TABLE core_user_preferences ADD COLUMN resolved_language TEXT NOT NULL DEFAULT 'pt-PT'")
        if os.name != "nt":
            self.path.chmod(0o600)

    def _identity_subject(self):
        identity = self._identity.current_identity()
        if (identity is None or getattr(identity, "authenticated", False) is not True
                or getattr(identity, "role", None) not in {"client", "superadmin"}):
            raise UserPreferencesError("identity_not_authenticated")
        subject = getattr(identity, "subject_id", None)
        if not isinstance(subject, str) or not _SUBJECT.fullmatch(subject):
            raise UserPreferencesError("identity_not_authenticated")
        return subject

    def current(self, *, accept_language=None):
        subject = self._identity_subject()
        with self._db() as db:
            row = db.execute(
                "SELECT language,theme FROM core_user_preferences WHERE subject_id=?",
                (subject,)).fetchone()
        language_pref = row["language"] if row else "auto"
        theme = row["theme"] if row else "system"
        if language_pref not in _LANGUAGES or theme not in _THEMES:
            raise UserPreferencesError("preferences_state_invalid")
        if accept_language is None and has_request_context():
            accept_language = request.headers.get("Accept-Language", "")
        language = (preferred_language(accept_language)
                    if language_pref == "auto" else language_pref)
        if language_pref == "auto" and row is not None:
            with self._db() as db:
                db.execute("UPDATE core_user_preferences SET resolved_language=? WHERE subject_id=? AND language='auto' AND resolved_language<>?",
                           (language, subject, language))
        return UserPreferencesSnapshot(language_pref, language, theme)

    def email_language_for_subject(self, subject_id, *, accept_language=None,
                                   account_language=None):
        """Resolve recipient language: explicit user choice, account, then browser fallback."""
        if not isinstance(subject_id, str) or not _SUBJECT.fullmatch(subject_id):
            return "pt"
        with self._db() as db:
            row = db.execute(
                "SELECT language FROM core_user_preferences WHERE subject_id=?",
                (subject_id,)).fetchone()
        language = row["language"] if row else "auto"
        if language == "en":
            return "en"
        if language == "pt-PT":
            return "pt"
        if account_language in {"pt", "en"}:
            return account_language
        return "en" if preferred_language(accept_language) == "en" else "pt"

    def update_current(self, *, language=None, theme=None):
        subject = self._identity_subject()
        if language is not None and (type(language) is not str or language not in _LANGUAGES):
            raise UserPreferencesError("language_invalid")
        if theme is not None and (type(theme) is not str or theme not in _THEMES):
            raise UserPreferencesError("theme_invalid")
        if language is None and theme is None:
            raise UserPreferencesError("preferences_update_empty")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            resolved_language = (language if language in {"pt-PT", "en"}
                                 else preferred_language(
                                     request.headers.get("Accept-Language", "")
                                     if has_request_context() else ""))
            db.execute("""INSERT INTO core_user_preferences(subject_id,language,theme,resolved_language,updated_at)
                VALUES(?,?,?,?,?) ON CONFLICT(subject_id) DO UPDATE SET
                language=COALESCE(?,core_user_preferences.language),
                theme=COALESCE(?,core_user_preferences.theme), updated_at=excluded.updated_at""",
                (subject, language or "auto", theme or "system", resolved_language,
                 time.time(), language, theme))
            if language in {"pt-PT", "en"}:
                db.execute("UPDATE core_user_preferences SET resolved_language=? WHERE subject_id=?",
                           (language, subject))
            db.commit()
        if self._audit is not None:
            # The host audit sink pseudonymizes actor_hash before persistence.
            self._audit.emit("core.user_preferences.updated", {
                "actor_hash": subject,
                "result": "language_and_theme" if language is not None and theme is not None
                else "language_updated" if language is not None else "theme_updated",
            })
        return self.current()
