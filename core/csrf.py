"""Central synchronizer-token CSRF protection for Core-mounted plugin routes."""
import secrets
from hmac import compare_digest

from flask import request, session


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SESSION_TOKEN_KEY = "_core_csrf_token"
FORM_TOKEN_FIELD = "csrf_token"
HEADER_TOKEN_NAME = "X-CSRF-Token"


class SessionCSRF:
    """Session-bound CSRF token provider; no route-level opt-out is supported."""

    def __init__(self, *, session_token_key=SESSION_TOKEN_KEY,
                 form_token_fields=(FORM_TOKEN_FIELD,), header_token_name=HEADER_TOKEN_NAME,
                 session_token_aliases=()):
        if (not isinstance(session_token_key, str) or not session_token_key
                or not isinstance(form_token_fields, tuple) or not form_token_fields
                or any(not isinstance(name, str) or not name for name in form_token_fields)
                or not isinstance(header_token_name, str) or not header_token_name
                or not isinstance(session_token_aliases, tuple)
                or any(not isinstance(name, str) or not name
                       or name == session_token_key for name in session_token_aliases)
                or len(set(session_token_aliases)) != len(session_token_aliases)):
            raise ValueError("invalid CSRF host configuration")
        self.session_token_key = session_token_key
        self.form_token_fields = form_token_fields
        self.header_token_name = header_token_name
        self.session_token_aliases = session_token_aliases

    def _store_token(self, value):
        session[self.session_token_key] = value
        for alias in self.session_token_aliases:
            session[alias] = value

    def token(self):
        value = session.get(self.session_token_key)
        if not isinstance(value, str) or len(value) < 32:
            value = secrets.token_urlsafe(32)
        self._store_token(value)
        return value

    def rotate(self):
        """Rotate after login, logout, privilege change, or session renewal."""
        value = secrets.token_urlsafe(32)
        self._store_token(value)
        return value

    def validate_current_request(self):
        expected = session.get(self.session_token_key)
        supplied = request.headers.get(self.header_token_name)
        if not supplied:
            supplied = next((request.form.get(field) for field in self.form_token_fields
                             if request.form.get(field)), None)
        return (isinstance(expected, str) and len(expected) >= 32
                and isinstance(supplied, str) and len(supplied) >= 32
                and compare_digest(expected, supplied))
