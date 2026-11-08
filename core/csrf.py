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

    def token(self):
        value = session.get(SESSION_TOKEN_KEY)
        if not isinstance(value, str) or len(value) < 32:
            value = secrets.token_urlsafe(32)
            session[SESSION_TOKEN_KEY] = value
        return value

    def rotate(self):
        """Rotate after login, logout, privilege change, or session renewal."""
        value = secrets.token_urlsafe(32)
        session[SESSION_TOKEN_KEY] = value
        return value

    def validate_current_request(self):
        expected = session.get(SESSION_TOKEN_KEY)
        supplied = request.headers.get(HEADER_TOKEN_NAME)
        if not supplied:
            supplied = request.form.get(FORM_TOKEN_FIELD)
        return (isinstance(expected, str) and len(expected) >= 32
                and isinstance(supplied, str) and len(supplied) >= 32
                and compare_digest(expected, supplied))
