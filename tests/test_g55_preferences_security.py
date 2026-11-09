"""G55 contract tests for identity-scoped Dashboard preferences.

The fake port and Flask host below define the expected HTTP/port boundary while
the real preferences port is developed on a separate branch. They intentionally
use in-memory state only; integration tests against the composed Core host are
recorded as pending in docs/core/G55-AEGIS-REVIEW.md.
"""
from dataclasses import dataclass
from typing import Mapping, Protocol, Sequence
import unittest

from flask import Flask, abort, jsonify, request, session

from core.contracts import Identity
from core.csrf import SessionCSRF


@dataclass(frozen=True)
class DashboardPreferencesSnapshot:
    enabled: bool
    pinned_paths: tuple[str, ...]


class DashboardPreferencesPort(Protocol):
    """Expected narrow service contract; visible tools are host-authorized."""

    def read(self, identity: Identity,
             visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot: ...

    def update(self, identity: Identity, path: str, action: str,
               visible_tools: Sequence[Mapping]) -> None: ...


class _SyntheticContextAuthority:
    """Synthetic identity, membership and delegation authority for tests."""

    def __init__(self):
        self.subject_users = {"subject-a": "user-a", "subject-b": "user-b"}
        self.memberships = {
            "user-a": {"account-a"},
            "user-b": {"account-b"},
        }
        # (owner account, access account); access account must also be a live
        # membership of the same user for the explicit one-hop grant.
        self.delegations: set[tuple[str, str]] = set()
        self.resolutions = 0

    def resolve(self, identity: Identity):
        self.resolutions += 1
        if (not isinstance(identity, Identity) or identity.authenticated is not True
                or identity.role != "client"):
            raise PermissionError("identity_not_authorized")
        user_id = self.subject_users.get(identity.subject_id)
        if user_id is None or session.get("user_id") != user_id:
            raise PermissionError("identity_not_authorized")
        owner_id = session.get("context_client_id")
        access_id = session.get("access_client_id")
        if (not owner_id or not access_id or identity.account_id != owner_id
                or access_id not in self.memberships.get(user_id, set())):
            raise PermissionError("context_not_authorized")
        if owner_id == access_id:
            if access_id not in self.memberships[user_id]:
                raise PermissionError("membership_revoked")
        elif (owner_id, access_id) not in self.delegations:
            raise PermissionError("delegation_revoked")
        return user_id, owner_id, access_id


class _FakeDashboardPreferencesPort:
    """Minimal in-memory implementation used to exercise the public contract."""

    def __init__(self, authority):
        self.authority = authority
        self._pinned: dict[tuple[str, str, str], list[str]] = {}
        self.read_calls = 0
        self.update_calls = 0

    @staticmethod
    def _visible_paths(visible_tools):
        paths = []
        for tool in visible_tools:
            path = tool.get("path") if isinstance(tool, Mapping) else None
            if isinstance(path, str) and path.startswith("/dashboard/"):
                paths.append(path)
        return tuple(dict.fromkeys(paths))

    def read(self, identity, visible_tools):
        self.read_calls += 1
        scope = self.authority.resolve(identity)
        visible = self._visible_paths(visible_tools)
        stored = self._pinned.get(scope, list(visible[:4]))
        return DashboardPreferencesSnapshot(
            enabled=True,
            pinned_paths=tuple(path for path in stored if path in visible),
        )

    def update(self, identity, path, action, visible_tools):
        self.update_calls += 1
        scope = self.authority.resolve(identity)
        if action not in {"pin", "unpin"}:
            raise ValueError("invalid_pin_action")
        visible = self._visible_paths(visible_tools)
        if path not in visible:
            raise PermissionError("tool_not_authorized")
        values = self._pinned.setdefault(scope, list(visible[:4]))
        if action == "pin" and path not in values:
            values.append(path)
        elif action == "unpin" and path in values:
            values.remove(path)


def _create_contract_host(port, *, visible_tools=None):
    """Synthetic HTTP surface matching the Core preferences route contract."""
    app = Flask(__name__)
    app.secret_key = "synthetic-g55-preferences-contract-key-32"
    csrf = SessionCSRF(session_token_key="csrf", form_token_fields=("csrf",))
    app.extensions["47flare.dashboard_preferences"] = port
    app.extensions["47flare.csrf"] = csrf
    app.config["PREFERENCES_VISIBLE_TOOLS"] = list(visible_tools or (
        {"path": "/dashboard/client/hosting"},
        {"path": "/dashboard/client/tickets"},
    ))

    def current_identity():
        subject_id = session.get("subject_id")
        role = session.get("role")
        account_id = session.get("context_client_id")
        if not subject_id or role not in {"client", "superadmin"}:
            return None
        return Identity(subject_id, account_id, role, authenticated=True)

    def authorized_tools(identity):
        # This is host-owned output, never read from request parameters.
        if identity.role == "superadmin":
            return [{"path": "/dashboard/clients"}]
        return list(app.config["PREFERENCES_VISIBLE_TOOLS"])

    @app.get("/dashboard/preferences")
    def read_preferences():
        identity = current_identity()
        if identity is None:
            abort(401)
        try:
            snapshot = port.read(identity, authorized_tools(identity))
        except PermissionError:
            abort(403)
        return jsonify({"enabled": snapshot.enabled,
                        "pinned_paths": list(snapshot.pinned_paths)})

    @app.post("/dashboard/quick-actions")
    def update_preferences():
        if not csrf.validate_current_request():
            abort(400)
        identity = current_identity()
        if identity is None:
            abort(401)
        try:
            port.update(identity, request.form.get("tool", ""),
                        request.form.get("action", ""),
                        authorized_tools(identity))
        except PermissionError:
            abort(403)
        except ValueError:
            abort(400)
        except RuntimeError:
            abort(503)
        return "", 303, {"Location": "/dashboard/"}

    return app


def _login(browser, *, subject, user_id, context_id, access_id=None,
           role="client"):
    access_id = access_id or context_id
    with browser.session_transaction() as state:
        state.update({
            "subject_id": subject,
            "role": role,
            "user_id": user_id,
            "context_client_id": context_id,
            "access_client_id": access_id,
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
        })


class G55PreferencesSecurityContractTests(unittest.TestCase):
    def setUp(self):
        self.authority = _SyntheticContextAuthority()
        self.port = _FakeDashboardPreferencesPort(self.authority)
        self.app = _create_contract_host(self.port)
        self.app.config["TESTING"] = True
        self.direct = self.app.test_client()
        self.delegated = self.app.test_client()
        _login(self.direct, subject="subject-a", user_id="user-a",
               context_id="account-a")
        _login(self.delegated, subject="subject-a", user_id="user-a",
               context_id="account-b", access_id="account-a")
        self.authority.delegations.add(("account-b", "account-a"))

    def test_direct_and_delegated_contexts_have_independent_preference_scopes(self):
        direct = self.direct.get("/dashboard/preferences")
        delegated = self.delegated.get("/dashboard/preferences")
        self.assertEqual(direct.status_code, 200)
        self.assertEqual(delegated.status_code, 200)

        direct_change = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/tickets", "action": "unpin",
        })
        delegated_change = self.delegated.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/hosting", "action": "unpin",
        })
        self.assertEqual(direct_change.status_code, 303)
        self.assertEqual(delegated_change.status_code, 303)
        direct_paths = self.direct.get("/dashboard/preferences").json["pinned_paths"]
        delegated_paths = self.delegated.get("/dashboard/preferences").json["pinned_paths"]
        self.assertEqual(direct_paths, ["/dashboard/client/hosting"])
        self.assertEqual(delegated_paths, ["/dashboard/client/tickets"])

    def test_identity_and_scope_are_bound_to_the_authenticated_session(self):
        unknown = self.app.test_client()
        _login(unknown, subject="unknown-subject", user_id="user-a",
               context_id="account-a")
        self.assertEqual(unknown.get("/dashboard/preferences").status_code, 403)

        cross_scope = self.app.test_client()
        # subject-a is not a member of account-b; the identity/account selector
        # pair cannot manufacture a valid direct context.
        _login(cross_scope, subject="subject-a", user_id="user-a",
               context_id="account-b")
        self.assertEqual(cross_scope.get("/dashboard/preferences").status_code, 403)

        forged_scope = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "context_client_id": "account-b", "access_client_id": "account-b",
            "tool": "/dashboard/client/hosting", "action": "unpin",
        })
        self.assertEqual(forged_scope.status_code, 303)
        with self.direct.session_transaction() as state:
            self.assertEqual(state["context_client_id"], "account-a")
            self.assertEqual(state["access_client_id"], "account-a")
        self.assertEqual(self.direct.get("/dashboard/preferences").json["pinned_paths"],
                         ["/dashboard/client/tickets"])
        # The submitted scope fields are ignored; only the signed session scope
        # receives this update.
        _login(cross_scope, subject="subject-b", user_id="user-b",
               context_id="account-b")
        self.assertEqual(cross_scope.get("/dashboard/preferences").json["pinned_paths"],
                         ["/dashboard/client/hosting",
                          "/dashboard/client/tickets"])

    def test_membership_and_delegation_revocation_are_rechecked_per_operation(self):
        direct_before = self.direct.get("/dashboard/preferences")
        self.assertEqual(direct_before.status_code, 200)
        calls_before = self.authority.resolutions
        self.authority.memberships["user-a"].remove("account-a")
        denied_read = self.direct.get("/dashboard/preferences")
        self.assertEqual(denied_read.status_code, 403)
        denied_update = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/tickets", "action": "pin",
        })
        self.assertEqual(denied_update.status_code, 403)
        self.assertGreaterEqual(self.authority.resolutions, calls_before + 2)

        # Restore only the direct membership; the delegated scope remains
        # independently revocable and is denied after a fresh request.
        self.authority.memberships["user-a"].add("account-a")
        self.assertEqual(self.delegated.get("/dashboard/preferences").status_code, 200)
        delegated_calls = self.authority.resolutions
        self.authority.delegations.remove(("account-b", "account-a"))
        self.assertEqual(self.delegated.get("/dashboard/preferences").status_code, 403)
        denied_delegated_update = self.delegated.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/tickets", "action": "pin",
        })
        self.assertEqual(denied_delegated_update.status_code, 403)
        self.assertGreaterEqual(self.authority.resolutions, delegated_calls + 2)

    def test_current_visibility_is_rechecked_and_unknown_paths_are_rejected(self):
        accepted = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/hosting", "action": "pin",
        })
        self.assertEqual(accepted.status_code, 303)
        self.app.config["PREFERENCES_VISIBLE_TOOLS"] = [
            {"path": "/dashboard/client/tickets"}]
        revoked_path = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/hosting", "action": "unpin",
        })
        self.assertEqual(revoked_path.status_code, 403)
        self.app.config["PREFERENCES_VISIBLE_TOOLS"] = [
            {"path": "/dashboard/client/hosting"},
            {"path": "/dashboard/client/tickets"},
        ]
        self.assertIn("/dashboard/client/hosting",
                      self.direct.get("/dashboard/preferences").json["pinned_paths"])
        admin_path = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/clients", "action": "pin",
        })
        self.assertEqual(admin_path.status_code, 403)
        invalid_action = self.direct.post("/dashboard/quick-actions", data={
            "csrf": "g55-synthetic-csrf-token-0123456789abcdef",
            "tool": "/dashboard/client/tickets", "action": "delete",
        })
        self.assertEqual(invalid_action.status_code, 400)

    def test_csrf_failure_preserves_host_400_and_never_calls_port(self):
        calls_before = self.port.update_calls
        for token in (None, "wrong-g55-synthetic-csrf-token-0123456789"):
            data = {"tool": "/dashboard/client/tickets", "action": "pin"}
            if token is not None:
                data["csrf"] = token
            response = self.direct.post("/dashboard/quick-actions", data=data)
            self.assertEqual(response.status_code, 400)
        self.assertEqual(self.port.update_calls, calls_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
