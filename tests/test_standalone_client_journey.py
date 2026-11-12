import sqlite3
import tempfile
import unittest
from pathlib import Path
import os
from types import SimpleNamespace

from core.administration import AdministrationStore
from core.contracts import AuthorizationRequest, ClientContext, ResourceContext
from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance


class FakeTransactionalMailer:
    configured = True

    def __init__(self, states=("sent",)):
        self.states = list(states)
        self.calls = []

    def send_activation_invite(self, **values):
        from core.transactional_mail import MailSubmission
        self.calls.append(values)
        state = self.states.pop(0) if self.states else "sent"
        return MailSubmission(state, "smtp_result_uncertain" if state == "uncertain" else None)


class StandaloneClientJourneyTests(unittest.TestCase):
    def setUp(self):
        # Respect the controlled temp root established by the isolated runner.
        # An explicit override remains useful for a separately managed lab.
        temp_root = os.environ.get("CORE_CLIENT_TEST_TMP")
        self.temp = tempfile.TemporaryDirectory(
            prefix="core-client-", dir=Path(temp_root) if temp_root else None)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "instance"
        initialize_standalone_instance(self.root)
        self.path = self.root / "standalone.sqlite3"
        self.key = b"synthetic-client-journey-rate-limit-key"
        self.auth = LocalAuthStore(self.path, rate_limit_key=self.key)
        self.auth.bootstrap_admin("owner@example.test", "Synthetic-Superadmin-Passphrase-2030!")
        self.app = create_standalone_app(self.root)
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        self.admin = self.app.test_client()
        self.client = self.app.test_client()
        self.store = AdministrationStore(self.path)
        self.login_admin()

    def csrf(self, browser, path):
        browser.get(path)
        with browser.session_transaction() as sess:
            return sess["csrf"]

    def login_admin(self):
        token = self.csrf(self.admin, "/dashboard/login")
        response = self.admin.post("/dashboard/login", data={
            "username": "owner@example.test", "password": "Synthetic-Superadmin-Passphrase-2030!",
            "csrf": token})
        self.assertEqual(response.status_code, 303)

    def test_permission_editor_uses_registered_plugin_capabilities_and_rejects_unknown(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.permissions.update({"ticker:reply", "example:domains.manage",
                                    "core:authenticated", "admin:core"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic member", "email": "member@example.test"})
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Synthetic account"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, "owner@example.test")
        self.assertTrue(self.store.activate_client(token,
            "Synthetic-Member-Passphrase-2030!"))

        page = self.admin.get("/dashboard/admin/core/permissions")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"ticker:reply", page.data)
        self.assertIn(b"example:domains.manage", page.data)
        self.assertIn(b"servers:view", page.data)
        self.assertNotIn(b"core:authenticated", page.data)
        self.assertNotIn(b"admin:core", page.data)

        csrf = self.csrf(self.admin, "/dashboard/admin/core/permissions")
        rejected = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "user_id": user,
            "account_id": account, "capability": "unknown:manage"})
        self.assertEqual(rejected.status_code, 303)
        self.assertIn("error=capability_invalid", rejected.location)
        self.assertEqual(self.store.snapshot()["grants"], [])

        granted = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "user_id": user,
            "account_id": account, "capability": "ticker:reply"})
        self.assertEqual(granted.status_code, 303)
        self.assertTrue(self.store.has_permission(user, account, "ticker:reply"))

        revoked = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_revoke", "user_id": user,
            "account_id": account, "capability": "ticker:reply"})
        self.assertEqual(revoked.status_code, 303)
        self.assertFalse(self.store.has_permission(user, account, "ticker:reply"))

    def test_superadmin_account_rights_editor_is_csrf_protected_and_audited(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.permissions.add("example:view")
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Account rights target"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Account rights user", "email": "account-rights@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, "owner@example.test")
        password = "Synthetic-Account-Rights-Passphrase-2030!"
        self.assertTrue(self.store.activate_client(token, password))
        self.store.grant_permission("owner@example.test", user, account, "example:view")
        package = self.store.create_package("owner@example.test", "No account rights", "", [])
        self.store.assign_package("owner@example.test", account, package)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))

        page = self.admin.get("/dashboard/admin/core/permissions")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Direitos e exce\xc3\xa7\xc3\xb5es da conta", page.data)
        csrf = self.csrf(self.admin, "/dashboard/admin/core/permissions")
        missing_csrf = self.admin.post("/dashboard/admin/core", data={
            "action": "account_permission_override", "account_id": account,
            "capability": "example:view", "resource_type": "*",
            "effect": "allow", "reason": "test"})
        self.assertEqual(missing_csrf.status_code, 400)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))

        saved = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "account_permission_override",
            "account_id": account, "capability": "example:view",
            "resource_type": "*", "effect": "allow", "reason": "Approved synthetic exception"})
        self.assertEqual(saved.status_code, 303)
        self.assertIn("success=account_permission_updated", saved.location)
        self.assertTrue(self.store.has_permission(user, account, "example:view"))

        denied = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "account_permission_override",
            "account_id": account, "capability": "example:view",
            "resource_type": "*", "effect": "deny", "reason": "Synthetic deny"})
        self.assertEqual(denied.status_code, 303)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))

        cleared = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "account_permission_override_clear",
            "account_id": account, "capability": "example:view", "resource_type": "*"})
        self.assertEqual(cleared.status_code, 303)
        self.assertIn("success=account_permission_cleared", cleared.location)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))
        self.assertTrue(any(row["event"] == "permission.override_cleared"
                            for row in self.store.snapshot()["audit"]))
        client_login = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "account-rights@example.test", "password": password})
        self.assertEqual(client_login.status_code, 303)
        denied_client = self.client.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.client, "/dashboard/client/"),
            "action": "account_permission_override", "account_id": account,
            "capability": "example:view", "resource_type": "*",
            "effect": "allow", "reason": "must not pass"})
        self.assertEqual(denied_client.status_code, 403)

    def test_permission_editor_scopes_server_grants_to_verified_owner(self):
        account_a = self.store.mutate("owner@example.test", "account_create", {
            "name": "Scoped account"})
        account_b = self.store.mutate("owner@example.test", "account_create", {
            "name": "Foreign account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Scoped user", "email": "scoped-user@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account_a, "role": "manager"})
        activation = self.store.issue_activation(user, "owner@example.test")
        password = ("Synthetic-Scoped-Client-" + "Passphrase-2030!")
        self.assertTrue(self.store.activate_client(activation, password))
        server_a = self.store.mutate("owner@example.test", "server_create", {
            "account_id": account_a, "name": "Owned server"})
        server_b = self.store.mutate("owner@example.test", "server_create", {
            "account_id": account_b, "name": "Foreign server"})
        page = self.admin.get("/dashboard/admin/core/permissions")
        self.assertEqual(page.status_code, 200)
        self.assertIn(server_a.encode(), page.data)
        self.assertIn(server_b.encode(), page.data)
        csrf = self.csrf(self.admin, "/dashboard/admin/core/permissions")

        accepted = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "user_id": user,
            "account_id": account_a, "capability": "servers:view",
            "resource_id": server_a})
        self.assertEqual(accepted.status_code, 303)
        self.assertTrue(self.store.has_permission(user, account_a, "servers:view", server_a))

        rejected = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "user_id": user,
            "account_id": account_a, "capability": "servers:view",
            "resource_id": server_b})
        self.assertIn("error=resource_not_owned", rejected.location)
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_b))

        login = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "scoped-user@example.test", "password": password})
        self.assertEqual(login.status_code, 303)
        dashboard = self.client.get("/dashboard/client/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"/dashboard/client/resources", dashboard.data)
        resources = self.client.get("/dashboard/client/resources")
        self.assertEqual(resources.status_code, 200)
        self.assertIn(b"Owned server", resources.data)
        self.assertNotIn(b"Foreign server", resources.data)
        self.assertEqual(self.client.get(
            "/dashboard/client/resources/" + server_a).status_code, 200)
        self.assertEqual(self.client.get(
            "/dashboard/client/resources/" + server_b).status_code, 403)

        # The Core authorization port must independently re-resolve resource
        # ownership; callers cannot bypass the route guard with forged context.
        with self.client:
            self.client.get("/dashboard/client/")  # retain authenticated request context
            services = self.app.extensions["47flare.plugin_manager"].services
            identity = services.identity.current_identity()
            self.assertEqual(identity.account_id, account_a)
            resolved = services.resource_context(server_a, "servers")
            self.assertEqual(resolved, ResourceContext("servers", server_a, account_a, True))
            self.assertTrue(services.authorization.authorize(AuthorizationRequest(
                identity, "servers:view", client=services.client_context(),
                resource_id=server_a, resource_context=resolved)).allowed)
            forged = ResourceContext("servers", server_a, account_b, True)
            self.assertFalse(services.authorization.authorize(AuthorizationRequest(
                identity, "servers:view", client=services.client_context(),
                resource_id=server_a, resource_context=forged)).allowed)
            self.assertFalse(services.authorization.authorize(AuthorizationRequest(
                identity, "servers:view", client=services.client_context(),
                resource_id=server_b, resource_context=resolved)).allowed)
            self.assertFalse(services.authorization.authorize(AuthorizationRequest(
                identity, "servers:view", client=ClientContext(account_b, account_a),
                resource_id=server_a,
                resource_context=resolved)).allowed)
        revoked = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_revoke", "user_id": user,
            "account_id": account_a, "capability": "servers:view",
            "resource_id": server_a})
        self.assertEqual(revoked.status_code, 303)
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.assertEqual(self.client.get(
            "/dashboard/client/resources/" + server_a).status_code, 403)

    def test_account_manager_delegation_is_scoped_csrf_protected_and_revocable(self):
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Delegation account"})
        manager = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Account manager", "email": "manager-delegation@example.test"})
        member = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Account member", "email": "member-delegation@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "account_id": account, "user_id": manager, "role": "manager"})
        self.store.mutate("owner@example.test", "membership_add", {
            "account_id": account, "user_id": member, "role": "member"})
        manager_token = self.store.issue_activation(manager, "owner@example.test")
        member_token = self.store.issue_activation(member, "owner@example.test")
        manager_password = "Synthetic-Manager-Delegation-Passphrase-2030!"
        member_password = "Synthetic-Member-Delegation-Passphrase-2030!"
        self.assertTrue(self.store.activate_client(manager_token, manager_password))
        self.assertTrue(self.store.activate_client(member_token, member_password))
        self.store.grant_permission("owner@example.test", manager, account, "demo:read")

        login = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "manager-delegation@example.test", "password": manager_password})
        self.assertEqual(login.status_code, 303)
        dashboard = self.client.get("/dashboard/client/")
        self.assertIn(b"/dashboard/client/permissions", dashboard.data)
        page = self.client.get("/dashboard/client/permissions")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"member-delegation@example.test", page.data)
        self.assertNotIn(b"foreign@example.test", page.data)
        self.assertEqual(self.client.post("/dashboard/client/permissions", data={
            "action": "delegate", "user_id": member,
            "capability": "demo:read"}).status_code, 400)

        csrf = self.csrf(self.client, "/dashboard/client/permissions")
        delegated = self.client.post("/dashboard/client/permissions", data={
            "csrf": csrf, "action": "delegate", "user_id": member,
            "capability": "demo:read"})
        self.assertEqual(delegated.status_code, 303)
        self.assertTrue(self.store.has_permission(member, account, "demo:read"))
        revoked = self.client.post("/dashboard/client/permissions", data={
            "csrf": csrf, "action": "revoke", "user_id": member,
            "capability": "demo:read"})
        self.assertEqual(revoked.status_code, 303)
        self.assertFalse(self.store.has_permission(member, account, "demo:read"))

        logout_csrf = self.csrf(self.client, "/dashboard/client/")
        self.assertEqual(self.client.post("/dashboard/logout", data={
            "csrf": logout_csrf}).status_code, 303)
        login_member = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "member-delegation@example.test", "password": member_password})
        self.assertEqual(login_member.status_code, 303)
        self.assertEqual(self.client.get("/dashboard/client/permissions").status_code, 403)

    def test_package_administration_is_dynamic_audited_and_keeps_assigned_version(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.permissions.add("ticker:reply")
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Package account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Package member", "email": "package-member@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        activation = self.store.issue_activation(user, "owner@example.test")
        self.assertTrue(self.store.activate_client(activation,
            "Synthetic-Package-Member-Passphrase-2030!"))
        csrf = self.csrf(self.admin, "/dashboard/admin/core/packages")
        page = self.admin.get("/dashboard/admin/core/packages")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"ticker:reply", page.data)
        self.assertIn(b"account packages and rights", page.data.lower())

        denied = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_create", "name": "Rejected package",
            "capability": ["unknown:access"]})
        self.assertIn("error=capability_invalid", denied.location)
        self.assertEqual(self.store.snapshot()["packages"], [])

        created = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_create", "name": "Support plan",
            "description": "Synthetic rights", "capability": ["ticker:reply"]})
        self.assertIn("success=package_created", created.location)
        package = self.store.snapshot()["packages"][0]
        assignment_response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_assign", "account_id": account,
            "package_id": package["id"]})
        self.assertIn("success=package_assigned", assignment_response.location)
        grant_response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "user_id": user,
            "account_id": account, "capability": "ticker:reply"})
        self.assertEqual(grant_response.status_code, 303)
        before_suspend = self.admin.get("/dashboard/admin/core/packages").data
        effective_before = before_suspend.split(b'id="effective-access"', 1)[1].split(
            b'id="audit"', 1)[0]
        self.assertIn(b"ticker:reply", effective_before)

        version_response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_version", "package_id": package["id"],
            "capability": []})
        self.assertIn("success=package_version_created", version_response.location)
        assignment = self.store.snapshot()["account_packages"][0]
        self.assertEqual(assignment["package_version"], 1)

        status_response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_assignment_status",
            "assignment_id": assignment["id"], "status": "suspended"})
        self.assertIn("success=package_assignment_updated", status_response.location)
        final = self.store.snapshot()
        self.assertEqual(final["account_packages"][0]["status"], "suspended")
        self.assertFalse(self.store.has_permission(user, account, "ticker:reply"))
        after_suspend = self.admin.get("/dashboard/admin/core/packages").data
        effective_after = after_suspend.split(b'id="effective-access"', 1)[1].split(
            b'id="audit"', 1)[0]
        self.assertNotIn(b"ticker:reply", effective_after)
        events = [row["event"] for row in final["audit"]]
        self.assertIn("package.created", events)
        self.assertIn("package.assigned", events)
        self.assertIn("package.assignment_suspended", events)

    def test_package_form_persists_only_resolvable_typed_entitlements(self):
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Typed package account"})
        csrf = self.csrf(self.admin, "/dashboard/admin/core/packages")
        page = self.admin.get("/dashboard/admin/core/packages")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"servers:view", page.data)

        created = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_create", "name": "Typed package",
            "entitlement": ["servers:view|servers"]})
        self.assertIn("success=package_created", created.location)
        package = self.store.snapshot()["packages"][0]
        self.assertEqual([(row["capability"], row["resource_type"])
                          for row in self.store.snapshot()["package_entitlements"]],
                         [("servers:view", "servers")])
        rejected = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "package_version", "package_id": package["id"],
            "entitlement": ["servers:view|not-resolvable"]})
        self.assertIn("error=resource_scope_unavailable", rejected.location)
        self.assertEqual(len(self.store.snapshot()["package_entitlements"]), 1)

    def test_service_association_uses_active_manifest_and_never_provisions(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        plugin_id = "synthetic-service-plugin"
        manager.sources[plugin_id] = SimpleNamespace(
            manifest=SimpleNamespace(services=("mailbox",)))
        manager.states[plugin_id] = "enabled"
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Service account"})
        page = self.admin.get("/dashboard/admin/core/services")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"synthetic-service-plugin", page.data)
        self.assertIn(b"mailbox", page.data)
        self.assertIn(b"does not contact plugins", page.data.lower())
        csrf = self.csrf(self.admin, "/dashboard/admin/core/services")

        rejected = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "service_register", "account_id": account,
            "name": "Invalid service", "service_key": "unknown|mailbox"})
        self.assertIn("error=service_not_declared", rejected.location)
        self.assertEqual(self.store.snapshot()["account_services"], [])

        created = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "service_register", "account_id": account,
            "name": "Support mailbox association",
            "service_key": plugin_id + "|mailbox"})
        self.assertIn("success=service_registered", created.location)
        row = self.store.snapshot()["account_services"][0]
        self.assertEqual(row["status"], "unprovisioned")
        self.assertEqual(row["plugin_id"], plugin_id)
        self.assertEqual(row["service_type"], "mailbox")
        self.assertEqual(row["reference"], "")

        suspended = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "service_status", "service_id": row["id"],
            "status": "suspended"})
        self.assertIn("success=service_status_updated", suspended.location)
        ended = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "service_status", "service_id": row["id"],
            "status": "ended"})
        self.assertIn("success=service_status_updated", ended.location)
        cannot_reactivate = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "service_status", "service_id": row["id"],
            "status": "suspended"})
        self.assertIn("error=service_state_invalid", cannot_reactivate.location)
        self.assertEqual(self.store.snapshot()["account_services"][0]["status"], "ended")
        self.assertEqual(self.client.get("/dashboard/admin/core/services").status_code, 401)

    def test_superadmin_recovers_orphan_reuses_email_and_revokes_invite(self):
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "recover@example.test"})
        self.store.mutate("owner@example.test", "user_disable", {"id": user})
        users_page = self.admin.get("/dashboard/admin/core/users")
        self.assertEqual(users_page.status_code, 200)
        self.assertIn(b'name="action" value="user_recover_pending"', users_page.data)
        accounts_page = self.admin.get("/dashboard/admin/core/accounts")
        self.assertEqual(accounts_page.status_code, 200)
        self.assertIn(b'name="action" value="membership_add_by_email"', accounts_page.data)
        self.assertIn(b'Association does not grant permissions.', accounts_page.data)

        denied = self.admin.post("/dashboard/admin/core", data={
            "action": "user_recover_pending", "id": user})
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(self.store.snapshot()["users"][0]["status"], "disabled")

        recovered = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/users"),
            "action": "user_recover_pending", "id": user})
        self.assertEqual(recovered.status_code, 303)
        self.assertIn("success=user_recovered_pending", recovered.location)
        self.assertEqual(self.store.snapshot()["users"][0]["status"], "pending")
        db = sqlite3.connect(self.path)
        try:
            token_count = db.execute(
                "SELECT COUNT(*) FROM core_activation_tokens WHERE user_id=?", (user,)
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(token_count, 0)
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Synthetic account"})
        associated = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/accounts"),
            "action": "membership_add_by_email", "email": "RECOVER@example.test",
            "account_id": account, "role": "member"})
        self.assertEqual(associated.status_code, 303)
        self.assertIn("success=membership_added", associated.location)
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(snapshot["users"][0]["id"], user)
        self.assertEqual(len(snapshot["memberships"]), 1)
        self.assertEqual(snapshot["grants"], [])

        mailer = FakeTransactionalMailer()
        self.app.extensions["47flare.core_transactional_mailer"] = mailer
        sent = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/users"),
            "action": "user_activation_send", "user_id": user})
        self.assertEqual(sent.status_code, 303)
        self.assertEqual(len(mailer.calls), 1)
        users_page = self.admin.get("/dashboard/admin/core/users")
        self.assertIn(b'name="action" value="user_activation_revoke"', users_page.data)
        revoked = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/users"),
            "action": "user_activation_revoke", "user_id": user})
        self.assertEqual(revoked.status_code, 303)
        self.assertIn("success=activation_revoked", revoked.location)
        self.assertFalse(self.store.activate_client(
            mailer.calls[0]["token"], "Synthetic-Client-Passphrase-2030!"))
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["users"][0]["status"], "pending")
        self.assertEqual(snapshot["activation_delivery_by_user"][user]["error_code"],
                         "activation_revoked")
        self.assertFalse(snapshot["activation_delivery_by_user"][user]["can_revoke"])

    def test_superadmin_management_is_private_reauthenticated_and_self_revocation_is_rejected(self):
        self.assertIn(self.client.get("/dashboard/admin/core/superadmins").status_code,
                      (401, 403))
        self.login_admin()
        page = self.admin.get("/dashboard/admin/core/superadmins")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Gest\xc3\xa3o de Superadmins", page.data)
        self.assertIn("Último Superadmin — indisponível".encode(), page.data)
        self.assertNotIn(b'name="action" value="superadmin_revoke"', page.data)
        self.assertIn(b'data-theme-toggle', page.data)
        self.assertIn(b'data-open-account', page.data)
        self.assertIn(b'data-lang-choice="en"', page.data)
        self.assertIn(b'autocomplete="current-password"', page.data)
        self.assertIn(b'name="user_id" maxlength="64" required autocomplete="off" data-autofill-guard readonly', page.data)
        self.assertIn(b'autocomplete="current-password" data-autofill-guard readonly', page.data)
        self.assertIn(b'/dashboard/superadmin-autofill-guard.js?v=2', page.data)
        guard = self.admin.get('/dashboard/superadmin-autofill-guard.js')
        self.assertEqual(guard.status_code, 200)
        self.assertIn(b"field.addEventListener('focus'", guard.data)
        guard.close()
        brand = self.admin.get("/dashboard/brand.svg")
        self.assertEqual(brand.status_code, 200)
        brand.close()
        launcher = self.admin.get("/dashboard/")
        self.assertEqual(launcher.status_code, 200)
        self.assertEqual(launcher.data.count(b'<nav class="dock"'), 1)
        self.assertIn(b'data-theme-toggle', launcher.data)
        english = self.admin.get("/dashboard/admin/core/superadmins",
                                 headers={"Accept-Language": "en"})
        self.assertEqual(english.status_code, 200)
        self.assertIn(b"Superadmin management", english.data)
        activation = self.client.get("/dashboard/admin/activate",
                                     headers={"Accept-Language": "en"})
        self.assertEqual(activation.status_code, 200)
        self.assertIn(b"Activate Superadmin account", activation.data)
        token = self.csrf(self.admin, "/dashboard/admin/core/superadmins")
        result = self.admin.post("/dashboard/admin/core", data={
            "csrf_token": token, "action": "superadmin_revoke",
            "user_id": self.auth._find_admin("owner@example.test")["admin_id"],
            "current_password": "Synthetic-Superadmin-Passphrase-2030!"})
        self.assertEqual(result.status_code, 303)
        self.assertIn("self_revocation_forbidden", result.headers["Location"])
        self.assertEqual(self.admin.get("/dashboard/admin/core/superadmins").status_code, 200)

    def test_activation_login_account_scope_grants_and_live_revocation(self):
        account_a = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic A"})
        account_b = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic B"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "client@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account_a, "role": "manager"})
        server_a = self.store.mutate("owner@example.test", "server_create", {
            "account_id": account_a, "name": "Allowed server"})
        server_b = self.store.mutate("owner@example.test", "server_create", {
            "account_id": account_b, "name": "Foreign server"})

        raw_token = self.app.extensions["47flare.client_access"].issue_activation(user, "owner@example.test")
        db = sqlite3.connect(self.path)
        try:
            saved_hash, consumed = db.execute(
                "SELECT token_hash,consumed_at FROM core_activation_tokens WHERE user_id=?", (user,)
            ).fetchone()
        finally:
            db.close()
        import hashlib
        self.assertEqual(saved_hash, hashlib.sha256(raw_token.encode("ascii")).hexdigest())
        self.assertIsNone(consumed)
        password = ("Synthetic-Client-" + "Passphrase-2030!")
        activated = self.client.post("/dashboard/activate", data={
            "csrf": self.csrf(self.client, "/dashboard/activate"),
            "token": raw_token, "password": password, "password_confirm": password})
        self.assertEqual(activated.status_code, 303)
        self.assertEqual(self.client.post("/dashboard/activate", data={
            "csrf": self.csrf(self.client, "/dashboard/activate"),
            "token": raw_token, "password": password, "password_confirm": password}).status_code, 400)

        login = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "client@example.test", "password": password})
        self.assertEqual(login.status_code, 303)
        self.assertIn("Secure", login.headers.get("Set-Cookie", ""))
        self.assertEqual(login.location, "/dashboard/client/")
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["standalone_client_id"], user)
            self.assertEqual(sess["standalone_client_account_id"], account_a)
            self.assertNotIn("standalone_admin_id", sess)

        self.store.mutate("owner@example.test", "permission_grant", {
            "user_id": user, "account_id": account_a, "capability": "servers:view"})
        page = self.client.get("/dashboard/client/")
        self.assertEqual(page.status_code, 200)
        resources = self.client.get("/dashboard/client/resources")
        self.assertEqual(resources.status_code, 200)
        self.assertIn(b"Allowed server", resources.data)
        self.assertNotIn(b"Foreign server", resources.data)
        self.assertEqual(self.client.get("/dashboard/client/resources/" + server_b).status_code, 403)

        self.store.mutate("owner@example.test", "permission_revoke", {
            "user_id": user, "account_id": account_a, "capability": "servers:view"})
        self.assertEqual(self.client.get("/dashboard/client/resources").status_code, 403)
        self.assertEqual(self.client.get("/dashboard/client/resources/" + server_a).status_code, 403)

        remaining_manager = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Remaining manager", "email": "remaining-manager@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": remaining_manager, "account_id": account_a, "role": "manager"})
        manager_token = self.store.issue_activation(remaining_manager, "owner@example.test")
        self.assertTrue(self.store.activate_client(
            manager_token, "Synthetic-Remaining-Manager-Passphrase-2030!"))
        self.store.mutate("owner@example.test", "membership_remove", {
            "user_id": user, "account_id": account_a})
        self.assertEqual(self.client.get("/dashboard/client/resources").status_code, 403)

    def test_account_selector_rejects_unassociated_account_and_login_is_throttled(self):
        account = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic account"})
        other = self.store.mutate("owner@example.test", "account_create", {"name": "Other account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "client@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        token = self.app.extensions["47flare.client_access"].issue_activation(user, "owner@example.test")
        password = ("Synthetic-Client-" + "Passphrase-2030!")
        self.assertTrue(self.store.activate_client(token, password))
        self.assertFalse(self.store.activate_client(token, password))
        for _ in range(5):
            self.assertIsNone(self.store.authenticate_client(
                "client@example.test", "Wrong-Synthetic-Passphrase", auth_store=self.auth,
                remote_addr="127.0.0.1"))
        self.assertIsNone(self.store.authenticate_client(
            "client@example.test", password, auth_store=self.auth, remote_addr="127.0.0.1"))
        self.assertIsNone(self.store.select_client_account(user, other))

    def test_multi_account_selection_and_disabled_user_invalidate_session(self):
        account_a = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic A"})
        account_b = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic B"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "client@example.test"})
        for account in (account_a, account_b):
            self.store.mutate("owner@example.test", "membership_add", {
                "user_id": user, "account_id": account, "role": "manager"})
        token = self.app.extensions["47flare.client_access"].issue_activation(user, "owner@example.test")
        password = ("Synthetic-Client-" + "Passphrase-2030!")
        self.assertTrue(self.store.activate_client(token, password))
        login = self.client.post("/dashboard/client/login", data={
            "csrf": self.csrf(self.client, "/dashboard/client/login"),
            "email": "client@example.test", "password": password})
        self.assertEqual(login.location, "/dashboard/select-account")
        selector = self.client.get(login.location)
        self.assertEqual(selector.status_code, 200)
        self.assertIn(b"Synthetic A", selector.data)
        self.assertIn(b"Synthetic B", selector.data)
        token_csrf = self.csrf(self.client, "/dashboard/select-account")
        rejected = self.client.post("/dashboard/select-account", data={
            "csrf": token_csrf, "context_client_id": "third-party",
            "access_client_id": "third-party"})
        self.assertEqual(rejected.status_code, 403)
        selected = self.client.post("/dashboard/select-account", data={
            "csrf": token_csrf, "context_client_id": account_b,
            "access_client_id": account_b})
        self.assertEqual(selected.status_code, 303)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["standalone_client_account_id"], account_b)
        remaining_manager = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Remaining multi-account manager",
            "email": "remaining-multi-manager@example.test"})
        for account in (account_a, account_b):
            self.store.mutate("owner@example.test", "membership_add", {
                "user_id": remaining_manager, "account_id": account, "role": "manager"})
        manager_token = self.store.issue_activation(remaining_manager, "owner@example.test")
        self.assertTrue(self.store.activate_client(
            manager_token, "Synthetic-Multi-Manager-Passphrase-2030!"))
        self.store.mutate("owner@example.test", "user_disable", {"id": user})
        self.assertEqual(self.client.get("/dashboard/client/").status_code, 302)

    def test_admin_sends_one_activation_email_and_repeated_submit_does_not_duplicate(self):
        account = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "client@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        mailer = FakeTransactionalMailer()
        self.app.extensions["47flare.core_transactional_mailer"] = mailer
        csrf = self.csrf(self.admin, "/dashboard/admin/core/users")
        issued = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_send", "user_id": user},
            headers={"Accept-Language": "en"})
        self.assertEqual(issued.status_code, 303)
        self.assertEqual(issued.headers["Location"], "/dashboard/admin/core/users?success=activation_sent")
        self.assertEqual(issued.headers.get("Cache-Control"), "no-store")
        self.assertEqual(issued.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(len(mailer.calls), 1)
        self.assertEqual(mailer.calls[0]["locale"], "en")
        token = mailer.calls[0]["token"]
        self.assertNotIn(token.encode(), issued.data)
        db = sqlite3.connect(self.path)
        try:
            stored = db.execute("SELECT token_hash,consumed_at FROM core_activation_tokens WHERE user_id=?",
                                (user,)).fetchone()
            delivery = db.execute("SELECT status,error_code FROM core_activation_deliveries WHERE user_id=?",
                                  (user,)).fetchone()
        finally:
            db.close()
        import hashlib
        self.assertEqual(stored, (hashlib.sha256(token.encode()).hexdigest(), None))
        self.assertEqual(delivery, ("sent", None))
        repeated = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_send", "user_id": user})
        self.assertEqual(repeated.status_code, 303)
        self.assertEqual(repeated.headers["Location"],
                         "/dashboard/admin/core/users?success=activation_already_sent")
        self.assertEqual(len(mailer.calls), 1)
        activation_page = self.client.get("/dashboard/activate")
        self.assertEqual(activation_page.status_code, 200)
        self.assertNotIn(token.encode(), activation_page.data)
        self.assertIn(b"/dashboard/client-activation.js", activation_page.data)
        activation_script = self.client.get("/dashboard/client-activation.js")
        self.assertEqual(activation_script.status_code, 200)
        self.assertIn(b"location.hash.slice(1)", activation_script.data)

    def test_failed_delivery_requires_explicit_resend_and_rotates_token(self):
        account = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "resend@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        mailer = FakeTransactionalMailer(states=("failed", "sent"))
        self.app.extensions["47flare.core_transactional_mailer"] = mailer
        csrf = self.csrf(self.admin, "/dashboard/admin/core/users")
        failed = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_send", "user_id": user})
        self.assertIn("error=activation_failed", failed.headers["Location"])
        old_token = mailer.calls[0]["token"]
        duplicate = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_send", "user_id": user})
        self.assertIn("error=activation_failed", duplicate.headers["Location"])
        self.assertEqual(len(mailer.calls), 1)
        retried = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_retry", "user_id": user})
        self.assertIn("success=activation_sent", retried.headers["Location"])
        self.assertEqual(len(mailer.calls), 2)
        self.assertNotEqual(old_token, mailer.calls[1]["token"])
        self.assertFalse(self.store.activate_client(old_token, "Synthetic-Passphrase-2030!"))

    def test_unconfigured_mailer_creates_no_activation_token(self):
        account = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "pending@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        class UnconfiguredMailer:
            configured = False
        self.app.extensions["47flare.core_transactional_mailer"] = UnconfiguredMailer()
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/users"),
            "action": "user_activation_send", "user_id": user})
        self.assertIn("error=mail_not_configured", response.headers["Location"])
        db = sqlite3.connect(self.path)
        try:
            count = db.execute("SELECT COUNT(*) FROM core_activation_tokens WHERE user_id=?", (user,)).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(count, 0)

    def test_expired_activation_token_is_rejected(self):
        account = self.store.mutate("owner@example.test", "account_create", {"name": "Synthetic account"})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Synthetic Client", "email": "client@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        expired = self.store.issue_activation(user, "owner@example.test")
        db = sqlite3.connect(self.path)
        try:
            db.execute("UPDATE core_activation_tokens SET expires_at='2000-01-01T00:00:00+00:00' WHERE user_id=?", (user,))
            db.commit()
        finally:
            db.close()
        self.assertFalse(self.store.activate_client(expired, "Synthetic-Client-Passphrase-2030!"))

    def test_explicit_schema_upgrade_is_additive_and_idempotent(self):
        from core.standalone import main
        db = sqlite3.connect(self.path)
        try:
            for table in ("core_client_credentials", "core_activation_tokens",
                          "core_user_permission_grants"):
                db.execute("DROP TABLE " + table)
            db.commit()
        finally:
            db.close()
        self.assertEqual(main(["upgrade-client-schema", "--instance-root", str(self.root)]), 0)
        self.assertEqual(main(["upgrade-client-schema", "--instance-root", str(self.root)]), 0)
        db = sqlite3.connect(self.path)
        try:
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("standalone_admins", tables)
            self.assertIn("core_client_credentials", tables)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM standalone_admins").fetchone()[0], 1)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
