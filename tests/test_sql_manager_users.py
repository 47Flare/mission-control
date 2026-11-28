import unittest

from flare_sql_manager.service import SqlManagerService


class FakeAudit:
    def __init__(self):
        self.events = []
        self.fail = False

    def emit(self, event, fields):
        if self.fail:
            raise RuntimeError("audit unavailable")
        self.events.append((event, dict(fields)))


class FakeUserAdapter:
    def __init__(self):
        self.users = {}
        self.calls = []

    def create_sql_user(self, username, password):
        self.calls.append(("create", username))
        self.users[username] = password
        return {"username": username, "status": "created"}

    def rotate_sql_password(self, username, password):
        self.calls.append(("rotate", username))
        self.users[username] = password
        return {"username": username, "status": "password_rotated"}


class SqlManagerUserServiceTests(unittest.TestCase):
    def test_generated_password_is_returned_once_but_never_audited(self):
        adapter, audit = FakeUserAdapter(), FakeAudit()
        service = SqlManagerService(adapter, audit=audit)
        result = service.create_user("acctausr_web")
        password = result["generated_password"]
        self.assertEqual(len(password), 43)
        self.assertEqual(adapter.users["acctausr_web"], password)
        self.assertTrue(result["show_once"])
        self.assertNotIn(password, repr(audit.events))
        self.assertEqual([fields["result"] for _, fields in audit.events],
                         ["pending", "success"])

    def test_manual_password_and_rotation_are_not_returned_or_audited(self):
        adapter, audit = FakeUserAdapter(), FakeAudit()
        service = SqlManagerService(adapter, audit=audit)
        secret = "manual-password-for-test"
        self.assertNotIn("generated_password", service.create_user("acctausr_app", secret))
        rotated = "rotated-password-for-test"
        self.assertNotIn("generated_password", service.rotate_user_password("acctausr_app", rotated))
        self.assertEqual(adapter.users["acctausr_app"], rotated)
        self.assertNotIn(secret, repr(audit.events))
        self.assertNotIn(rotated, repr(audit.events))

    def test_audit_failure_prevents_user_creation(self):
        adapter, audit = FakeUserAdapter(), FakeAudit()
        audit.fail = True
        with self.assertRaisesRegex(RuntimeError, "sql_manager_audit_unavailable"):
            SqlManagerService(adapter, audit=audit).create_user("acctausr_denied")
        self.assertNotIn("acctausr_denied", adapter.users)


if __name__ == "__main__":
    unittest.main()
