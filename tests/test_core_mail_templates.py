import unittest
import sqlite3
import tempfile
from pathlib import Path
import threading
from contextlib import closing

from core.mail_templates import (CoreMailTemplateRegistry, MailTemplate,
    CoreMailTemplateStore, MailTemplateError, MailTemplateLocale,
    core_mail_templates)


class CoreMailTemplateTests(unittest.TestCase):
    def test_builtin_invitation_renders_pt_and_en_with_plain_and_escaped_html(self):
        registry = core_mail_templates()
        variables = {"display_name": "<script>alert(1)</script>",
                     "activation_url": "https://core.invalid/activate#synthetic"}
        pt = registry.render("core.account_invitation", version=1,
                             locale="pt", variables=variables)
        en = registry.render("core.account_invitation", version=1,
                             locale="en", variables=variables)
        self.assertEqual(pt.subject, "Convite da 47Flare para o Mission Control")
        self.assertEqual(en.subject, "47Flare invitation to Mission Control")
        self.assertIn(variables["display_name"], pt.text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", pt.html)
        self.assertNotIn("<script>", pt.html)
        self.assertIn(variables["activation_url"], en.text)
        self.assertEqual((pt.version, en.version), (1, 1))

    def test_render_rejects_missing_extra_and_control_variables(self):
        registry = core_mail_templates()
        with self.assertRaises(MailTemplateError):
            registry.render("core.account_invitation", version=1, locale="pt",
                            variables={"display_name": "A"})
        with self.assertRaises(MailTemplateError):
            registry.render("core.account_invitation", version=1, locale="pt",
                            variables={"display_name": "A", "activation_url": "x",
                                       "unexpected": "x"})
        with self.assertRaises(MailTemplateError):
            registry.render("core.account_invitation", version=1, locale="pt",
                            variables={"display_name": "A\r\nB", "activation_url": "x"})
        with self.assertRaises(MailTemplateError):
            registry.render("core.account_invitation", version=2, locale="pt",
                            variables={"display_name": "A", "activation_url": "x"})

    def test_template_definitions_reject_expressions_and_unregistered_fields(self):
        with self.assertRaises(MailTemplateError):
            MailTemplate("plugin.notice", 1, ("name",), {
                "en": MailTemplateLocale("Hello {name.__class__}", "Hi {name}")})
        with self.assertRaises(MailTemplateError):
            MailTemplate("plugin.notice", 1, ("name",), {
                "en": MailTemplateLocale("Hello {other}", "Hi {name}")})
        with self.assertRaises(MailTemplateError):
            MailTemplate("plugin.notice", 1, ("name",), {
                "en": MailTemplateLocale("Hello {name!r}", "Hi {name}")})

    def test_template_versions_are_explicit_and_cannot_be_replaced(self):
        template = MailTemplate("plugin.notice", 1, ("name",), {
            "en": MailTemplateLocale("Hello", "Hi {name}")})
        registry = CoreMailTemplateRegistry((template,))
        with self.assertRaises(MailTemplateError):
            registry.register(template)

    def test_store_is_explicit_additive_idempotent_and_versioned(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "core.sqlite3"
            with closing(sqlite3.connect(database)) as db:
                db.execute("CREATE TABLE existing_core_data (value TEXT)")
                db.execute("INSERT INTO existing_core_data VALUES('preserve')")
                db.commit()
            store = CoreMailTemplateStore(database)
            with self.assertRaises(MailTemplateError):
                store.render("core.account_invitation", locale="pt", variables={})
            with closing(sqlite3.connect(database)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='core_mail_template_schema'").fetchone(), (0,))
            store.initialize_schema()
            store.initialize_schema()
            self.assertEqual(store.seed_core_defaults(), (1,))
            self.assertEqual(store.seed_core_defaults(), (1,))
            self.assertEqual(store.render("core.account_invitation", locale="pt",
                variables={"display_name": "Lab", "activation_url": "https://x.invalid"}).version, 1)

            version = store.publish("core.account_invitation", variables=("name",),
                locales={"en": MailTemplateLocale("Hello {name}", "Hello {name}")},
                actor_ref="admin:synthetic", expected_active_version=1)
            self.assertEqual(version, 2)
            self.assertEqual(store.render("core.account_invitation", locale="en",
                variables={"name": "Client"}).subject, "Hello Client")
            self.assertEqual([row["version"] for row in store.versions(
                "core.account_invitation")], [1, 2])
            store.restore("core.account_invitation", 1,
                actor_ref="admin:synthetic", expected_active_version=2)
            self.assertEqual(store.render("core.account_invitation", locale="pt",
                variables={"display_name": "Lab", "activation_url": "https://x.invalid"}).version, 1)
            self.assertEqual([row["action"] for row in store.audit(
                "core.account_invitation")], ["created", "published", "restored"])
            with closing(sqlite3.connect(database)) as db:
                db.execute("PRAGMA foreign_keys=ON")
                self.assertEqual(db.execute("SELECT value FROM existing_core_data").fetchone(),
                                 ("preserve",))
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_store_revision_cas_blocks_racing_publishers(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "core.sqlite3"
            sqlite3.connect(database).close()
            store = CoreMailTemplateStore(database)
            store.initialize_schema()
            store.seed_core_defaults()
            barrier = threading.Barrier(2)
            outcomes = []

            def publish(subject):
                barrier.wait()
                try:
                    outcomes.append(store.publish("core.account_invitation",
                        variables=("name",),
                        locales={"en": MailTemplateLocale(subject, "Hi {name}")},
                        actor_ref="admin:synthetic", expected_active_version=1))
                except MailTemplateError:
                    outcomes.append("conflict")

            threads = [threading.Thread(target=publish, args=(subject,))
                       for subject in ("A {name}", "B {name}")]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertCountEqual(outcomes, [2, "conflict"])
            self.assertEqual([item["version"] for item in
                              store.versions("core.account_invitation")], [1, 2])

    def test_store_rejects_stale_restore_without_changing_active_version(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "core.sqlite3"
            sqlite3.connect(database).close()
            store = CoreMailTemplateStore(database)
            store.initialize_schema()
            store.seed_core_defaults()
            with self.assertRaises(MailTemplateError):
                store.restore("core.account_invitation", 1,
                    actor_ref="admin:synthetic", expected_active_version=9)
            self.assertTrue(store.versions("core.account_invitation")[0]["active"])


if __name__ == "__main__":
    unittest.main()
