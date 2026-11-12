import unittest

from core.mail_templates import (CoreMailTemplateRegistry, MailTemplate,
    MailTemplateError, MailTemplateLocale, core_mail_templates)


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


if __name__ == "__main__":
    unittest.main()
