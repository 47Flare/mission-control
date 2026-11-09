"""Source-contract checks for the G62 lifecycle admin UI.

These tests complement (but do not replace) HTTP/DOM tests against the Core API.
"""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / "templates" / "admin_plugins.html").read_text(encoding="utf-8")
SCRIPT = (ROOT / "static" / "admin_plugins.js").read_text(encoding="utf-8")


class G62PluginLifecycleUITests(unittest.TestCase):
    def test_lifecycle_panel_is_hidden_until_api_is_available(self):
        self.assertIn('id="plugin-lifecycle"', TEMPLATE)
        self.assertRegex(TEMPLATE, r'id="plugin-lifecycle"[^>]*\bhidden(?:\s|>)')
        self.assertIn("lifecycleSection.hidden = false", SCRIPT)
        self.assertIn("lifecycleSection.hidden = true", SCRIPT)

    def test_lifecycle_api_routes_are_fixed_and_same_origin(self):
        self.assertIn("'/dashboard/admin/plugin-lifecycle/status'", SCRIPT)
        self.assertIn("'/dashboard/admin/plugin-lifecycle/operations'", SCRIPT)
        self.assertIn("credentials:'same-origin'", SCRIPT)
        self.assertIn("status.operations_url !== lifecycleOperationsUrl", SCRIPT)

    def test_mutation_uses_only_typed_fields_and_csrf(self):
        self.assertIn("'X-CSRF-Token':lifecycleStatus.csrf", SCRIPT)
        self.assertIn("body:JSON.stringify({action,artifact_id:artifactId,", SCRIPT)
        self.assertIn("expected_revision:lifecycleStatus.revision,idempotency_key:randomLifecycleKey()", SCRIPT)
        self.assertNotIn("source_key", SCRIPT)
        self.assertNotIn("argv", SCRIPT)
        self.assertNotIn("wheel_path", SCRIPT)

    def test_no_upload_or_dynamic_html_execution(self):
        self.assertNotIn("innerHTML", SCRIPT)
        self.assertNotIn("eval(", SCRIPT)
        self.assertNotIn("<input type=\"file\"", TEMPLATE)
        self.assertNotIn("enctype=\"multipart/form-data\"", TEMPLATE)
        self.assertIn("node.textContent", SCRIPT)

    def test_removal_is_described_as_non_destructive_and_confirmed(self):
        self.assertIn("não apaga pacotes nem dados", TEMPLATE)
        self.assertIn("does not delete packages or data", TEMPLATE)
        self.assertIn("confirmRemove", SCRIPT)
        self.assertIn("artifact_id:artifactId", SCRIPT)

    def test_pending_and_terminal_states_are_distinguished(self):
        for state in ("queued", "claimed", "staging", "promoting", "composing",
                      "succeeded", "failed", "recovery_required"):
            self.assertIn(state, SCRIPT)
        self.assertIn("result.state === 'succeeded'", SCRIPT)
        self.assertIn("tr('queued')", SCRIPT)

    def test_interface_has_portuguese_and_english_labels(self):
        self.assertIn('class="command-pt"', TEMPLATE)
        self.assertIn('class="command-en"', TEMPLATE)
        self.assertIn("Request rollback to this approved version", SCRIPT)
        self.assertIn("Pedir rollback para esta versão aprovada", SCRIPT)


if __name__ == "__main__":
    unittest.main()
