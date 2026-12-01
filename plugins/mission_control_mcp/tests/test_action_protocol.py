from __future__ import annotations

import unittest

from mission_control_mcp.action_protocol import (
    action_id_for_tool, action_to_mcp_tool, action_tool_name, normalized_result_text,
    validate_catalog,
)


class ActionProtocolTests(unittest.TestCase):
    def setUp(self):
        self.action = {
            "id": "servers-manager.inventory.search",
            "name": {"pt": "Pesquisar inventário", "en": "Search inventory"},
            "description": {"pt": "Pesquisa recursos", "en": "Searches resources"},
            "operation": "read", "oauth_scope": "mcp:read", "scope": "account",
            "confirmation_required": False, "service": "servers-manager.inventory",
            "parameters": {"type": "object", "properties": {
                "filters": {"type": "array", "items": {
                    "type": "string", "minLength": 1, "maxLength": 160,
                    "format": "resource_ref", "resource_type": "core.domain"},
                    "minItems": 0, "maxItems": 10, "uniqueItems": True}},
                "required": [], "additionalProperties": False},
        }

    def test_action_metadata_maps_to_standard_mcp_tool_and_strips_internal_schema_keys(self):
        tool = action_to_mcp_tool(self.action)
        self.assertEqual(tool["name"], action_tool_name(self.action["id"]))
        self.assertEqual(tool["title"], "Search inventory")
        self.assertEqual(tool["inputSchema"]["required"], ["parameters", "idempotency_key"])
        self.assertNotIn("target_account_id", tool["inputSchema"]["properties"])
        nested = tool["inputSchema"]["properties"]["parameters"]
        self.assertEqual(nested["properties"]["filters"]["items"], {
            "type": "string", "minLength": 1, "maxLength": 160,
            "description": "Canonical Core resource reference of type core.domain"})
        self.assertIn("filters", nested["properties"])
        self.assertEqual(tool["annotations"]["readOnlyHint"], True)
        self.assertEqual(tool["_meta"]["47flare/action_id"], self.action["id"])
        self.assertIn("status", tool["outputSchema"]["properties"])
        self.assertEqual(tool["outputSchema"]["properties"]["replayed"],
                         {"type": "boolean"})
        self.assertEqual(tool["outputSchema"]["properties"]["result_digest"],
                         {"type": "string", "pattern": "^[0-9a-f]{64}$"})
        self.assertEqual(tool["outputSchema"]["properties"]["result"], {
            "type": "object"})

    def test_tool_names_are_resolved_against_current_authorized_catalog_only(self):
        tool = action_to_mcp_tool(self.action)
        self.assertEqual(action_id_for_tool(tool["name"], [self.action]), self.action["id"])
        self.assertEqual(validate_catalog([self.action]), [self.action])
        self.assertIsNone(action_id_for_tool(tool["name"], []))
        with self.assertRaisesRegex(ValueError, "assistant_action_catalog_duplicate"):
            validate_catalog([self.action, self.action])
        with self.assertRaises(ValueError):
            action_tool_name("../untrusted")
        self.assertLessEqual(len(action_tool_name("plugin." + "operation_" * 8)), 64)

    def test_result_text_is_normalized_and_rejects_non_json_values(self):
        self.assertEqual(normalized_result_text({"b": 2, "a": 1}), '{"a":1,"b":2}')
        with self.assertRaises(ValueError):
            normalized_result_text({"bad": float("nan")})

    def test_write_only_input_annotation_is_preserved_in_mcp_schema(self):
        action = dict(self.action)
        action["parameters"] = {"type": "object", "properties": {
            "note": {"type": "string", "minLength": 1, "maxLength": 80,
                     "writeOnly": True}}, "required": ["note"],
            "additionalProperties": False}
        action["result_schema"] = {"type": "object", "properties": {
            "saved": {"type": "boolean"}}, "required": ["saved"],
            "additionalProperties": False}
        tool = action_to_mcp_tool(action)
        note_schema = tool["inputSchema"]["properties"]["parameters"]["properties"]["note"]
        self.assertIs(note_schema["writeOnly"], True)
        self.assertNotIn("note", tool["outputSchema"]["properties"]["result"]["properties"])


if __name__ == "__main__":
    unittest.main()
