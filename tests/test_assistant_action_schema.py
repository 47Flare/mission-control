from __future__ import annotations

import unittest

from core.assistant_action_schema import (
    AssistantActionSchemaError, validate_parameters, validate_parameters_schema,
)


class AssistantActionSchemaTests(unittest.TestCase):
    def setUp(self):
        self.schema = {
            "type": "object", "properties": {
                "resource_refs": {
                    "type": "array", "minItems": 1, "maxItems": 4,
                    "uniqueItems": True,
                    "items": {"type": "string", "format": "resource_ref",
                              "resource_type": "servers-manager.server",
                              "minLength": 1, "maxLength": 128},
                },
                "options": {
                    "type": "object", "properties": {
                        "mode": {"type": "string", "enum": ["safe", "full"],
                                 "minLength": 1, "maxLength": 8},
                    }, "required": ["mode"], "additionalProperties": False,
                },
            }, "required": ["resource_refs", "options"], "additionalProperties": False,
        }

    def test_bounded_arrays_and_nested_objects_are_validated(self):
        validate_parameters_schema(self.schema)
        self.assertTrue(validate_parameters(self.schema, {
            "resource_refs": ["ref:one", "ref:two"], "options": {"mode": "safe"},
        }))

    def test_rejects_duplicate_and_unbounded_resource_refs(self):
        with self.assertRaises(AssistantActionSchemaError):
            validate_parameters(self.schema, {
                "resource_refs": ["ref:one", "ref:one"], "options": {"mode": "safe"},
            })
        with self.assertRaises(AssistantActionSchemaError):
            validate_parameters(self.schema, {
                "resource_refs": ["ref:one"] * 5, "options": {"mode": "safe"},
            })

    def test_rejects_nested_authority_selectors_and_open_objects(self):
        invalid = {
            "type": "object", "properties": {
                "options": {"type": "object", "properties": {
                    "account_id": {"type": "string", "minLength": 1, "maxLength": 80},
                }, "required": [], "additionalProperties": False},
            }, "required": ["options"], "additionalProperties": False,
        }
        with self.assertRaises(AssistantActionSchemaError):
            validate_parameters_schema(invalid)
        open_schema = {**self.schema, "additionalProperties": True}
        with self.assertRaises(AssistantActionSchemaError):
            validate_parameters_schema(open_schema)

    def test_rejects_secrets_and_credentials_in_model_parameters(self):
        invalid = {
            "type": "object", "properties": {
                "options": {"type": "object", "properties": {
                    "password": {"type": "string", "minLength": 1, "maxLength": 80},
                }, "required": ["password"], "additionalProperties": False},
            }, "required": ["options"], "additionalProperties": False,
        }
        with self.assertRaises(AssistantActionSchemaError):
            validate_parameters_schema(invalid)

    def test_rejects_tenant_and_oauth_context_selectors_at_any_depth(self):
        for field in ("tenant_ref", "account_ref", "client_id", "session_id"):
            with self.subTest(field=field), self.assertRaises(AssistantActionSchemaError):
                invalid = {
                    "type": "object", "properties": {
                        "details": {"type": "object", "properties": {
                            field: {"type": "string", "minLength": 1, "maxLength": 80},
                        }, "required": [], "additionalProperties": False},
                    }, "required": [], "additionalProperties": False,
                }
                validate_parameters_schema(invalid)


if __name__ == "__main__":
    unittest.main()
