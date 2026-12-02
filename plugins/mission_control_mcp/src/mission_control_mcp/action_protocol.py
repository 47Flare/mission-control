"""Vendor-neutral translation from the Core action catalog to MCP tool shapes."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping


_ACTION_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,79}\Z")
_TOOL_PREFIX = "assistant_action__"


def action_tool_name(action_id: str) -> str:
    if not isinstance(action_id, str) or _ACTION_ID.fullmatch(action_id) is None:
        raise ValueError("assistant_action_id_invalid")
    slug = re.sub(r"[^A-Za-z0-9_-]", "_", action_id)
    digest = hashlib.sha256(action_id.encode("utf-8", "strict")).hexdigest()[:16]
    # Keep names below common provider limits while retaining a readable prefix
    # and collision-resistant binding to the fully qualified Core action ID.
    return f"{_TOOL_PREFIX}{slug[:24]}__{digest}"


def _mcp_schema(schema: Mapping) -> dict:
    kind = schema["type"]
    result = {"type": kind}
    if schema.get("writeOnly") is True:
        result["writeOnly"] = True
    if kind == "object":
        result["properties"] = {
            key: _mcp_schema(child) for key, child in schema["properties"].items()}
        result["required"] = list(schema["required"])
        result["additionalProperties"] = False
        return result
    if kind == "array":
        result["items"] = _mcp_schema(schema["items"])
        result["minItems"] = schema["minItems"]
        result["maxItems"] = schema["maxItems"]
        result["uniqueItems"] = schema["uniqueItems"]
        return result
    for key in ("enum", "minimum", "maximum", "minLength", "maxLength"):
        if key in schema:
            result[key] = schema[key]
    if schema.get("format") == "resource_ref":
        result["description"] = "Canonical Core resource reference of type " + schema["resource_type"]
    return result


def action_to_mcp_tool(action: Mapping, *, locale: str = "en") -> dict:
    action_id = action.get("id")
    name = action.get("name")
    description = action.get("description")
    schema = action.get("parameters")
    operation = action.get("operation")
    if (not isinstance(name, Mapping) or not isinstance(description, Mapping)
            or not isinstance(schema, Mapping) or operation not in {
                "read", "create", "update", "write", "execute", "delete", "admin"}):
        raise ValueError("assistant_action_catalog_entry_invalid")
    tool_description = (
        f"{name.get('pt', '')} / {name.get('en', '')}. "
        f"{description.get('pt', '')} / {description.get('en', '')}. "
        f"Operation: {operation}; OAuth scope: {action.get('oauth_scope', '')}; "
        f"Confirmation required: {bool(action.get('confirmation_required'))}. "
        f"Service: {action.get('service') or 'host policy'}.")
    properties = {
        "parameters": _mcp_schema(schema),
        "idempotency_key": {
            "type": "string", "minLength": 16, "maxLength": 128,
            "pattern": "^[A-Za-z0-9_-]{16,128}$",
            "description": "Stable key reused when retrying this exact operation.",
        },
    }
    required = ["parameters", "idempotency_key"]
    if action.get("scope") == "resource":
        properties["resource_id"] = {
            "type": "string", "minLength": 1, "maxLength": 256,
            "description": ("Canonical resource reference in the selected account. "
                            "The Core rechecks this reference and permission at execution."),
        }
        required.append("resource_id")
    tool = {
        "name": action_tool_name(action_id),
        "title": name.get(locale) or name.get("en") or name.get("pt"),
        "description": tool_description,
        "inputSchema": {"type": "object", "properties": properties,
                         "required": required, "additionalProperties": False},
        "annotations": {
            "readOnlyHint": operation == "read",
            "destructiveHint": operation in {"delete", "admin"},
            "openWorldHint": operation in {"execute", "write", "create", "update", "delete"},
        },
        "_meta": {"47flare/action_id": action_id},
    }
    result_schema = action.get("result_schema")
    response_properties = {
        "status": {"type": "string", "enum": [
            "completed", "awaiting_confirmation", "denied", "invalid_request",
            "rejected", "unavailable", "failed"]},
        "correlation_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "reason_code": {"type": "string", "maxLength": 80},
        "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "confirmation_path": {"type": "string", "maxLength": 256},
        "expires_at": {"type": "number"},
        "replayed": {"type": "boolean"},
        "result_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    }
    response_properties["result"] = (_mcp_schema(result_schema)
        if result_schema is not None else {"type": "object"})
    tool["outputSchema"] = {"type": "object", "properties": response_properties,
                            "required": ["status", "correlation_id"],
                            "additionalProperties": False}
    return tool


def action_id_for_tool(tool_name: str, catalog: tuple[Mapping, ...] | list[Mapping]) -> str | None:
    """Resolve only names present in the current request's authorized catalog."""
    if not isinstance(tool_name, str):
        return None
    matches = [item.get("id") for item in catalog
               if isinstance(item, Mapping)
               and action_tool_name(item.get("id")) == tool_name]
    return matches[0] if len(matches) == 1 else None


def validate_catalog(value) -> list[dict]:
    """Reject malformed Core output before exposing it as an MCP tool catalog."""
    if not isinstance(value, list) or len(value) > 512:
        raise ValueError("assistant_action_catalog_invalid")
    result = []
    seen = set()
    for row in value:
        if not isinstance(row, Mapping):
            raise ValueError("assistant_action_catalog_entry_invalid")
        action_id = row.get("id")
        if action_id in seen:
            raise ValueError("assistant_action_catalog_duplicate")
        # Building the public descriptor validates IDs, metadata, scope and schema.
        action_to_mcp_tool(row)
        seen.add(action_id)
        result.append(dict(row))
    return result


def normalized_result_text(result: Mapping) -> str:
    """Stable JSON text for MCP clients that do not consume structuredContent."""
    if not isinstance(result, Mapping):
        raise ValueError("assistant_action_result_invalid")
    return json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)
