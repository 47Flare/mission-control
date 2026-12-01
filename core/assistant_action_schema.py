"""Strict, dependency-free parameter schema subset for assistant actions."""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping


class AssistantActionSchemaError(ValueError):
    """Action schema or parameter values fall outside the supported subset."""


_SCALAR_TYPES = {"string", "integer", "number", "boolean"}
_RESERVED_AUTHORITY_FIELDS = {
    "account_id", "target_account_id", "account_ref", "target_account_ref",
    "tenant_id", "tenant_ref", "user_id", "actor_id", "actor", "subject",
    "subject_id", "session_id", "client_id", "oauth_scope", "authorization",
    "identity",
    "plugin_id", "permission", "role", "owner_account_id", "access_account_id",
    "password", "secret", "secret_value", "token", "access_token", "refresh_token",
    "credential", "credential_value", "private_key", "api_key", "secret_key",
}


def _validate_node_schema(spec, *, depth, allow_write_only=False):
    if depth > 4 or not isinstance(spec, Mapping) or not isinstance(spec.get("type"), str):
        raise AssistantActionSchemaError("parameter schema is invalid or too deeply nested")
    if "writeOnly" in spec and (not allow_write_only or spec["writeOnly"] is not True):
        raise AssistantActionSchemaError("writeOnly is allowed only as true on input schemas")
    kind = spec["type"]
    if kind == "object":
        required_keys = {"type", "properties", "required", "additionalProperties"}
        if set(spec) - (required_keys | {"writeOnly"}) or not required_keys.issubset(spec):
            raise AssistantActionSchemaError("nested objects must use a strict schema")
        properties, required = spec.get("properties"), spec.get("required")
        if (spec.get("additionalProperties") is not False
                or not isinstance(properties, Mapping) or not 1 <= len(properties) <= 32
                or not isinstance(required, (tuple, list))):
            raise AssistantActionSchemaError("objects must reject additional properties")
        if (any(not isinstance(key, str) or key not in properties for key in required)
                or len(required) != len(set(required))):
            raise AssistantActionSchemaError("required fields must name declared properties")
        for name, child in properties.items():
            if not isinstance(name, str) or not name or len(name) > 80:
                raise AssistantActionSchemaError("object property name is invalid")
            _validate_node_schema(child, depth=depth + 1,
                                  allow_write_only=allow_write_only)
        return
    if kind == "array":
        required_keys = {"type", "items", "minItems", "maxItems", "uniqueItems"}
        if set(spec) - (required_keys | {"writeOnly"}) or not required_keys.issubset(spec):
            raise AssistantActionSchemaError("arrays require bounded item schemas")
        if (type(spec.get("minItems")) is not int or type(spec.get("maxItems")) is not int
                or not 0 <= spec["minItems"] <= spec["maxItems"] <= 100
                or type(spec.get("uniqueItems")) is not bool):
            raise AssistantActionSchemaError("array bounds are invalid")
        _validate_node_schema(spec["items"], depth=depth + 1,
                              allow_write_only=allow_write_only)
        return
    if kind not in _SCALAR_TYPES:
        raise AssistantActionSchemaError("unsupported parameter type")
    allowed = {"type", "enum", "minimum", "maximum", "minLength", "maxLength",
               "writeOnly"}
    if kind == "string":
        allowed.add("format")
        if spec.get("format") == "resource_ref":
            allowed.add("resource_type")
    if not set(spec).issubset(allowed):
        raise AssistantActionSchemaError("unsupported parameter property")
    if kind == "string":
        maximum = spec.get("maxLength")
        minimum = spec.get("minLength", 0)
        if (type(maximum) is not int or not 1 <= maximum <= 4096
                or type(minimum) is not int or not 0 <= minimum <= maximum
                or "minimum" in spec or "maximum" in spec
                or ("format" in spec and spec["format"] != "resource_ref")):
            raise AssistantActionSchemaError("string properties need bounded lengths")
        if spec.get("format") == "resource_ref":
            resource_type = spec.get("resource_type")
            if (not isinstance(resource_type, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,127}", resource_type)):
                raise AssistantActionSchemaError("resource references require a canonical type")
        elif "resource_type" in spec:
            raise AssistantActionSchemaError("resource type applies only to resource references")
    else:
        if "minLength" in spec or "maxLength" in spec:
            raise AssistantActionSchemaError("length bounds apply only to strings")
        if kind not in {"integer", "number"} and ({"minimum", "maximum"} & set(spec)):
            raise AssistantActionSchemaError("numeric bounds apply only to numbers")
        for bound in ("minimum", "maximum"):
            if bound in spec and (isinstance(spec[bound], bool)
                                  or not isinstance(spec[bound], (int, float))
                                  or not math.isfinite(spec[bound])):
                raise AssistantActionSchemaError("numeric bound is invalid")
        if ("minimum" in spec and "maximum" in spec
                and spec["minimum"] > spec["maximum"]):
            raise AssistantActionSchemaError("numeric bounds are inverted")
    if "enum" in spec:
        values = spec["enum"]
        if (not isinstance(values, (tuple, list)) or not 1 <= len(values) <= 100
                or len(values) != len(set(map(repr, values)))):
            raise AssistantActionSchemaError("enum must contain distinct scalar values")
        if any(not _matches_type(value, kind) for value in values):
            raise AssistantActionSchemaError("enum values must match their parameter type")


def _reject_authority_fields(schema):
    if schema["type"] == "object":
        for name, child in schema["properties"].items():
            if name in _RESERVED_AUTHORITY_FIELDS:
                raise AssistantActionSchemaError("parameters cannot select authority or identity")
            _reject_authority_fields(child)
    elif schema["type"] == "array":
        _reject_authority_fields(schema["items"])


def validate_parameters_schema(schema, *, allow_write_only=False):
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        raise AssistantActionSchemaError("parameters schema must be a strict object schema")
    _validate_node_schema(schema, depth=0, allow_write_only=allow_write_only)
    _reject_authority_fields(schema)
    try:
        encoded = json.dumps(schema, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise AssistantActionSchemaError("parameters schema is not JSON data") from exc
    if len(encoded.encode("utf-8")) > 16_384:
        raise AssistantActionSchemaError("parameters schema exceeds size limit")
    return True


def validate_parameters(schema, parameters, *, allow_write_only=False):
    validate_parameters_schema(schema, allow_write_only=allow_write_only)
    if not isinstance(parameters, Mapping):
        raise AssistantActionSchemaError("parameters must be an object")
    try:
        encoded = json.dumps(parameters, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                             allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AssistantActionSchemaError("parameters must be JSON data") from exc
    if len(encoded.encode("utf-8")) > 16_384:
        raise AssistantActionSchemaError("parameters exceed size limit")
    _validate_node_value(schema, parameters, depth=0)
    return True


def redact_write_only_parameters(schema, parameters, *, marker="[valor sensível omitido]"):
    """Return a confirmation-display projection, preserving the bound input."""
    if schema.get("writeOnly") is True:
        return marker
    kind = schema["type"]
    if kind == "object":
        return {
            name: redact_write_only_parameters(child_schema, parameters[name], marker=marker)
            for name, child_schema in schema["properties"].items()
            if name in parameters
        }
    if kind == "array":
        return [redact_write_only_parameters(schema["items"], value, marker=marker)
                for value in parameters]
    return parameters


def iter_resource_references(schema, value):
    """Yield typed resource refs from a value already validated against schema."""
    kind = schema["type"]
    if kind == "object":
        for name, child_schema in schema["properties"].items():
            if name in value:
                yield from iter_resource_references(child_schema, value[name])
    elif kind == "array":
        for item in value:
            yield from iter_resource_references(schema["items"], item)
    elif kind == "string" and schema.get("format") == "resource_ref":
        yield schema["resource_type"], value


def resource_reference_types(schema):
    kind = schema["type"]
    if kind == "object":
        for child in schema["properties"].values():
            yield from resource_reference_types(child)
    elif kind == "array":
        yield from resource_reference_types(schema["items"])
    elif kind == "string" and schema.get("format") == "resource_ref":
        yield schema["resource_type"]


def _validate_node_value(schema, value, *, depth):
    if depth > 4:
        raise AssistantActionSchemaError("parameter nesting is too deep")
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, Mapping):
            raise AssistantActionSchemaError("parameter has the wrong type")
        properties = schema["properties"]
        if (set(value) - set(properties)
                or set(schema["required"]) - set(value)):
            raise AssistantActionSchemaError("object parameters do not match the schema")
        for name, item in value.items():
            _validate_node_value(properties[name], item, depth=depth + 1)
        return
    if kind == "array":
        if (not isinstance(value, (tuple, list))
                or not schema["minItems"] <= len(value) <= schema["maxItems"]):
            raise AssistantActionSchemaError("array parameter is outside its bounds")
        if schema["uniqueItems"]:
            try:
                canonical = [json.dumps(item, ensure_ascii=False, sort_keys=True,
                                        separators=(",", ":"), allow_nan=False) for item in value]
            except (TypeError, ValueError) as exc:
                raise AssistantActionSchemaError("array parameter is not JSON data") from exc
            if len(set(canonical)) != len(canonical):
                raise AssistantActionSchemaError("array items must be unique")
        for item in value:
            _validate_node_value(schema["items"], item, depth=depth + 1)
        return
    if not _matches_type(value, kind):
        raise AssistantActionSchemaError("parameter has the wrong type")
    if "enum" in schema and value not in schema["enum"]:
        raise AssistantActionSchemaError("parameter value is outside its enum")
    if kind == "string":
        if len(value) > schema["maxLength"] or len(value) < schema.get("minLength", 0):
            raise AssistantActionSchemaError("string parameter is outside its length bounds")
    elif kind in {"integer", "number"}:
        if ("minimum" in schema and value < schema["minimum"]
                or "maximum" in schema and value > schema["maximum"]):
            raise AssistantActionSchemaError("numeric parameter is outside its bounds")


def _matches_type(value, kind):
    if kind == "string":
        return isinstance(value, str)
    if kind == "integer":
        return type(value) is int
    if kind == "number":
        return (not isinstance(value, bool) and isinstance(value, (int, float))
                and math.isfinite(value))
    if kind == "boolean":
        return type(value) is bool
    return False
