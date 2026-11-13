"""Strict, dependency-free schema subset for experimental assistant actions."""
from __future__ import annotations

import json
import math
from collections.abc import Mapping


class AssistantActionSchemaError(ValueError):
    """Action schema or parameter values fall outside the supported subset."""


_PROPERTY_KEYS = {"type", "enum", "minimum", "maximum", "minLength", "maxLength"}
_SCALAR_TYPES = {"string", "integer", "number", "boolean"}


def validate_parameters_schema(schema):
    if not isinstance(schema, Mapping) or set(schema) != {
            "type", "properties", "required", "additionalProperties"}:
        raise AssistantActionSchemaError("parameters schema must be a strict object schema")
    if (schema.get("type") != "object" or schema.get("additionalProperties") is not False
            or not isinstance(schema.get("properties"), Mapping)
            or not 1 <= len(schema["properties"]) <= 32
            or not isinstance(schema.get("required"), (tuple, list))):
        raise AssistantActionSchemaError("parameters schema must reject additional properties")
    properties = schema["properties"]
    required = tuple(schema["required"])
    if (len(required) != len(set(required))
            or any(not isinstance(key, str) or key not in properties for key in required)):
        raise AssistantActionSchemaError("required parameters must name declared properties")
    for name, spec in properties.items():
        if (not isinstance(name, str) or not name or len(name) > 80
                or not isinstance(spec, Mapping) or not set(spec).issubset(_PROPERTY_KEYS)
                or spec.get("type") not in _SCALAR_TYPES):
            raise AssistantActionSchemaError("unsupported parameter property")
        value_type = spec["type"]
        if value_type == "string":
            maximum = spec.get("maxLength")
            minimum = spec.get("minLength", 0)
            if (type(maximum) is not int or not 1 <= maximum <= 4096
                    or type(minimum) is not int or not 0 <= minimum <= maximum
                    or "minimum" in spec or "maximum" in spec):
                raise AssistantActionSchemaError("string properties need bounded lengths")
        else:
            if "minLength" in spec or "maxLength" in spec:
                raise AssistantActionSchemaError("length bounds apply only to strings")
            if value_type not in {"integer", "number"} and ({"minimum", "maximum"} & set(spec)):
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
            for value in values:
                if not _matches_type(value, value_type):
                    raise AssistantActionSchemaError("enum values must match their property type")
    try:
        encoded = json.dumps(schema, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise AssistantActionSchemaError("parameters schema is not JSON data") from exc
    if len(encoded.encode("utf-8")) > 16_384:
        raise AssistantActionSchemaError("parameters schema exceeds size limit")
    return True


def validate_parameters(schema, parameters):
    validate_parameters_schema(schema)
    if not isinstance(parameters, Mapping):
        raise AssistantActionSchemaError("parameters must be an object")
    try:
        encoded = json.dumps(parameters, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise AssistantActionSchemaError("parameters must be JSON data") from exc
    if len(encoded.encode("utf-8")) > 16_384:
        raise AssistantActionSchemaError("parameters exceed size limit")
    properties = schema["properties"]
    if set(parameters) - set(properties):
        raise AssistantActionSchemaError("parameters contain unknown fields")
    if set(schema["required"]) - set(parameters):
        raise AssistantActionSchemaError("parameters are missing required fields")
    for name, value in parameters.items():
        spec = properties[name]
        kind = spec["type"]
        if not _matches_type(value, kind):
            raise AssistantActionSchemaError("parameter has the wrong type")
        if "enum" in spec and value not in spec["enum"]:
            raise AssistantActionSchemaError("parameter value is outside its enum")
        if kind == "string":
            if len(value) > spec["maxLength"] or len(value) < spec.get("minLength", 0):
                raise AssistantActionSchemaError("string parameter is outside its length bounds")
        elif kind in {"integer", "number"}:
            if ("minimum" in spec and value < spec["minimum"]
                    or "maximum" in spec and value > spec["maximum"]):
                raise AssistantActionSchemaError("numeric parameter is outside its bounds")
    return True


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
