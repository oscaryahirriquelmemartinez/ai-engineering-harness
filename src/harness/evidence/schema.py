"""JSON Schema contract for evidence packages and a strict stdlib validator (P3-04, ADR 0005).

``evidence.schema.json`` (JSON Schema Draft 2020-12) is the single structural contract of an
evidence package. ``validate`` implements exactly the keywords that schema uses; a schema
carrying any other keyword is rejected (``EvidenceSchemaError``) rather than half-checked, so
the validator can never silently accept what it does not understand.

JSON types are matched exactly: ``bool`` is never an ``integer``, ``integer`` never accepts
``float``, and ``number`` rejects ``NaN`` and infinities. ``pattern`` is a regular-expression
search, as in the specification, so every pattern in the schema is anchored with ``^...$``.

The module also owns the deterministic encodings: ``canonical_json`` (digest input) and
``pretty_json`` (the persisted file), plus ``load_json_strict`` for untrusted input.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections.abc import Callable, Mapping
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Final

from harness.evidence.errors import EvidenceSchemaError

__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "SCHEMA_RESOURCE",
    "SUPPORTED_KEYWORDS",
    "canonical_json",
    "evidence_schema",
    "load_json_strict",
    "pretty_json",
    "validate",
]

EVIDENCE_SCHEMA_VERSION: Final[str] = "2"
"""``schema_version`` of every evidence package this module writes and accepts."""
SCHEMA_RESOURCE: Final[str] = "evidence.schema.json"
"""Name of the committed JSON Schema inside the ``harness.evidence`` package."""

_ANNOTATIONS: Final[frozenset[str]] = frozenset({"$schema", "$id", "$defs", "title", "description"})
_ASSERTIONS: Final[frozenset[str]] = frozenset(
    {
        "$ref",
        "type",
        "const",
        "enum",
        "anyOf",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "minLength",
        "minimum",
        "pattern",
    }
)
SUPPORTED_KEYWORDS: Final[frozenset[str]] = _ANNOTATIONS | _ASSERTIONS
"""Every keyword ``validate`` understands; any other keyword fails closed."""

_REF_PREFIX: Final[str] = "#/$defs/"

JsonSchema = Mapping[str, object]


def _is_number(value: object) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _is_object(value: object) -> bool:
    return type(value) is dict and all(type(key) is str for key in value)


_TYPE_CHECKS: Final[Mapping[str, Callable[[object], bool]]] = MappingProxyType(
    {
        "null": lambda value: value is None,
        "boolean": lambda value: type(value) is bool,
        "integer": lambda value: type(value) is int,
        "number": _is_number,
        "string": lambda value: type(value) is str,
        "array": lambda value: type(value) is list,
        "object": _is_object,
    }
)


def _json_equal(left: object, right: object) -> bool:
    """JSON equality: ``True`` never equals ``1`` and ``1`` never equals ``1.0``."""
    if type(left) is not type(right):
        return False
    if type(left) is list and type(right) is list:
        return len(left) == len(right) and all(map(_json_equal, left, right))
    if type(left) is dict and type(right) is dict:
        return left.keys() == right.keys() and all(_json_equal(left[k], right[k]) for k in left)
    return left == right


def _pointer(path: tuple[str | int, ...]) -> str:
    if not path:
        return "/"
    escaped = (str(part).replace("~", "~0").replace("/", "~1") for part in path)
    return "/" + "/".join(escaped)


_COUNT_KEYWORDS: Final[frozenset[str]] = frozenset({"minItems", "maxItems", "minLength", "minimum"})


def _check_keyword(keyword: str, value: object) -> None:
    """Fail closed unless ``value`` is a well-formed argument for ``keyword``."""
    if keyword in _COUNT_KEYWORDS:
        ok = type(value) is int
    elif keyword in {"properties", "$defs"}:
        ok = type(value) is dict
    elif keyword == "required":
        ok = type(value) is list and all(type(item) is str for item in value)
    elif keyword == "additionalProperties":
        ok = type(value) is bool
    elif keyword == "enum":
        ok = type(value) is list
    elif keyword == "anyOf":
        ok = type(value) is list and bool(value)
    elif keyword == "type":
        names = value if type(value) is list else [value]
        ok = bool(names) and all(type(name) is str and name in _TYPE_CHECKS for name in names)
    elif keyword in {"$ref", "$schema", "$id", "title", "description"}:
        ok = type(value) is str
    elif keyword == "pattern":
        ok = type(value) is str and _compiles(value)
    else:
        ok = keyword in {"items", "const"}
    if not ok:
        raise EvidenceSchemaError(f"schema keyword {keyword!r} has a malformed value")


def _compiles(pattern: str) -> bool:
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def _check_schema(node: object) -> None:
    """Meta-validate every schema node: supported keywords with well-formed values only."""
    if type(node) is not dict:
        raise EvidenceSchemaError("every schema node must be a JSON object")
    unknown = sorted(set(node) - SUPPORTED_KEYWORDS)
    if unknown:
        raise EvidenceSchemaError(f"unsupported schema keywords {unknown}")
    for keyword, value in node.items():
        _check_keyword(keyword, value)
    children: list[object] = []
    for keyword in ("properties", "$defs"):
        mapping = node.get(keyword, {})
        if type(mapping) is dict:
            children.extend(mapping.values())
    if "items" in node:
        children.append(node["items"])
    anyof = node.get("anyOf", [])
    if type(anyof) is list:
        children.extend(anyof)
    for child in children:
        _check_schema(child)


class _Validator:
    """Recursive validator bound to one root schema and its ``$defs``."""

    def __init__(self, root: JsonSchema) -> None:
        _check_schema(dict(root))
        defs = root.get("$defs", {})
        if type(defs) is not dict:  # pragma: no cover - rejected by _check_schema
            raise EvidenceSchemaError("schema $defs must be an object")
        self._defs: Mapping[str, object] = MappingProxyType(defs)

    def _fail(self, path: tuple[str | int, ...], message: str) -> EvidenceSchemaError:
        return EvidenceSchemaError(f"{_pointer(path)}: {message}")

    def _resolve(self, ref: object) -> JsonSchema:
        if type(ref) is not str or not ref.startswith(_REF_PREFIX):
            raise EvidenceSchemaError(f"unsupported $ref {ref!r}: only {_REF_PREFIX}<name>")
        target = self._defs.get(ref.removeprefix(_REF_PREFIX))
        if type(target) is not dict:
            raise EvidenceSchemaError(f"unresolvable $ref {ref!r}")
        return target

    def check(self, value: object, schema: object, path: tuple[str | int, ...]) -> None:
        if type(schema) is not dict:
            raise EvidenceSchemaError(f"schema at {_pointer(path)} must be an object")
        unknown = sorted(set(schema) - SUPPORTED_KEYWORDS)
        if unknown:
            raise EvidenceSchemaError(f"unsupported schema keywords {unknown}")
        if "$ref" in schema:
            self.check(value, self._resolve(schema["$ref"]), path)
        self._check_type(value, schema, path)
        self._check_values(value, schema, path)
        self._check_any_of(value, schema, path)
        if type(value) is dict:
            self._check_object(value, schema, path)
        elif type(value) is list:
            self._check_array(value, schema, path)
        elif type(value) is str:
            self._check_string(value, schema, path)
        elif type(value) is int:
            self._check_integer(value, schema, path)

    def _check_type(self, value: object, schema: JsonSchema, path: tuple[str | int, ...]) -> None:
        if "type" not in schema:
            return
        declared = schema["type"]
        names: list[str] = []
        for name in declared if type(declared) is list else [declared]:
            if type(name) is not str or name not in _TYPE_CHECKS:
                raise EvidenceSchemaError(f"schema uses unknown type {name!r}")
            names.append(name)
        if not any(_TYPE_CHECKS[name](value) for name in names):
            raise self._fail(path, f"expected type {declared}, got {type(value).__name__}")

    def _check_values(self, value: object, schema: JsonSchema, path: tuple[str | int, ...]) -> None:
        if "const" in schema and not _json_equal(value, schema["const"]):
            raise self._fail(path, f"must equal {schema['const']!r}")
        if "enum" in schema:
            options = schema["enum"]
            if type(options) is not list:
                raise EvidenceSchemaError("schema enum must be an array")
            if not any(_json_equal(value, option) for option in options):
                raise self._fail(path, f"must be one of {options!r}, got {value!r}")

    def _check_any_of(self, value: object, schema: JsonSchema, path: tuple[str | int, ...]) -> None:
        if "anyOf" not in schema:
            return
        branches = schema["anyOf"]
        if type(branches) is not list or not branches:
            raise EvidenceSchemaError("schema anyOf must be a non-empty array")
        errors: list[str] = []
        for branch in branches:
            try:
                self.check(value, branch, path)
            except EvidenceSchemaError as exc:
                errors.append(str(exc))
            else:
                return
        raise self._fail(path, "matches no anyOf branch: " + " | ".join(errors))

    def _check_object(
        self, value: dict[str, object], schema: JsonSchema, path: tuple[str | int, ...]
    ) -> None:
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if type(properties) is not dict or type(required) is not list:
            raise EvidenceSchemaError("schema properties/required are malformed")
        missing = sorted(str(key) for key in required if key not in value)
        if missing:
            raise self._fail(path, f"missing required keys {missing}")
        additional = schema.get("additionalProperties", True)
        if additional is not True and additional is not False:
            raise EvidenceSchemaError("schema additionalProperties must be a boolean")
        if additional is False:
            unknown = sorted(set(value) - set(properties))
            if unknown:
                raise self._fail(path, f"unknown keys {unknown}")
        for key in sorted(value):
            if key in properties:
                self.check(value[key], properties[key], (*path, key))

    def _check_array(
        self, value: list[object], schema: JsonSchema, path: tuple[str | int, ...]
    ) -> None:
        minimum = schema.get("minItems")
        maximum = schema.get("maxItems")
        if type(minimum) is int and len(value) < minimum:
            raise self._fail(path, f"must hold at least {minimum} items")
        if type(maximum) is int and len(value) > maximum:
            raise self._fail(path, f"must hold at most {maximum} items")
        if "items" in schema:
            for index, item in enumerate(value):
                self.check(item, schema["items"], (*path, index))

    def _check_string(self, value: str, schema: JsonSchema, path: tuple[str | int, ...]) -> None:
        min_length = schema.get("minLength")
        if type(min_length) is int and len(value) < min_length:
            raise self._fail(path, f"must be at least {min_length} characters")
        pattern = schema.get("pattern")
        if pattern is not None:
            if type(pattern) is not str:
                raise EvidenceSchemaError("schema pattern must be a string")
            if re.search(pattern, value) is None:
                raise self._fail(path, f"does not match {pattern!r}")

    def _check_integer(self, value: int, schema: JsonSchema, path: tuple[str | int, ...]) -> None:
        minimum = schema.get("minimum")
        if type(minimum) is int and value < minimum:
            raise self._fail(path, f"must be >= {minimum}")


def validate(instance: object, schema: JsonSchema | None = None) -> None:
    """Validate decoded JSON ``instance`` against ``schema`` (default: the evidence schema).

    Raises ``EvidenceSchemaError`` naming the JSON Pointer of the first violation, or naming
    the unsupported keyword when the schema itself goes beyond ``SUPPORTED_KEYWORDS``.
    """
    root = _load_schema() if schema is None else schema
    if not isinstance(root, Mapping):
        raise EvidenceSchemaError("schema must be a JSON object")
    _Validator(root).check(instance, dict(root), ())


def _reject_constant(name: str) -> object:
    raise EvidenceSchemaError(f"non-finite JSON number {name} is not allowed")


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise EvidenceSchemaError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def load_json_strict(data: bytes) -> object:
    """Decode UTF-8 JSON, rejecting duplicate keys, ``NaN``/``Infinity`` and invalid bytes."""
    try:
        text = data.decode("utf-8")
        return json.loads(
            text, parse_constant=_reject_constant, object_pairs_hook=_reject_duplicates
        )
    except UnicodeDecodeError as exc:
        raise EvidenceSchemaError("evidence JSON is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise EvidenceSchemaError(f"malformed evidence JSON: {exc.msg}") from exc


def canonical_json(value: object) -> str:
    """Compact, key-sorted JSON used as the digest input; never emits ``NaN``."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def pretty_json(value: object) -> str:
    """Indented, key-sorted JSON with a trailing newline: the persisted package bytes."""
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


@cache
def _load_schema() -> MappingProxyType[str, object]:
    raw = resources.files("harness.evidence").joinpath(SCHEMA_RESOURCE).read_bytes()
    schema = load_json_strict(raw)
    if type(schema) is not dict:
        raise EvidenceSchemaError("evidence schema must be a JSON object")
    return MappingProxyType(schema)


def evidence_schema() -> dict[str, object]:
    """Return a private deep copy of the committed evidence JSON Schema."""
    return copy.deepcopy(dict(_load_schema()))
