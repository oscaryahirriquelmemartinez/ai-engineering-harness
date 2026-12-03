"""Unit tests for the evidence JSON Schema and its strict stdlib validator (P3-04)."""

from __future__ import annotations

from typing import Any

import pytest

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.evidence.errors import EvidenceSchemaError
from harness.evidence.redaction import REDACTION_KINDS
from harness.evidence.schema import (
    SUPPORTED_KEYWORDS,
    canonical_json,
    evidence_schema,
    load_json_strict,
    pretty_json,
    validate,
)
from harness.loop.state import AttemptOutcome, AttemptRecord, LoopLedger, PlanBinding, StepRecord
from harness.policy import evaluate


def _keywords(node: object) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(key)
            if key in {"properties", "$defs"} and isinstance(value, dict):
                for child in value.values():
                    found |= _keywords(child)
            else:
                found |= _keywords(value)
    elif isinstance(node, list):
        for item in node:
            found |= _keywords(item)
    return found


def _defs() -> dict[str, Any]:
    defs = evidence_schema()["$defs"]
    assert isinstance(defs, dict)
    return defs


def _required(name: str) -> set[str]:
    required = _defs()[name]["required"]
    assert isinstance(required, list)
    return set(required)


def test_schema_uses_only_supported_keywords() -> None:
    assert _keywords(dict(evidence_schema())) <= SUPPORTED_KEYWORDS


def test_schema_declares_draft_2020_12() -> None:
    assert evidence_schema()["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_decision_schema_matches_policy_decision_to_dict() -> None:
    decision = evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL)
    assert _required("decision") == set(decision.to_dict())
    validate(decision.to_dict(), {"$defs": _defs(), "$ref": "#/$defs/decision"})


def test_ledger_schema_matches_loop_ledger_to_dict() -> None:
    receipt = evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL)
    attempt = AttemptRecord(
        iteration=1,
        step_id="s1",
        started_at="2026-12-01T10:00:00+00:00",
        finished_at="2026-12-01T10:01:00+00:00",
        outcome=AttemptOutcome.FAILED,
        tokens_used=3,
        head_sha="abc",
        state_fingerprint="fp",
        policy_decisions=(receipt,),
    )
    ledger = LoopLedger(
        binding=PlanBinding("p", "h"),
        steps=(StepRecord("s1"),),
        created_at="2026-12-01T10:00:00+00:00",
        updated_at="2026-12-01T10:00:00+00:00",
    ).record_attempt(attempt, updated_at="2026-12-01T10:01:00+00:00")
    data = ledger.to_dict()
    assert _required("ledger") == set(data)
    assert _required("step") == set(data["steps"][0])
    assert _required("attempt") == set(data["attempts"][0])
    validate(data, {"$defs": _defs(), "$ref": "#/$defs/ledger"})


def test_redactions_schema_matches_redaction_kinds() -> None:
    assert _required("redactions") == set(REDACTION_KINDS)


@pytest.mark.parametrize(
    ("schema", "value"),
    [
        ({"type": "integer"}, True),
        ({"type": "integer"}, 1.0),
        ({"type": "number"}, float("nan")),
        ({"type": "number"}, False),
        ({"type": "boolean"}, 0),
        ({"type": "string"}, None),
        ({"type": "array"}, (1,)),
        ({"type": "object"}, {1: "x"}),
        ({"type": "null"}, 0),
        ({"type": ["string", "null"]}, 1),
        ({"const": 1}, True),
        ({"const": "1"}, 1),
        ({"enum": [None, "a"]}, "b"),
        ({"enum": [1]}, True),
        ({"minLength": 2}, "a"),
        ({"pattern": "^a+$"}, "ab"),
        ({"minimum": 0}, -1),
        ({"minItems": 1}, []),
        ({"maxItems": 1}, [1, 2]),
        ({"items": {"type": "string"}}, ["a", 1]),
        ({"required": ["a"]}, {}),
        ({"properties": {"a": {}}, "additionalProperties": False}, {"b": 1}),
        ({"properties": {"a": {"type": "string"}}}, {"a": 1}),
        ({"anyOf": [{"type": "null"}, {"type": "string"}]}, 1),
    ],
)
def test_validate_rejects(schema: dict[str, Any], value: object) -> None:
    with pytest.raises(EvidenceSchemaError):
        validate(value, schema)


@pytest.mark.parametrize(
    ("schema", "value"),
    [
        ({"type": "integer"}, 1),
        ({"type": "number"}, 1.5),
        ({"type": "number"}, 2),
        ({"type": ["string", "null"]}, None),
        ({"const": [1, {"a": True}]}, [1, {"a": True}]),
        ({"enum": [None, "a"]}, None),
        ({"pattern": "^a+$"}, "aaa"),
        ({"anyOf": [{"type": "null"}, {"type": "string"}]}, "x"),
        ({"properties": {"a": {"type": "string"}}}, {"a": "x", "b": 1}),
    ],
)
def test_validate_accepts(schema: dict[str, Any], value: object) -> None:
    validate(value, schema)


def test_validate_reports_json_pointer() -> None:
    schema = {"properties": {"a/b": {"items": {"type": "string"}}}}
    with pytest.raises(EvidenceSchemaError, match=r"^/a~1b/1: "):
        validate({"a/b": ["x", 2]}, schema)


@pytest.mark.parametrize(
    "schema",
    [
        {"format": "date-time"},
        {"type": "decimal"},
        {"$ref": "http://example.invalid/schema"},
        {"$ref": "#/$defs/absent"},
        {"additionalProperties": {"type": "string"}},
        {"enum": "a"},
        {"anyOf": []},
        {"pattern": 1},
        {"$defs": []},
    ],
)
def test_validate_fails_closed_on_unsupported_schema(schema: dict[str, Any]) -> None:
    with pytest.raises(EvidenceSchemaError):
        validate("x", schema)


@pytest.mark.parametrize(
    ("data", "match"),
    [
        (b'{"a": 1, "a": 2}', "duplicate JSON key"),
        (b'{"a": NaN}', "non-finite"),
        (b'{"a": Infinity}', "non-finite"),
        (b"\xff", "UTF-8"),
        (b"{", "malformed"),
    ],
)
def test_load_json_strict_rejects(data: bytes, match: str) -> None:
    with pytest.raises(EvidenceSchemaError, match=match):
        load_json_strict(data)


def test_json_encodings_are_deterministic() -> None:
    value = {"b": [1, "é"], "a": None}
    assert canonical_json(value) == '{"a":null,"b":[1,"é"]}'
    assert pretty_json(value) == '{\n  "a": null,\n  "b": [\n    1,\n    "é"\n  ]\n}\n'
    with pytest.raises(ValueError, match="JSON compliant"):
        canonical_json({"x": float("inf")})
