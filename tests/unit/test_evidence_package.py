"""Unit and golden-file tests for the evidence package and its Markdown summary (P3-04).

The golden files under ``tests/unit/golden/`` pin the exact bytes of a representative
package. They change only when the package contract changes; review such a diff as a
contract change (``schema_version`` and ADR 0005).
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.evidence.errors import EvidenceSchemaError
from harness.evidence.markdown import MARKDOWN_OUTPUT_TAIL_LINES, render_markdown
from harness.evidence.package import (
    MAX_VERIFY_OUTPUT_CHARS,
    CommitEntry,
    EvidenceInputs,
    EvidencePackage,
    FileChange,
    MissingEvidence,
    ReviewSlot,
    ReviewSlotName,
    ReviewVerdict,
    VerifyRun,
    assemble_evidence_package,
    default_review_slots,
    normalize_output,
    parse_interpreter,
)
from harness.evidence.redaction import RedactionCounts, Redactor, find_unredacted
from harness.evidence.schema import canonical_json, load_json_strict, pretty_json, validate
from harness.loop.state import AttemptOutcome, AttemptRecord, LoopLedger, PlanBinding
from harness.policy import evaluate

GOLDEN_DIR = Path(__file__).parent / "golden"
GOLDEN_JSON = GOLDEN_DIR / "evidence_package.json"
GOLDEN_MD = GOLDEN_DIR / "evidence_package.md"

BASE = "1" * 40
C1 = "a" * 40
HEAD = "b" * 40
REPO = "/srv/build/checkout"
TMP_ROOT = "/tmp"  # noqa: S108 - redaction input text; no file is ever opened there
_TOKEN = "ghp_" + "Q" * 36
_EXPECTED_DIGEST_LEN = len("sha256:") + 64


def _receipts() -> tuple[Any, ...]:
    return (
        evaluate(Action.READ_REPOSITORY, AutonomyLevel.EXECUTE_LOCAL),
        evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL),
        evaluate(Action.RUN_LOCAL_TOOLING, AutonomyLevel.EXECUTE_LOCAL),
    )


def _ledger() -> LoopLedger:
    ledger = LoopLedger.new(
        PlanBinding("0004-p3-04-evidence-package", "sha256:" + "c" * 64),
        ("collect", "render"),
        created_at="2026-12-02T10:00:00+00:00",
    )
    attempt = AttemptRecord(
        iteration=1,
        step_id="collect",
        started_at="2026-12-02T10:00:00+00:00",
        finished_at="2026-12-02T10:05:00+00:00",
        outcome=AttemptOutcome.PASSED,
        tokens_used=1200,
        head_sha=C1,
        state_fingerprint="fp-1",
        policy_decisions=_receipts()[:2],
        summary=f"collected; owner dev@example.com; log at {REPO}/out.log",
    )
    return ledger.record_attempt(attempt, updated_at="2026-12-02T10:05:00+00:00")


_OUTPUT = "\n".join(
    [
        "Interpreter: Python 3.12.16",
        f"Verifier BASE: {BASE}",
        "\x1b[32mAll checks passed!\x1b[0m\r",
        f"export GITHUB_TOKEN={_TOKEN}",
        "Traceback (most recent call last):",
        f'  File "{REPO}/src/x.py", line 1, in <module>',
        "    boom()",
        "RuntimeError: boom",
        f"{TMP_ROOT}/verify.Xy12/junit.xml written",
        "tests/unit/test_x.py::test_pipe_|_and_`tick` PASSED",
        "1590 passed in 12.34s",
    ]
)


def _inputs(**overrides: Any) -> EvidenceInputs:
    values: dict[str, Any] = {
        "base_sha": BASE,
        "head_sha": HEAD,
        "commits": (
            CommitEntry(C1, "Add evidence package (P3-04)"),
            CommitEntry(HEAD, "Fix | pipes, `ticks` and @mention <b>html</b>"),
        ),
        "files": (
            FileChange("src/harness/evidence/package.py", 400, 0),
            FileChange("docs/img/diagram.png", None, None),
            FileChange("README.md", 3, 1),
        ),
        "verify": VerifyRun.from_output(
            exit_code=0, output=_OUTPUT, head_sha=HEAD, worktree_clean=True
        ),
        "policy_decisions": _receipts(),
        "ledger": _ledger(),
    }
    values.update(overrides)
    return EvidenceInputs(**values)


def _package(**overrides: Any) -> EvidencePackage:
    return assemble_evidence_package(_inputs(**overrides), redactor=Redactor({REPO: "<repo>"}))


# --- golden files ------------------------------------------------------------------------------


def test_golden_json_is_byte_identical() -> None:
    assert pretty_json(_package().to_dict()) == GOLDEN_JSON.read_text(encoding="utf-8")


def test_golden_markdown_is_byte_identical() -> None:
    assert render_markdown(_package()) == GOLDEN_MD.read_text(encoding="utf-8")


def test_golden_json_parses_back_to_an_equal_package() -> None:
    package = EvidencePackage.from_dict(load_json_strict(GOLDEN_JSON.read_bytes()))
    assert package == _package()


def test_assembly_is_deterministic() -> None:
    first, second = _package(), _package()
    assert first == second
    assert canonical_json(first.to_dict()) == canonical_json(second.to_dict())
    assert render_markdown(first) == render_markdown(second)


# --- contents ----------------------------------------------------------------------------------


def test_package_records_full_shas_and_ordered_commits() -> None:
    package = _package()
    data = package.to_dict()
    assert (data["base_sha"], data["head_sha"]) == (BASE, HEAD)
    assert [commit["sha"] for commit in data["commits"]] == [C1, HEAD]
    assert package.name == "1111111..bbbbbbb"


def test_diff_stat_is_sorted_with_totals_and_binary_rows() -> None:
    stat = _package().to_dict()["diff_stat"]
    assert [row["path"] for row in stat["files"]] == [
        "README.md",
        "docs/img/diagram.png",
        "src/harness/evidence/package.py",
    ]
    assert (stat["files_changed"], stat["insertions"], stat["deletions"]) == (3, 403, 1)
    assert stat["files"][1] == {"path": "docs/img/diagram.png", "added": None, "deleted": None}


def test_verify_section_carries_exit_code_interpreter_and_redacted_output() -> None:
    verify = _package().to_dict()["verify"]
    assert verify["command"] == "scripts/verify.sh"
    assert (verify["exit_code"], verify["passed"]) == (0, True)
    assert verify["interpreter"] == "Python 3.12.16"
    output = verify["output"]
    assert _TOKEN not in output
    assert "GITHUB_TOKEN=[REDACTED:secret]" in output
    assert "[traceback redacted: 1 frame(s)]\nRuntimeError: boom" in output
    assert "<tmp> written" in output
    assert REPO not in output
    assert "\x1b" not in output
    assert "\r" not in output


def test_every_string_is_redacted_with_counts() -> None:
    package = _package()
    data = package.to_dict()
    assert find_unredacted(data) == ()
    assert "dev@example.com" not in canonical_json(data)
    assert REPO not in canonical_json(data)
    assert data["redactions"] == {"secret": 1, "email": 1, "path": 2, "traceback": 1}


def test_policy_decisions_reuse_p3_01_receipts() -> None:
    package = _package()
    assert package.evidence.policy_decisions == _receipts()
    assert package.to_dict()["policy_decisions"] == [d.to_dict() for d in _receipts()]


def test_ledger_excerpt_is_the_p3_03_ledger_with_redacted_summary() -> None:
    ledger = _package().evidence.ledger
    assert ledger is not None
    assert ledger.binding == _ledger().binding
    assert ledger.attempts[0].policy_decisions == _receipts()[:2]
    assert ledger.attempts[0].summary == "collected; owner [REDACTED:email]; log at <repo>/out.log"


def test_missing_evidence_lists_pending_reviews_by_default() -> None:
    assert _package().missing_evidence == (
        MissingEvidence("reviews.quality", "reviewer verdict pending"),
        MissingEvidence("reviews.spec_compliance", "reviewer verdict pending"),
    )


def test_missing_evidence_is_explicit_for_every_absent_input() -> None:
    package = _package(
        commits=(),
        files=(),
        head_sha=BASE,
        verify=None,
        policy_decisions=(),
        ledger=None,
        reviews=(
            ReviewSlot(
                ReviewSlotName.SPEC_COMPLIANCE,
                ReviewVerdict.NOT_EVALUABLE,
                reviewer="reviewer-1",
                cannot_verify=("perf", "docs"),
            ),
            ReviewSlot(ReviewSlotName.QUALITY, ReviewVerdict.PASS, reviewer="reviewer-2"),
        ),
    )
    assert [entry.item for entry in package.missing_evidence] == [
        "commits",
        "ledger",
        "policy_decisions",
        "reviews.spec_compliance",
        "reviews.spec_compliance.cannot_verify",
        "verify",
    ]
    assert package.missing_evidence[4].reason == "reviewer could not verify 2 item(s)"


def test_verify_problems_are_listed_as_missing_evidence() -> None:
    run = VerifyRun.from_output(
        exit_code=1, output="no interpreter line", head_sha=HEAD, worktree_clean=False
    )
    package = _package(verify=run)
    items = {entry.item for entry in package.missing_evidence}
    assert {"verify.interpreter", "verify.worktree_clean"} <= items
    assert package.to_dict()["verify"]["passed"] is False


def test_oversized_output_is_truncated_explicitly_after_redaction() -> None:
    line = "x" * 99 + "\n"
    output = "Interpreter: Python 3.12.16\n" + line * 20_000 + f"TOKEN={_TOKEN}\nlast line\n"
    run = VerifyRun.from_output(exit_code=0, output=output, head_sha=HEAD, worktree_clean=True)
    package = _package(verify=run)
    verify = package.evidence.verify
    assert verify is not None
    assert verify.output_truncated
    assert verify.omitted_chars > 0
    assert len(verify.output) <= MAX_VERIFY_OUTPUT_CHARS + 100
    assert verify.output.startswith("Interpreter: Python 3.12.16\n")
    assert verify.output.endswith("TOKEN=[REDACTED:secret]\nlast line\n")
    assert f"[... {verify.omitted_chars} characters omitted ...]\n" in verify.output
    assert (
        MissingEvidence(
            "verify.output", f"output truncated: {verify.omitted_chars} characters omitted"
        )
        in package.missing_evidence
    )


def test_output_without_newlines_is_still_truncated() -> None:
    output = "y" * (MAX_VERIFY_OUTPUT_CHARS + 10)
    run = VerifyRun.from_output(exit_code=0, output=output, head_sha=HEAD, worktree_clean=True)
    verify = _package(verify=run).evidence.verify
    assert verify is not None
    assert verify.omitted_chars == len(output) - MAX_VERIFY_OUTPUT_CHARS


def test_normalize_output_and_interpreter_parsing() -> None:
    assert normalize_output("a\r\nb\rc\x1b[1;31md\x1b]0;title\x07e\x00f\tg") == "a\nb\ncdef\tg"
    assert parse_interpreter("x\nInterpreter: Python 3.12.16\n") == "Python 3.12.16"
    assert parse_interpreter("Interpreter: Python 3.12.16 extra") is None
    with pytest.raises(TypeError):
        normalize_output(b"x")  # type: ignore[arg-type]


def test_package_digest_covers_the_content() -> None:
    package = _package()
    data = package.to_dict()
    assert data["package_digest"] == package.package_digest
    assert len(package.package_digest) == _EXPECTED_DIGEST_LEN
    other = _package(commits=(CommitEntry(C1, "x"), CommitEntry(HEAD, "y")))
    assert other.package_digest != package.package_digest


# --- parsing untrusted packages ----------------------------------------------------------------


def _tampered(mutate: Any) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(GOLDEN_JSON.read_text(encoding="utf-8"))
    mutate(data)
    return data


def _set(path: tuple[Any, ...], value: object) -> Any:
    def mutate(data: dict[str, Any]) -> None:
        node: Any = data
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value

    return mutate


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (_set(("package_digest",), "sha256:" + "0" * 64), "package_digest"),
        (_set(("commits", 0, "subject"), "changed"), "package_digest"),
        (_set(("missing_evidence",), []), "missing_evidence"),
        (_set(("diff_stat", "insertions"), 1), "canonical"),
        (_set(("verify", "passed"), False), "verify.passed"),
        (_set(("verify", "head_sha"), C1), "attest HEAD"),
        (_set(("verify", "output_truncated"), True), "output_truncated"),
        (_set(("verify", "command"), "make test"), "scripts/verify.sh"),
        (_set(("base_sha",), "HEAD~1"), "does not match"),
        (_set(("head_sha",), C1), "last commit must be HEAD"),
        (_set(("commits",), []), "BASE == HEAD"),
        (_set(("reviews", 0, "slot"), "quality"), "reviews must be exactly"),
        (_set(("reviews", 0, "verdict"), "pass"), "set together"),
        (_set(("reviews", 0, "verdict"), "approve"), "must be one of"),
        (_set(("policy_decisions", 0, "verdict"), "deny"), "P3-01 receipt"),
        (_set(("ledger", "steps"), []), "minItems|at least"),
        (_set(("ledger", "attempts", 0, "iteration"), 2), "P3-03 ledger"),
        (_set(("redactions", "secret"), -1), ">= 0"),
        (_set(("schema_version",), "1"), "must equal"),
        (_set(("unexpected",), 1), "unknown keys"),
        (_set(("commits", 0, "subject"), "leak " + "ghp_" + "Z" * 36), "unredacted"),
        (_set(("diff_stat", "files", 0, "added"), True), "anyOf"),
    ],
)
def test_from_dict_rejects_tampered_packages(mutate: Any, match: str) -> None:
    with pytest.raises(EvidenceSchemaError, match=match):
        EvidencePackage.from_dict(_tampered(mutate))


def test_from_dict_rejects_reordered_files() -> None:
    def mutate(data: dict[str, Any]) -> None:
        data["diff_stat"]["files"].reverse()

    with pytest.raises(EvidenceSchemaError, match="sorted by path"):
        EvidencePackage.from_dict(_tampered(mutate))


def test_from_dict_rejects_duplicate_commits() -> None:
    def mutate(data: dict[str, Any]) -> None:
        data["commits"].insert(0, dict(data["commits"][1]))

    with pytest.raises(EvidenceSchemaError, match="repeat"):
        EvidencePackage.from_dict(_tampered(mutate))


def test_from_dict_rejects_base_in_commits() -> None:
    def mutate(data: dict[str, Any]) -> None:
        data["commits"].insert(0, {"sha": BASE, "subject": "base"})

    with pytest.raises(EvidenceSchemaError, match="must not include BASE"):
        EvidencePackage.from_dict(_tampered(mutate))


def test_from_dict_rejects_non_objects() -> None:
    with pytest.raises(EvidenceSchemaError, match="expected type"):
        EvidencePackage.from_dict([])


# --- direct construction is validated too ------------------------------------------------------


def test_constructor_rejects_a_wrong_missing_list() -> None:
    package = _package()
    with pytest.raises(EvidenceSchemaError, match="missing_evidence"):
        dataclasses.replace(package, missing_evidence=())


def test_constructor_rejects_unredacted_strings() -> None:
    package = _package()
    leaky = dataclasses.replace(
        package.evidence, commits=(CommitEntry(C1, "a"), CommitEntry(HEAD, f"x {_TOKEN}"))
    )
    with pytest.raises(EvidenceSchemaError, match="unredacted"):
        dataclasses.replace(package, evidence=leaky)


@pytest.mark.parametrize(
    "evidence_change",
    [
        {"commits": [CommitEntry(C1, "a")]},
        {"files": (object(),)},
        {"policy_decisions": ("allow",)},
        {"verify": "ok"},
        {"ledger": {}},
    ],
)
def test_constructor_rejects_wrong_component_types(evidence_change: dict[str, Any]) -> None:
    package = _package()
    with pytest.raises(EvidenceSchemaError, match="must be"):
        dataclasses.replace(
            package, evidence=dataclasses.replace(package.evidence, **evidence_change)
        )


def test_constructor_rejects_wrong_container_types() -> None:
    package = _package()
    with pytest.raises(EvidenceSchemaError, match="EvidenceInputs"):
        dataclasses.replace(package, evidence=package.evidence.body_dict())  # type: ignore[arg-type]
    with pytest.raises(EvidenceSchemaError, match="RedactionCounts"):
        dataclasses.replace(package, redactions=package.redactions.to_dict())  # type: ignore[arg-type]


def test_assemble_requires_inputs() -> None:
    with pytest.raises(TypeError, match="EvidenceInputs"):
        assemble_evidence_package({})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("factory", "match"),
    [
        (lambda: CommitEntry("HEAD", "x"), "full lowercase hex"),
        (lambda: CommitEntry("A" * 40, "x"), "full lowercase hex"),
        (lambda: FileChange("", 1, 1), "non-empty"),
        (lambda: FileChange("a", 1, None), "both"),
        (lambda: FileChange("a", -1, 0), ">= 0"),
        (
            lambda: VerifyRun(True, None, HEAD, True, ""),
            "exit_code",
        ),
        (lambda: VerifyRun(0, "", HEAD, True, ""), "interpreter"),
        (lambda: VerifyRun(0, None, HEAD, 1, ""), "bools"),  # type: ignore[arg-type]
        (lambda: VerifyRun(0, None, HEAD, True, "", True, 0), "truncated"),
        (lambda: ReviewSlot("quality"), "ReviewSlotName"),  # type: ignore[arg-type]
        (lambda: ReviewSlot(ReviewSlotName.QUALITY, "pass", "r"), "ReviewVerdict"),  # type: ignore[arg-type]
        (lambda: ReviewSlot(ReviewSlotName.QUALITY, reviewer="r"), "together"),
        (lambda: ReviewSlot(ReviewSlotName.QUALITY, findings=["x"]), "tuple"),  # type: ignore[arg-type]
        (lambda: ReviewSlot(ReviewSlotName.QUALITY, cannot_verify=("",)), "non-empty"),
        (lambda: MissingEvidence("", "r"), "non-empty"),
    ],
)
def test_component_constructors_fail_closed(factory: Any, match: str) -> None:
    with pytest.raises(EvidenceSchemaError, match=match):
        factory()


def test_default_review_slots_are_pending_in_fixed_order() -> None:
    slots = default_review_slots()
    assert [slot.slot for slot in slots] == list(ReviewSlotName)
    assert all(slot.verdict is None and slot.reviewer is None for slot in slots)


def test_redaction_counts_add_and_total() -> None:
    total = RedactionCounts(secret=1, path=2) + RedactionCounts(email=3, traceback=4)
    assert total == RedactionCounts(1, 3, 2, 4)
    assert total.total == 10  # noqa: PLR2004


def test_full_package_validates_against_the_schema() -> None:
    validate(_package().to_dict())


# --- markdown ----------------------------------------------------------------------------------


def test_markdown_never_lets_untrusted_text_out_of_code_spans() -> None:
    markdown = render_markdown(_package())
    assert "``Fix \\| pipes" not in markdown  # pipes escaped only inside table cells
    assert "`` Fix | pipes, `ticks` and @mention <b>html</b> ``" not in markdown
    assert "``Fix | pipes, `ticks` and @mention <b>html</b>``" in markdown
    for line in markdown.splitlines():
        if "@mention" in line:
            assert line.endswith("``")


def test_markdown_lists_missing_evidence_even_when_empty() -> None:
    reviews = (
        ReviewSlot(ReviewSlotName.SPEC_COMPLIANCE, ReviewVerdict.PASS, reviewer="r1"),
        ReviewSlot(ReviewSlotName.QUALITY, ReviewVerdict.FAIL, reviewer="r2", findings=("x",)),
    )
    markdown = render_markdown(_package(reviews=reviews))
    assert "### Missing evidence (0)\n\nNone.\n" in markdown
    assert "| `quality` | `fail` | `r2` | 1 | 0 |" in markdown


def test_markdown_covers_absent_sections() -> None:
    markdown = render_markdown(
        _package(commits=(), files=(), head_sha=BASE, verify=None, policy_decisions=(), ledger=None)
    )
    assert "Not run." in markdown
    assert "Not supplied." in markdown
    assert "### Commits (0)\n\nNone." in markdown
    assert "<details>" not in markdown


def test_markdown_quotes_only_the_output_tail_in_a_safe_fence() -> None:
    body = "\n".join(f"line {i} ```" for i in range(100))
    run = VerifyRun.from_output(exit_code=2, output=body, head_sha=HEAD, worktree_clean=True)
    markdown = render_markdown(_package(verify=run))
    assert f"last {MARKDOWN_OUTPUT_TAIL_LINES} of 100 line(s)" in markdown
    assert "line 39 ```" not in markdown
    assert "````text\nline 40 ```" in markdown
    assert "**FAILED**" in markdown


def test_render_markdown_requires_a_package() -> None:
    with pytest.raises(TypeError, match="EvidencePackage"):
        render_markdown({})  # type: ignore[arg-type]
