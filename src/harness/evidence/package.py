"""Typed, validated, redacted evidence package for one change (P3-04, ADR 0005).

An ``EvidencePackage`` is immutable and can only exist in a valid state: ``__post_init__``
validates its JSON form against ``evidence.schema.json``, rejects any string the default
``Redactor`` would still change, rebuilds every P3-01 receipt with
``harness.loop.state.decision_from_dict`` and the P3-03 ledger with ``LoopLedger.from_dict``,
checks every derived field, and recomputes ``package_digest``. ``missing_evidence`` must equal
``derive_missing_evidence(...)`` exactly, so absent evidence can never be silently omitted.

``assemble_evidence_package`` is the pure constructor used by the collector and the golden
tests: it redacts every string, truncates oversized ``verify.sh`` output explicitly, derives
the missing-evidence list and seals the digest. It performs no I/O and reads no clock.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

from harness.evidence.errors import EvidenceSchemaError
from harness.evidence.redaction import RedactionCounts, Redactor, find_unredacted
from harness.evidence.schema import EVIDENCE_SCHEMA_VERSION, canonical_json, validate
from harness.loop.state import LedgerError, LoopLedger, decision_from_dict
from harness.policy import Decision

__all__ = [
    "DIGEST_PREFIX",
    "MAX_VERIFY_OUTPUT_CHARS",
    "VERIFY_COMMAND",
    "VERIFY_OUTPUT_HEAD_CHARS",
    "CommitEntry",
    "EvidenceInputs",
    "EvidencePackage",
    "FileChange",
    "MissingEvidence",
    "ReviewSlot",
    "ReviewSlotName",
    "ReviewVerdict",
    "VerifyRun",
    "assemble_evidence_package",
    "default_review_slots",
    "derive_missing_evidence",
    "is_commit_sha",
    "normalize_output",
    "parse_interpreter",
]

VERIFY_COMMAND: Final[str] = "scripts/verify.sh"
"""The only command whose output an evidence package attests."""
MAX_VERIFY_OUTPUT_CHARS: Final[int] = 1_000_000
"""Longest redacted ``verify.sh`` output kept whole; longer output is truncated explicitly."""
VERIFY_OUTPUT_HEAD_CHARS: Final[int] = 100_000
"""Characters kept from the start of truncated output; the rest of the budget keeps the end."""
DIGEST_PREFIX: Final[str] = "sha256:"

_SHA: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def is_commit_sha(value: object) -> bool:
    """Whether ``value`` is a full lowercase SHA-1 or SHA-256 object id."""
    return type(value) is str and _SHA.fullmatch(value) is not None


_INTERPRETER_LINE: Final[re.Pattern[str]] = re.compile(r"^Interpreter: (Python \S+)$", re.M)
_ANSI: Final[re.Pattern[str]] = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)", re.DOTALL
)
_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _fail(message: str) -> EvidenceSchemaError:
    return EvidenceSchemaError(message)


def _require_sha(value: object, field_name: str) -> str:
    if not is_commit_sha(value):
        raise _fail(f"{field_name} must be a full lowercase hex commit id")
    return str(value)


def _require_text(value: object, field_name: str, *, allow_empty: bool = False) -> str:
    if type(value) is not str or (not allow_empty and not value):
        raise _fail(f"{field_name} must be a {'' if allow_empty else 'non-empty '}str")
    return value


def _require_count(value: object, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise _fail(f"{field_name} must be an int >= 0")
    return value


def _require_texts(value: object, field_name: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise _fail(f"{field_name} must be a tuple of str")
    return tuple(_require_text(item, f"{field_name}[]") for item in value)


def normalize_output(text: str) -> str:
    """Normalize newlines to ``\\n`` and strip ANSI escapes and other control characters."""
    if type(text) is not str:
        raise TypeError("output must be a str")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL.sub("", _ANSI.sub("", text))


def parse_interpreter(output: str) -> str | None:
    """Return the ``Python X.Y.Z`` that ``verify.sh`` reported, or ``None`` if absent."""
    match = _INTERPRETER_LINE.search(output)
    return match.group(1) if match else None


@dataclass(frozen=True, slots=True)
class CommitEntry:
    """One commit in ``BASE..HEAD``: full object id and subject line (no author identity)."""

    sha: str
    subject: str

    def __post_init__(self) -> None:
        _require_sha(self.sha, "commit.sha")
        _require_text(self.subject, "commit.subject", allow_empty=True)

    def to_dict(self) -> dict[str, Any]:
        """JSON form of the commit."""
        return {"sha": self.sha, "subject": self.subject}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CommitEntry:
        """Build from schema-validated JSON."""
        return cls(sha=raw["sha"], subject=raw["subject"])


@dataclass(frozen=True, slots=True)
class FileChange:
    """``git diff --numstat`` row; ``added`` and ``deleted`` are both ``None`` for binaries."""

    path: str
    added: int | None
    deleted: int | None

    def __post_init__(self) -> None:
        _require_text(self.path, "file.path")
        if (self.added is None) != (self.deleted is None):
            raise _fail("file.added and file.deleted must both be counts or both be null")
        if self.added is not None:
            _require_count(self.added, "file.added")
            _require_count(self.deleted, "file.deleted")

    @property
    def binary(self) -> bool:
        """Whether git reported the file as binary (no line counts)."""
        return self.added is None

    def to_dict(self) -> dict[str, Any]:
        """JSON form of the row."""
        return {"path": self.path, "added": self.added, "deleted": self.deleted}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> FileChange:
        """Build from schema-validated JSON."""
        return cls(path=raw["path"], added=raw["added"], deleted=raw["deleted"])


def _diff_stat_dict(files: tuple[FileChange, ...]) -> dict[str, Any]:
    return {
        "files": [change.to_dict() for change in files],
        "files_changed": len(files),
        "insertions": sum(change.added or 0 for change in files),
        "deletions": sum(change.deleted or 0 for change in files),
    }


@dataclass(frozen=True, slots=True)
class VerifyRun:
    """Captured ``scripts/verify.sh`` run: exit code, interpreter and full (redacted) output.

    ``head_sha`` is the commit checked out when the script ran and ``worktree_clean`` whether
    the working tree matched it. ``output_truncated``/``omitted_chars`` record any explicit
    truncation done by ``assemble_evidence_package``; they are never set silently.
    """

    exit_code: int
    interpreter: str | None
    head_sha: str
    worktree_clean: bool
    output: str
    output_truncated: bool = False
    omitted_chars: int = 0

    def __post_init__(self) -> None:
        if type(self.exit_code) is not int:
            raise _fail("verify.exit_code must be an int")
        if self.interpreter is not None:
            _require_text(self.interpreter, "verify.interpreter")
        _require_sha(self.head_sha, "verify.head_sha")
        if type(self.worktree_clean) is not bool or type(self.output_truncated) is not bool:
            raise _fail("verify.worktree_clean and verify.output_truncated must be bools")
        _require_text(self.output, "verify.output", allow_empty=True)
        _require_count(self.omitted_chars, "verify.omitted_chars")
        if self.output_truncated != (self.omitted_chars > 0):
            raise _fail("verify.output_truncated must be true exactly when chars were omitted")

    @property
    def passed(self) -> bool:
        """``verify.sh`` exited 0."""
        return self.exit_code == 0

    @classmethod
    def from_output(
        cls, *, exit_code: int, output: str, head_sha: str, worktree_clean: bool
    ) -> VerifyRun:
        """Normalize raw ``verify.sh`` output and read its ``Interpreter:`` line."""
        text = normalize_output(output)
        return cls(
            exit_code=exit_code,
            interpreter=parse_interpreter(text),
            head_sha=head_sha,
            worktree_clean=worktree_clean,
            output=text,
        )

    def to_dict(self) -> dict[str, Any]:
        """JSON form of the run, including the derived ``passed`` flag."""
        return {
            "command": VERIFY_COMMAND,
            "exit_code": self.exit_code,
            "passed": self.passed,
            "interpreter": self.interpreter,
            "head_sha": self.head_sha,
            "worktree_clean": self.worktree_clean,
            "output": self.output,
            "output_truncated": self.output_truncated,
            "omitted_chars": self.omitted_chars,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VerifyRun:
        """Build from schema-validated JSON; ``passed`` must agree with ``exit_code``."""
        run = cls(
            exit_code=raw["exit_code"],
            interpreter=raw["interpreter"],
            head_sha=raw["head_sha"],
            worktree_clean=raw["worktree_clean"],
            output=raw["output"],
            output_truncated=raw["output_truncated"],
            omitted_chars=raw["omitted_chars"],
        )
        if raw["passed"] is not run.passed:
            raise _fail("verify.passed contradicts verify.exit_code")
        return run


class ReviewSlotName(StrEnum):
    """The two mandatory reviewer verdicts (P3-06): spec compliance, then quality."""

    SPEC_COMPLIANCE = "spec_compliance"
    QUALITY = "quality"


class ReviewVerdict(StrEnum):
    """Reviewer verdict; missing evidence makes a change ``NOT_EVALUABLE``, never a pass."""

    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    NOT_EVALUABLE = "not_evaluable"


@dataclass(frozen=True, slots=True)
class ReviewSlot:
    """A reviewer verdict slot; ``verdict is None`` means the review is still pending."""

    slot: ReviewSlotName
    verdict: ReviewVerdict | None = None
    reviewer: str | None = None
    findings: tuple[str, ...] = ()
    cannot_verify: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.slot) is not ReviewSlotName:
            raise _fail("review.slot must be a ReviewSlotName")
        if self.verdict is not None and type(self.verdict) is not ReviewVerdict:
            raise _fail("review.verdict must be a ReviewVerdict or None")
        if self.reviewer is not None:
            _require_text(self.reviewer, "review.reviewer")
        if (self.verdict is None) != (self.reviewer is None):
            raise _fail("review.verdict and review.reviewer must be set together")
        _require_texts(self.findings, "review.findings")
        _require_texts(self.cannot_verify, "review.cannot_verify")

    def to_dict(self) -> dict[str, Any]:
        """JSON form of the slot."""
        return {
            "slot": self.slot.value,
            "verdict": None if self.verdict is None else self.verdict.value,
            "reviewer": self.reviewer,
            "findings": list(self.findings),
            "cannot_verify": list(self.cannot_verify),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ReviewSlot:
        """Build from schema-validated JSON."""
        return cls(
            slot=ReviewSlotName(raw["slot"]),
            verdict=None if raw["verdict"] is None else ReviewVerdict(raw["verdict"]),
            reviewer=raw["reviewer"],
            findings=tuple(raw["findings"]),
            cannot_verify=tuple(raw["cannot_verify"]),
        )


def default_review_slots() -> tuple[ReviewSlot, ...]:
    """Both mandatory slots, pending, in their fixed order."""
    return tuple(ReviewSlot(slot=name) for name in ReviewSlotName)


@dataclass(frozen=True, slots=True, order=True)
class MissingEvidence:
    """One piece of evidence the package does not contain, and why."""

    item: str
    reason: str

    def __post_init__(self) -> None:
        _require_text(self.item, "missing_evidence.item")
        _require_text(self.reason, "missing_evidence.reason")

    def to_dict(self) -> dict[str, str]:
        """JSON form of the entry."""
        return {"item": self.item, "reason": self.reason}


def derive_missing_evidence(
    *,
    commits: Sequence[CommitEntry],
    verify: VerifyRun | None,
    policy_decisions: Sequence[Decision],
    ledger: LoopLedger | None,
    reviews: Sequence[ReviewSlot],
) -> tuple[MissingEvidence, ...]:
    """Return every absent or incomplete piece of evidence, sorted by ``item``."""
    missing: list[MissingEvidence] = []
    if not commits:
        missing.append(MissingEvidence("commits", "no commits between BASE and HEAD"))
    if verify is None:
        missing.append(MissingEvidence("verify", f"{VERIFY_COMMAND} was not run for HEAD"))
    else:
        if verify.interpreter is None:
            missing.append(
                MissingEvidence("verify.interpreter", "verify output has no 'Interpreter:' line")
            )
        if verify.output_truncated:
            missing.append(
                MissingEvidence(
                    "verify.output",
                    f"output truncated: {verify.omitted_chars} characters omitted",
                )
            )
        if not verify.worktree_clean:
            missing.append(
                MissingEvidence(
                    "verify.worktree_clean",
                    "working tree had uncommitted changes, so the output may not reflect HEAD",
                )
            )
    if not policy_decisions:
        missing.append(MissingEvidence("policy_decisions", "no P3-01 decision receipts"))
    if ledger is None:
        missing.append(MissingEvidence("ledger", "no P3-03 loop ledger supplied"))
    for review in reviews:
        key = f"reviews.{review.slot.value}"
        if review.verdict is None:
            missing.append(MissingEvidence(key, "reviewer verdict pending"))
        elif review.verdict is ReviewVerdict.NOT_EVALUABLE:
            missing.append(MissingEvidence(key, "reviewer marked the change not evaluable"))
        if review.cannot_verify:
            missing.append(
                MissingEvidence(
                    f"{key}.cannot_verify",
                    f"reviewer could not verify {len(review.cannot_verify)} item(s)",
                )
            )
    return tuple(sorted(missing))


def _digest(content: dict[str, Any]) -> str:
    payload = canonical_json(content).encode("utf-8")
    return DIGEST_PREFIX + hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class EvidenceInputs:
    """Evidence gathered for ``BASE..HEAD`` before redaction: the input of assembly."""

    base_sha: str
    head_sha: str
    commits: tuple[CommitEntry, ...] = ()
    files: tuple[FileChange, ...] = ()
    verify: VerifyRun | None = None
    policy_decisions: tuple[Decision, ...] = ()
    ledger: LoopLedger | None = None
    reviews: tuple[ReviewSlot, ...] = field(default_factory=default_review_slots)

    def body_dict(self) -> dict[str, Any]:
        """JSON form of the gathered evidence, in the package layout."""
        return {
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "commits": [commit.to_dict() for commit in self.commits],
            "diff_stat": _diff_stat_dict(self.files),
            "verify": None if self.verify is None else self.verify.to_dict(),
            "policy_decisions": [decision.to_dict() for decision in self.policy_decisions],
            "ledger": None if self.ledger is None else self.ledger.to_dict(),
            "reviews": [review.to_dict() for review in self.reviews],
        }

    @classmethod
    def from_body_dict(cls, raw: dict[str, Any]) -> EvidenceInputs:
        """Rebuild from a structurally valid body, reusing the P3-01 and P3-03 parsers."""
        try:
            decisions = tuple(decision_from_dict(item) for item in raw["policy_decisions"])
            ledger = None if raw["ledger"] is None else LoopLedger.from_dict(raw["ledger"])
        except LedgerError as exc:
            raise _fail(f"invalid P3-01 receipt or P3-03 ledger: {exc}") from exc
        return cls(
            base_sha=raw["base_sha"],
            head_sha=raw["head_sha"],
            commits=tuple(CommitEntry.from_dict(item) for item in raw["commits"]),
            files=tuple(FileChange.from_dict(item) for item in raw["diff_stat"]["files"]),
            verify=None if raw["verify"] is None else VerifyRun.from_dict(raw["verify"]),
            policy_decisions=decisions,
            ledger=ledger,
            reviews=tuple(ReviewSlot.from_dict(item) for item in raw["reviews"]),
        )


@dataclass(frozen=True, slots=True)
class EvidencePackage:
    """Deterministic, redacted evidence bundle for ``BASE..HEAD``; valid by construction.

    ``package_digest`` is computed from the content, never stored, so a constructed package
    cannot disagree with its digest; ``from_dict`` rejects input whose digest differs.
    """

    evidence: EvidenceInputs
    missing_evidence: tuple[MissingEvidence, ...]
    redactions: RedactionCounts
    schema_version: str = EVIDENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        self._check_components()
        content = self.content_dict()
        validate({**content, "package_digest": _digest(content)})
        leaks = find_unredacted(content)
        if leaks:
            raise _fail(f"unredacted sensitive content at {list(leaks)}")
        self._check_invariants()

    def _check_components(self) -> None:
        evidence = self.evidence
        if type(evidence) is not EvidenceInputs:
            raise _fail("evidence must be EvidenceInputs")
        checks: tuple[tuple[object, type[object], str], ...] = (
            (evidence.commits, CommitEntry, "commits"),
            (evidence.files, FileChange, "files"),
            (evidence.policy_decisions, Decision, "policy_decisions"),
            (evidence.reviews, ReviewSlot, "reviews"),
            (self.missing_evidence, MissingEvidence, "missing_evidence"),
        )
        for value, item_type, name in checks:
            if type(value) is not tuple or any(type(item) is not item_type for item in value):
                raise _fail(f"{name} must be a tuple of {item_type.__name__}")
        if evidence.verify is not None and type(evidence.verify) is not VerifyRun:
            raise _fail("verify must be a VerifyRun or None")
        if evidence.ledger is not None and type(evidence.ledger) is not LoopLedger:
            raise _fail("ledger must be a LoopLedger or None")
        if type(self.redactions) is not RedactionCounts:
            raise _fail("redactions must be RedactionCounts")

    def _check_invariants(self) -> None:
        evidence = self.evidence
        shas = [commit.sha for commit in evidence.commits]
        if len(set(shas)) != len(shas):
            raise _fail("commits must not repeat a commit id")
        if evidence.base_sha in shas:
            raise _fail("commits must not include BASE")
        if shas and shas[-1] != evidence.head_sha:
            raise _fail("the last commit must be HEAD")
        if not shas and evidence.base_sha != evidence.head_sha:
            raise _fail("an empty commit list requires BASE == HEAD")
        paths = [change.path for change in evidence.files]
        if paths != sorted(set(paths)):
            raise _fail("diff_stat.files must be sorted by path without duplicates")
        if evidence.verify is not None and evidence.verify.head_sha != evidence.head_sha:
            raise _fail("verify.head_sha must equal head_sha: the run must attest HEAD")
        slots = tuple(review.slot for review in evidence.reviews)
        if slots != tuple(ReviewSlotName):
            raise _fail(f"reviews must be exactly {[slot.value for slot in ReviewSlotName]}")
        if self.missing_evidence != _derive_for(evidence):
            raise _fail("missing_evidence must list exactly the derived missing evidence")

    @property
    def base_sha(self) -> str:
        """Full object id of BASE (recorded, never ``HEAD~1``)."""
        return self.evidence.base_sha

    @property
    def head_sha(self) -> str:
        """Full object id of HEAD."""
        return self.evidence.head_sha

    @property
    def name(self) -> str:
        """``<base7>..<head7>``: the stem of the package files."""
        return f"{self.base_sha[:7]}..{self.head_sha[:7]}"

    @property
    def package_digest(self) -> str:
        """``sha256:<hex>`` of ``canonical_json(content_dict())``."""
        return _digest(self.content_dict())

    def content_dict(self) -> dict[str, Any]:
        """JSON form without ``package_digest``: the exact input of the digest."""
        return {
            "schema_version": self.schema_version,
            **self.evidence.body_dict(),
            "missing_evidence": [entry.to_dict() for entry in self.missing_evidence],
            "redactions": self.redactions.to_dict(),
        }

    def to_dict(self) -> dict[str, Any]:
        """Full JSON form, including ``package_digest``."""
        content = self.content_dict()
        return {**content, "package_digest": _digest(content)}

    @classmethod
    def from_dict(cls, raw: object) -> EvidencePackage:
        """Parse untrusted decoded JSON, failing closed with ``EvidenceSchemaError``.

        Beyond the schema, the input must be canonical: re-serializing the parsed package
        must reproduce ``raw`` exactly, digest included.
        """
        validate(raw)
        if type(raw) is not dict:  # pragma: no cover - the schema requires an object
            raise _fail("evidence package must be a JSON object")
        package = cls(
            evidence=EvidenceInputs.from_body_dict(raw),
            missing_evidence=tuple(
                MissingEvidence(item=entry["item"], reason=entry["reason"])
                for entry in raw["missing_evidence"]
            ),
            redactions=RedactionCounts(**raw["redactions"]),
            schema_version=raw["schema_version"],
        )
        if package.package_digest != raw["package_digest"]:
            raise _fail("package_digest does not match the package content")
        if package.to_dict() != raw:
            raise _fail("evidence package is not in canonical form")
        return package


def _derive_for(evidence: EvidenceInputs) -> tuple[MissingEvidence, ...]:
    return derive_missing_evidence(
        commits=evidence.commits,
        verify=evidence.verify,
        policy_decisions=evidence.policy_decisions,
        ledger=evidence.ledger,
        reviews=evidence.reviews,
    )


def _truncate(output: str) -> tuple[str, int]:
    if len(output) <= MAX_VERIFY_OUTPUT_CHARS:
        return output, 0
    head_end = output.rfind("\n", 0, VERIFY_OUTPUT_HEAD_CHARS) + 1 or VERIFY_OUTPUT_HEAD_CHARS
    tail_start = len(output) - (MAX_VERIFY_OUTPUT_CHARS - head_end)
    newline = output.find("\n", tail_start)
    tail_start = newline + 1 if newline != -1 else tail_start
    omitted = tail_start - head_end
    marker = f"[... {omitted} characters omitted ...]\n"
    return output[:head_end] + marker + output[tail_start:], omitted


def assemble_evidence_package(
    evidence: EvidenceInputs, *, redactor: Redactor | None = None
) -> EvidencePackage:
    """Redact, truncate, derive missing evidence and build the package; pure, deterministic.

    Every string is redacted before anything else, so truncation can never split a secret
    into an unrecognizable fragment. ``files`` are sorted by path here. Raises
    ``EvidenceSchemaError`` when the result would violate the evidence contract.
    """
    if type(evidence) is not EvidenceInputs:
        raise TypeError("evidence must be EvidenceInputs")
    active = redactor if redactor is not None else Redactor()
    ordered = dataclasses.replace(
        evidence, files=tuple(sorted(evidence.files, key=lambda change: change.path))
    )
    redacted_body, counts = active.redact_tree(ordered.body_dict())
    if type(redacted_body) is not dict:  # pragma: no cover - redact_tree keeps the shape
        raise _fail("redaction changed the package shape")
    redacted = EvidenceInputs.from_body_dict(redacted_body)
    if redacted.verify is not None:
        output, omitted = _truncate(redacted.verify.output)
        redacted = dataclasses.replace(
            redacted,
            verify=dataclasses.replace(
                redacted.verify,
                output=output,
                output_truncated=omitted > 0,
                omitted_chars=omitted,
            ),
        )
    return EvidencePackage(
        evidence=redacted, missing_evidence=_derive_for(redacted), redactions=counts
    )
