"""Typed contracts of the independent reviewer (P3-06, ADR 0007). Pure: no I/O.

Every value here is immutable and valid by construction. ``ReviewVerdict.__post_init__``
enforces the per-slot rules and the decision table of ADR 0007 point 4, and
``check_verdict_against_request`` adds the rules that need the reviewed evidence package
(digest echo, constraint ids, missing evidence, failing ``verify.sh``). A violation raises
``VerdictViolationError`` carrying the ``RejectionReason`` the parser reports; the harness never
rewrites a verdict.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from harness.agents import CliBinary
from harness.evidence.package import EvidencePackage, MissingEvidence, ReviewSlotName
from harness.evidence.package import ReviewVerdict as SlotVerdict
from harness.evidence.redaction import find_unredacted
from harness.evidence.schema import canonical_json
from harness.runner.model import RUN_ID_PATTERN

__all__ = [
    "BLOCKING_SEVERITIES",
    "MAX_CANNOT_VERIFY",
    "MAX_CONSTRAINTS",
    "MAX_FINDINGS",
    "REVIEWER_BINARIES",
    "VERDICT_KEY_ORDER",
    "VERDICT_SCHEMA_VERSION",
    "BindingConstraint",
    "CannotVerifyItem",
    "EvidenceRef",
    "FindingCategory",
    "FindingSeverity",
    "ImplementerProfile",
    "IndependenceError",
    "IndependencePolicy",
    "RejectionReason",
    "ReviewContractError",
    "ReviewDecision",
    "ReviewError",
    "ReviewFinding",
    "ReviewRejection",
    "ReviewRequest",
    "ReviewRequestError",
    "ReviewStatus",
    "ReviewVerdict",
    "ReviewerProfile",
    "SlotAssessment",
    "SlotVerdict",
    "VerdictViolationError",
    "check_independence",
    "check_verdict_against_request",
    "is_record_id",
]

VERDICT_SCHEMA_VERSION: Final[str] = "1"
"""``schema_version`` of the reviewer's JSON verdict."""
VERDICT_KEY_ORDER: Final[tuple[str, ...]] = (
    "schema_version",
    "package_digest",
    "justification",
    "spec_compliance",
    "quality",
    "findings",
    "cannot_verify",
    "decision",
)
"""Exact key order of the verdict object: the justification precedes every verdict."""
SLOT_KEY_ORDER: Final[tuple[str, ...]] = ("rationale", "verdict")
"""Exact key order of each slot assessment: the rationale precedes the verdict."""
REVIEWER_BINARIES: Final[frozenset[CliBinary]] = frozenset({CliBinary.CLAUDE, CliBinary.CODEX})
"""Binaries with a cataloged read-only mode; ``gemini`` has none in v1 (ADR 0007 section 6)."""
MAX_CONSTRAINTS: Final[int] = 50
MAX_CONSTRAINT_CHARS: Final[int] = 2_000
MAX_JUSTIFICATION_CHARS: Final[int] = 20_000
MAX_RATIONALE_CHARS: Final[int] = 8_000
MAX_FINDINGS: Final[int] = 200
MAX_CANNOT_VERIFY: Final[int] = 100
MAX_MESSAGE_CHARS: Final[int] = 4_000
MAX_ITEM_CHARS: Final[int] = 500
MAX_REASON_CHARS: Final[int] = 2_000
MAX_PATH_CHARS: Final[int] = 512
MAX_LINE: Final[int] = 10_000_000
MAX_TURNS: Final[int] = 50
DEFAULT_MAX_TURNS: Final[int] = 20

_CONSTRAINT_ID: Final[re.Pattern[str]] = re.compile(r"C[1-9][0-9]{0,2}")
_FINDING_ID: Final[re.Pattern[str]] = re.compile(r"F[1-9][0-9]{0,2}")
_DIGEST: Final[re.Pattern[str]] = re.compile(r"sha256:[0-9a-f]{64}")
_MODEL: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


class ReviewError(Exception):
    """Base class of reviewer errors; messages never hold agent output."""


class ReviewContractError(ReviewError, ValueError):
    """A reviewer contract value is mistyped, out of bounds or malformed."""


class ReviewRequestError(ReviewError):
    """A review request cannot be built or rendered (refused before any process starts)."""


class IndependenceError(ReviewError):
    """The reviewer profile is not independent of the implementer profile."""


class ReviewDecision(StrEnum):
    """The reviewer's decision vocabulary (``approve``/``edit``/``reject``/``respond``)."""

    APPROVE = "approve"
    EDIT = "edit"
    REJECT = "reject"
    RESPOND = "respond"


class FindingSeverity(StrEnum):
    """Finding severity; ``critical`` and ``important`` are blocking."""

    CRITICAL = "critical"
    IMPORTANT = "important"
    MINOR = "minor"


BLOCKING_SEVERITIES: Final[frozenset[FindingSeverity]] = frozenset(
    {FindingSeverity.CRITICAL, FindingSeverity.IMPORTANT}
)


class FindingCategory(StrEnum):
    """What kind of problem a finding reports."""

    SPEC_GAP = "spec_gap"
    DEFECT = "defect"
    TEST_GAP = "test_gap"
    SECURITY = "security"
    MAINTAINABILITY = "maintainability"
    PROMPT_INJECTION = "prompt_injection"
    OTHER = "other"


class EvidenceRef(StrEnum):
    """Where the reviewer saw the evidence for a finding: a data block or the worktree."""

    CONSTRAINTS = "constraints"
    PACKAGE = "package"
    COMMITS = "commits"
    DIFF_STAT = "diff_stat"
    VERIFY = "verify"
    POLICY_DECISIONS = "policy_decisions"
    LEDGER = "ledger"
    MISSING_EVIDENCE = "missing_evidence"
    WORKTREE = "worktree"


class RejectionReason(StrEnum):
    """Why a review produced no accepted verdict; every failure maps to exactly one."""

    INDEPENDENCE_VIOLATION = "independence_violation"
    WORKTREE_NOT_READY = "worktree_not_ready"
    PROMPT_TOO_LARGE = "prompt_too_large"
    INVOCATION_DENIED = "invocation_denied"
    RUNNER_ERROR = "runner_error"
    TIMED_OUT = "timed_out"
    RUN_FAILED = "run_failed"
    OUTPUT_TRUNCATED = "output_truncated"
    SECRET_IN_OUTPUT = "secret_in_output"  # noqa: S105
    SANDBOX_NOT_CLEAN = "sandbox_not_clean"
    WRONG_BASE = "wrong_base"
    WORKTREE_MODIFIED = "worktree_modified"
    SESSION_REUSE = "session_reuse"
    NO_VERDICT_BLOCK = "no_verdict_block"
    MULTIPLE_VERDICT_BLOCKS = "multiple_verdict_blocks"
    BLOCK_TOO_LARGE = "block_too_large"
    DUPLICATE_KEY = "duplicate_key"
    MALFORMED_JSON = "malformed_json"
    KEY_ORDER = "key_order"
    SCHEMA_VIOLATION = "schema_violation"
    DIGEST_MISMATCH = "digest_mismatch"
    UNKNOWN_CONSTRAINT = "unknown_constraint"
    INCONSISTENT_DECISION = "inconsistent_decision"
    PASS_WITH_MISSING_EVIDENCE = "pass_with_missing_evidence"  # noqa: S105
    APPROVE_WITH_FAILING_VERIFY = "approve_with_failing_verify"
    UNREDACTED_CONTENT = "unredacted_content"


class ReviewStatus(StrEnum):
    """Whether a review produced an accepted verdict."""

    ACCEPTED = "accepted"
    REJECTED_OUTPUT = "rejected_output"


class VerdictViolationError(ReviewError):
    """A reviewer verdict breaks the contract; ``reason`` is the rejection to report."""

    def __init__(self, reason: RejectionReason, detail: str) -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason
        self.detail = detail


def _text(value: object, name: str, maximum: int) -> str:
    if type(value) is not str or not value.strip() or len(value) > maximum:
        raise ReviewContractError(f"{name} must be a non-blank str of at most {maximum} chars")
    return value


def _tuple_of(value: object, item_type: type[object], name: str, maximum: int) -> None:
    if type(value) is not tuple or any(type(item) is not item_type for item in value):
        raise ReviewContractError(f"{name} must be a tuple of {item_type.__name__}")
    if len(value) > maximum:
        raise ReviewContractError(f"{name} holds more than {maximum} items")


def _enum(value: object, enum_type: type[StrEnum], name: str) -> None:
    if type(value) is not enum_type:
        raise ReviewContractError(f"{name} must be a {enum_type.__name__}")


def is_record_id(value: object) -> bool:
    """Whether ``value`` is a safe record or run id: exactly 32 lowercase hex characters.

    The fixed alphabet excludes ``/``, ``\\``, ``.`` and every other character a path could
    use to leave ``evidence/reviews/``.
    """
    return (
        type(value) is str
        and "/" not in value
        and "\\" not in value
        and ".." not in value
        and RUN_ID_PATTERN.fullmatch(value) is not None
    )


def _sha256(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class BindingConstraint:
    """One binding constraint of the specification the change must satisfy."""

    id: str
    text: str

    def __post_init__(self) -> None:
        """Require a ``C<n>`` id and redacted, bounded text."""
        if type(self.id) is not str or _CONSTRAINT_ID.fullmatch(self.id) is None:
            raise ReviewContractError("constraint.id must look like C1..C999")
        _text(self.text, "constraint.text", MAX_CONSTRAINT_CHARS)
        if find_unredacted(self.text):
            raise ReviewContractError("constraint.text holds unredacted sensitive content")

    def to_dict(self) -> dict[str, str]:
        """JSON form."""
        return {"id": self.id, "text": self.text}


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewRequest:
    """The only input of a review: the P3-04 package and the binding constraints.

    It deliberately has no other field, so no implementer history, transcript or reasoning
    can reach the reviewer. Both review slots must still be pending, so the reviewer never
    sees an earlier verdict.
    """

    package: EvidencePackage
    constraints: tuple[BindingConstraint, ...]

    def __post_init__(self) -> None:
        """Reject a non-package, reviewed slots and missing or misnumbered constraints."""
        if type(self.package) is not EvidencePackage:
            raise ReviewRequestError("ReviewRequest.package must be an EvidencePackage")
        for slot in self.package.evidence.reviews:
            if slot.verdict is not None or slot.findings or slot.cannot_verify:
                raise ReviewRequestError("both review slots of the package must be pending")
        if type(self.constraints) is not tuple or any(
            type(item) is not BindingConstraint for item in self.constraints
        ):
            raise ReviewRequestError("ReviewRequest.constraints must be BindingConstraint")
        if not 1 <= len(self.constraints) <= MAX_CONSTRAINTS:
            raise ReviewRequestError(f"a review needs 1..{MAX_CONSTRAINTS} binding constraints")
        expected = [f"C{index}" for index in range(1, len(self.constraints) + 1)]
        if [item.id for item in self.constraints] != expected:
            raise ReviewRequestError("constraint ids must be C1..Cn in order")

    @property
    def constraint_ids(self) -> frozenset[str]:
        """Every constraint id of the request."""
        return frozenset(item.id for item in self.constraints)

    @property
    def blocking_missing_evidence(self) -> tuple[MissingEvidence, ...]:
        """Missing evidence other than the pending review slots themselves."""
        return tuple(
            entry
            for entry in self.package.missing_evidence
            if not entry.item.startswith("reviews.")
        )

    @property
    def verify_passed(self) -> bool:
        """Whether the package holds a ``verify.sh`` run that exited 0."""
        verify = self.package.evidence.verify
        return verify is not None and verify.passed

    @property
    def request_digest(self) -> str:
        """``sha256:`` over the package digest and the constraints."""
        return _sha256(
            {
                "package_digest": self.package.package_digest,
                "constraints": [item.to_dict() for item in self.constraints],
            }
        )


def _check_path(path: object) -> None:
    if path is None:
        return
    if type(path) is not str or not path or len(path) > MAX_PATH_CHARS:
        raise ReviewContractError(f"finding.path must be a str of 1..{MAX_PATH_CHARS} chars")
    parts = path.replace("\\", "/").split("/")
    if path.startswith(("/", "\\")) or ".." in parts or _CONTROL.search(path):
        raise ReviewContractError("finding.path must be relative, without '..' or controls")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewFinding:
    """One structured reviewer finding."""

    id: str
    slot: ReviewSlotName
    severity: FindingSeverity
    category: FindingCategory
    constraint_id: str | None
    path: str | None
    line: int | None
    evidence_ref: EvidenceRef
    message: str

    def __post_init__(self) -> None:
        """Validate every field; a spec finding must cite a constraint."""
        if type(self.id) is not str or _FINDING_ID.fullmatch(self.id) is None:
            raise ReviewContractError("finding.id must look like F1..F999")
        _enum(self.slot, ReviewSlotName, "finding.slot")
        _enum(self.severity, FindingSeverity, "finding.severity")
        _enum(self.category, FindingCategory, "finding.category")
        _enum(self.evidence_ref, EvidenceRef, "finding.evidence_ref")
        if self.constraint_id is not None and (
            type(self.constraint_id) is not str
            or _CONSTRAINT_ID.fullmatch(self.constraint_id) is None
        ):
            raise ReviewContractError("finding.constraint_id must look like C1..C999 or be null")
        if self.slot is ReviewSlotName.SPEC_COMPLIANCE and self.constraint_id is None:
            raise ReviewContractError("a spec_compliance finding must cite a constraint_id")
        _check_path(self.path)
        if self.line is not None and (
            type(self.line) is not int or not 1 <= self.line <= MAX_LINE or self.path is None
        ):
            raise ReviewContractError("finding.line must be an int >= 1 and requires a path")
        _text(self.message, "finding.message", MAX_MESSAGE_CHARS)

    @property
    def blocking(self) -> bool:
        """Whether the finding blocks approval."""
        return self.severity in BLOCKING_SEVERITIES

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        return {
            "id": self.id,
            "slot": self.slot.value,
            "severity": self.severity.value,
            "category": self.category.value,
            "constraint_id": self.constraint_id,
            "path": self.path,
            "line": self.line,
            "evidence_ref": self.evidence_ref.value,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ReviewFinding:
        """Build from schema-validated JSON."""
        return cls(
            id=raw["id"],
            slot=ReviewSlotName(raw["slot"]),
            severity=FindingSeverity(raw["severity"]),
            category=FindingCategory(raw["category"]),
            constraint_id=raw["constraint_id"],
            path=raw["path"],
            line=raw["line"],
            evidence_ref=EvidenceRef(raw["evidence_ref"]),
            message=raw["message"],
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CannotVerifyItem:
    """Something the reviewer could not verify; any item blocks approval."""

    slot: ReviewSlotName
    item: str
    reason: str

    def __post_init__(self) -> None:
        """Validate every field."""
        _enum(self.slot, ReviewSlotName, "cannot_verify.slot")
        _text(self.item, "cannot_verify.item", MAX_ITEM_CHARS)
        _text(self.reason, "cannot_verify.reason", MAX_REASON_CHARS)

    def to_dict(self) -> dict[str, str]:
        """JSON form."""
        return {"slot": self.slot.value, "item": self.item, "reason": self.reason}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CannotVerifyItem:
        """Build from schema-validated JSON."""
        return cls(slot=ReviewSlotName(raw["slot"]), item=raw["item"], reason=raw["reason"])


@dataclass(frozen=True, slots=True, kw_only=True)
class SlotAssessment:
    """One mandatory verdict with the rationale written before it."""

    slot: ReviewSlotName
    rationale: str
    verdict: SlotVerdict

    def __post_init__(self) -> None:
        """Validate every field."""
        _enum(self.slot, ReviewSlotName, "assessment.slot")
        _text(self.rationale, "assessment.rationale", MAX_RATIONALE_CHARS)
        _enum(self.verdict, SlotVerdict, "assessment.verdict")

    def to_dict(self) -> dict[str, str]:
        """JSON form, rationale first."""
        return {"rationale": self.rationale, "verdict": self.verdict.value}


def _violation(reason: RejectionReason, detail: str) -> VerdictViolationError:
    return VerdictViolationError(reason, detail)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewVerdict:
    """The reviewer's structured verdict; valid by construction (ADR 0007 point 4).

    ``schema_version`` is fixed. Construction raises ``ReviewContractError`` for malformed
    values and ``VerdictViolationError`` when the verdicts, findings, ``cannot_verify`` items and
    decision contradict each other.
    """

    package_digest: str
    justification: str
    spec_compliance: SlotAssessment
    quality: SlotAssessment
    findings: tuple[ReviewFinding, ...]
    cannot_verify: tuple[CannotVerifyItem, ...]
    decision: ReviewDecision
    schema_version: str = VERDICT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        """Check structure, then the per-slot rules and the decision table."""
        if self.schema_version != VERDICT_SCHEMA_VERSION:
            raise ReviewContractError("verdict.schema_version is not supported")
        if type(self.package_digest) is not str or _DIGEST.fullmatch(self.package_digest) is None:
            raise ReviewContractError("verdict.package_digest must be sha256:<64 hex>")
        _text(self.justification, "verdict.justification", MAX_JUSTIFICATION_CHARS)
        for name, expected in (
            ("spec_compliance", ReviewSlotName.SPEC_COMPLIANCE),
            ("quality", ReviewSlotName.QUALITY),
        ):
            assessment = getattr(self, name)
            if type(assessment) is not SlotAssessment or assessment.slot is not expected:
                raise ReviewContractError(f"verdict.{name} must be the {expected} assessment")
        _tuple_of(self.findings, ReviewFinding, "verdict.findings", MAX_FINDINGS)
        _tuple_of(self.cannot_verify, CannotVerifyItem, "verdict.cannot_verify", MAX_CANNOT_VERIFY)
        _enum(self.decision, ReviewDecision, "verdict.decision")
        if [finding.id for finding in self.findings] != [
            f"F{index}" for index in range(1, len(self.findings) + 1)
        ]:
            raise ReviewContractError("finding ids must be F1..Fn in order")
        self._check_slots()
        self._check_decision()
        if find_unredacted(self.to_dict()):
            raise _violation(
                RejectionReason.UNREDACTED_CONTENT, "verdict holds unredacted sensitive content"
            )

    @property
    def assessments(self) -> tuple[SlotAssessment, SlotAssessment]:
        """Both assessments, spec compliance first."""
        return (self.spec_compliance, self.quality)

    def _check_slots(self) -> None:
        for assessment in self.assessments:
            slot = assessment.slot
            blocking = any(f.blocking for f in self.findings if f.slot is slot)
            unverified = any(item.slot is slot for item in self.cannot_verify)
            verdict = assessment.verdict
            if verdict is SlotVerdict.FAIL and not blocking:
                raise _violation(
                    RejectionReason.INCONSISTENT_DECISION,
                    f"{slot} fails without a blocking finding",
                )
            if verdict is SlotVerdict.PASS and (blocking or unverified):
                raise _violation(
                    RejectionReason.INCONSISTENT_DECISION,
                    f"{slot} passes with a blocking finding or a cannot_verify item",
                )
            if verdict is SlotVerdict.NOT_EVALUABLE and not unverified:
                raise _violation(
                    RejectionReason.INCONSISTENT_DECISION,
                    f"{slot} is not_evaluable without a cannot_verify item",
                )

    def _check_decision(self) -> None:
        verdicts = {assessment.verdict for assessment in self.assessments}
        failed = SlotVerdict.FAIL in verdicts
        not_evaluable = SlotVerdict.NOT_EVALUABLE in verdicts
        unverified = bool(self.cannot_verify)
        allowed: dict[ReviewDecision, bool] = {
            ReviewDecision.APPROVE: verdicts == {SlotVerdict.PASS} and not unverified,
            ReviewDecision.EDIT: failed and not not_evaluable,
            ReviewDecision.REJECT: failed,
            ReviewDecision.RESPOND: not_evaluable or unverified,
        }
        if not allowed[self.decision]:
            raise _violation(
                RejectionReason.INCONSISTENT_DECISION,
                f"decision {self.decision} contradicts the verdicts and cannot_verify items",
            )

    @property
    def digest(self) -> str:
        """``sha256:`` over the canonical JSON form."""
        return _sha256(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        """JSON form in the contract's key order."""
        return {
            "schema_version": self.schema_version,
            "package_digest": self.package_digest,
            "justification": self.justification,
            "spec_compliance": self.spec_compliance.to_dict(),
            "quality": self.quality.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
            "cannot_verify": [item.to_dict() for item in self.cannot_verify],
            "decision": self.decision.value,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ReviewVerdict:
        """Build from schema-validated JSON (see ``harness.review.parse``)."""

        def assessment(slot: ReviewSlotName) -> SlotAssessment:
            node = raw[slot.value]
            return SlotAssessment(
                slot=slot, rationale=node["rationale"], verdict=SlotVerdict(node["verdict"])
            )

        return cls(
            schema_version=raw["schema_version"],
            package_digest=raw["package_digest"],
            justification=raw["justification"],
            spec_compliance=assessment(ReviewSlotName.SPEC_COMPLIANCE),
            quality=assessment(ReviewSlotName.QUALITY),
            findings=tuple(ReviewFinding.from_dict(item) for item in raw["findings"]),
            cannot_verify=tuple(CannotVerifyItem.from_dict(item) for item in raw["cannot_verify"]),
            decision=ReviewDecision(raw["decision"]),
        )


def check_verdict_against_request(verdict: ReviewVerdict, request: ReviewRequest) -> None:
    """Apply the rules that need the reviewed package, or raise ``VerdictViolationError``.

    In order: the digest echo must match; every cited constraint must exist; missing
    evidence forbids any ``pass``; a failing ``verify.sh`` forbids ``approve``.
    """
    if type(verdict) is not ReviewVerdict or type(request) is not ReviewRequest:
        raise TypeError("check_verdict_against_request needs a ReviewVerdict and ReviewRequest")
    if verdict.package_digest != request.package.package_digest:
        raise _violation(RejectionReason.DIGEST_MISMATCH, "package_digest echo does not match")
    known = request.constraint_ids
    if any(f.constraint_id is not None and f.constraint_id not in known for f in verdict.findings):
        raise _violation(RejectionReason.UNKNOWN_CONSTRAINT, "a finding cites an unknown id")
    if request.blocking_missing_evidence and any(
        assessment.verdict is SlotVerdict.PASS for assessment in verdict.assessments
    ):
        raise _violation(
            RejectionReason.PASS_WITH_MISSING_EVIDENCE,
            "missing evidence makes a slot not_evaluable, never pass",
        )
    if verdict.decision is ReviewDecision.APPROVE and not request.verify_passed:
        raise _violation(
            RejectionReason.APPROVE_WITH_FAILING_VERIFY, "approve needs a passing verify.sh run"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewRejection:
    """Why a review has no accepted verdict; ``detail`` is fixed text, never agent output."""

    reason: RejectionReason
    detail: str

    def __post_init__(self) -> None:
        """Validate both fields."""
        _enum(self.reason, RejectionReason, "rejection.reason")
        _text(self.detail, "rejection.detail", MAX_REASON_CHARS)

    def to_dict(self) -> dict[str, str]:
        """JSON form."""
        return {"reason": self.reason.value, "detail": self.detail}


def _check_model(model: object, owner: str) -> None:
    if model is not None and (type(model) is not str or _MODEL.fullmatch(model) is None):
        raise ReviewContractError(f"{owner}.model must match [A-Za-z0-9][A-Za-z0-9._:-]{{0,63}}")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewerProfile:
    """Which CLI and model review; only binaries with a read-only mode are allowed."""

    binary: CliBinary
    model: str | None = None
    max_turns: int = DEFAULT_MAX_TURNS

    def __post_init__(self) -> None:
        """Require a reviewer binary, a safe model name and a bounded turn count."""
        if type(self.binary) is not CliBinary or self.binary not in REVIEWER_BINARIES:
            raise ReviewContractError("reviewer binary must be claude or codex (read-only modes)")
        _check_model(self.model, "reviewer")
        if type(self.max_turns) is not int or not 1 <= self.max_turns <= MAX_TURNS:
            raise ReviewContractError(f"reviewer.max_turns must be an int in 1..{MAX_TURNS}")

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        return {"binary": self.binary.value, "model": self.model, "max_turns": self.max_turns}


@dataclass(frozen=True, slots=True, kw_only=True)
class ImplementerProfile:
    """The implementer the reviewer must be independent of, and its run ids."""

    binary: CliBinary
    model: str | None = None
    run_ids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Validate the binary, model and run ids."""
        if type(self.binary) is not CliBinary:
            raise ReviewContractError("implementer.binary must be a CliBinary")
        _check_model(self.model, "implementer")
        if type(self.run_ids) is not frozenset or not all(map(is_record_id, self.run_ids)):
            raise ReviewContractError("implementer.run_ids must be a frozenset of run ids")


@dataclass(frozen=True, slots=True, kw_only=True)
class IndependencePolicy:
    """How different the reviewer must be from the implementer (ADR 0007 section 6).

    The session is always separate. ``require_distinct_profile`` additionally refuses the
    same ``(binary, model)`` pair; ``require_distinct_binary`` refuses the same binary.
    """

    require_distinct_profile: bool = True
    require_distinct_binary: bool = False

    def __post_init__(self) -> None:
        """Require bool flags."""
        if type(self.require_distinct_profile) is not bool or (
            type(self.require_distinct_binary) is not bool
        ):
            raise ReviewContractError("IndependencePolicy flags must be bool")


def check_independence(
    reviewer: ReviewerProfile, implementer: ImplementerProfile, policy: IndependencePolicy
) -> None:
    """Raise ``IndependenceError`` unless ``reviewer`` satisfies ``policy``."""
    if (
        type(reviewer) is not ReviewerProfile
        or type(implementer) is not ImplementerProfile
        or type(policy) is not IndependencePolicy
    ):
        raise TypeError("check_independence needs the two profiles and an IndependencePolicy")
    if policy.require_distinct_binary and reviewer.binary is implementer.binary:
        raise IndependenceError("the reviewer must use a different binary than the implementer")
    if policy.require_distinct_profile and (reviewer.binary, reviewer.model) == (
        implementer.binary,
        implementer.model,
    ):
        raise IndependenceError("the reviewer must use a different binary or model")


NonceSource = Callable[[], str]
"""Returns a fresh 32-hex nonce for one review prompt."""
