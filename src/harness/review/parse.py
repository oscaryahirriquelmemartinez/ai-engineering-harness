"""Strict, fail-closed extraction of the reviewer verdict (P3-06, ADR 0007 point 4). Pure.

``parse_review_output`` turns one observed reviewer run into a ``ReviewVerdict`` or a
``ReviewRejection``; it never repairs, rewrites or downgrades a verdict. The checks run in
this fixed order and the first failure wins:

1. the run: ``timed_out`` and any other non-``completed`` status, truncated output, a secret
   the run's redaction had to remove, an unclean sandbox, the wrong base, any change to the
   worktree or repository (``worktree_modified``) and a reused session id;
2. the block: exactly one ``BEGIN``/``END`` pair carrying this review's nonce, each alone on
   its line, at most ``MAX_BLOCK_BYTES``;
3. the JSON: ``load_json_strict`` (its ``object_pairs_hook`` rejects duplicate keys; ``NaN``,
   ``Infinity`` and invalid UTF-8 are rejected too), exact key order (justification before
   the verdicts, rationale before each verdict), ``review_verdict.schema.json``;
4. the contract: ``ReviewVerdict`` construction (bounds, ids, per-slot rules, decision table,
   redaction) and ``check_verdict_against_request`` (digest echo, constraint ids, missing
   evidence, failing ``verify.sh``).

Rejection details are fixed strings: no agent output ever reaches them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Final

from harness.evidence.errors import EvidenceSchemaError
from harness.evidence.package import FileChange
from harness.evidence.schema import load_json_strict, validate
from harness.review.model import (
    SLOT_KEY_ORDER,
    VERDICT_KEY_ORDER,
    RejectionReason,
    ReviewContractError,
    ReviewRejection,
    ReviewRequest,
    ReviewVerdict,
    VerdictViolationError,
    check_verdict_against_request,
)
from harness.review.prompt import verdict_begin, verdict_end
from harness.runner.model import AgentRunRecord, RunStatus

__all__ = [
    "MAX_BLOCK_BYTES",
    "VERDICT_SCHEMA_RESOURCE",
    "ReviewerObservation",
    "extract_verdict_block",
    "parse_review_output",
    "parse_verdict_json",
    "verdict_schema",
]

MAX_BLOCK_BYTES: Final[int] = 256 * 1024
"""Largest verdict block accepted (UTF-8 bytes)."""
VERDICT_SCHEMA_RESOURCE: Final[str] = "review_verdict.schema.json"
_DUPLICATE_PREFIX: Final[str] = "duplicate JSON key"


@cache
def _schema() -> MappingProxyType[str, object]:
    raw = resources.files("harness.review").joinpath(VERDICT_SCHEMA_RESOURCE).read_bytes()
    schema = load_json_strict(raw)
    if type(schema) is not dict:  # pragma: no cover - the committed schema is an object
        raise EvidenceSchemaError("review verdict schema must be a JSON object")
    return MappingProxyType(schema)


def verdict_schema() -> dict[str, object]:
    """Return a copy of the committed verdict JSON Schema."""
    return dict(_schema())


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewerObservation:
    """What the harness observed about one reviewer run (already redacted by the runner).

    ``repo_unchanged`` is the reviewer's own check that the repository HEAD and
    ``git status --porcelain`` were identical before and after the run.
    """

    run_id: str
    status: RunStatus
    stdout: str
    output_truncated: bool
    secret_redactions: int
    cleanup_clean: bool
    base_sha: str
    head_after: str | None
    diff: tuple[FileChange, ...]
    repo_unchanged: bool

    def __post_init__(self) -> None:
        """Reject mistyped observations."""
        if type(self.status) is not RunStatus or type(self.stdout) is not str:
            raise TypeError("ReviewerObservation.status/stdout have the wrong type")
        for name in ("output_truncated", "cleanup_clean", "repo_unchanged"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"ReviewerObservation.{name} must be bool")
        if type(self.secret_redactions) is not int or self.secret_redactions < 0:
            raise TypeError("ReviewerObservation.secret_redactions must be an int >= 0")
        if type(self.diff) is not tuple or any(type(c) is not FileChange for c in self.diff):
            raise TypeError("ReviewerObservation.diff must be a tuple of FileChange")

    @classmethod
    def from_record(cls, record: AgentRunRecord, *, repo_unchanged: bool) -> ReviewerObservation:
        """Observe a redacted ``AgentRunRecord``."""
        if type(record) is not AgentRunRecord:
            raise TypeError("from_record needs an AgentRunRecord")
        return cls(
            run_id=record.run_id,
            status=record.status,
            stdout=record.stdout,
            output_truncated=record.stdout_truncated or record.stderr_truncated,
            secret_redactions=record.redactions.secret,
            cleanup_clean=record.cleanup.clean,
            base_sha=record.base_sha,
            head_after=record.head_after,
            diff=record.diff,
            repo_unchanged=repo_unchanged,
        )


def _reject(reason: RejectionReason, detail: str) -> ReviewRejection:
    return ReviewRejection(reason=reason, detail=detail)


def _check_run(
    observation: ReviewerObservation, head_sha: str, prior_sessions: frozenset[str]
) -> ReviewRejection | None:
    status = observation.status
    checks: tuple[tuple[bool, RejectionReason, str], ...] = (
        (status is RunStatus.TIMED_OUT, RejectionReason.TIMED_OUT, "reviewer run timed out"),
        (
            status is not RunStatus.COMPLETED,
            RejectionReason.RUN_FAILED,
            f"reviewer run ended with status {status.value}",
        ),
        (observation.output_truncated, RejectionReason.OUTPUT_TRUNCATED, "output was truncated"),
        (
            observation.secret_redactions > 0,
            RejectionReason.SECRET_IN_OUTPUT,
            "reviewer output contained a secret that had to be redacted",
        ),
        (
            not observation.cleanup_clean,
            RejectionReason.SANDBOX_NOT_CLEAN,
            "reviewer sandbox was not fully removed",
        ),
        (
            observation.base_sha != head_sha,
            RejectionReason.WRONG_BASE,
            "reviewer worktree was not checked out at the package HEAD",
        ),
        (
            observation.head_after != head_sha
            or bool(observation.diff)
            or not observation.repo_unchanged,
            RejectionReason.WORKTREE_MODIFIED,
            "reviewer modified, created or deleted files, or moved HEAD",
        ),
        (
            observation.run_id in prior_sessions,
            RejectionReason.SESSION_REUSE,
            "reviewer run id belongs to an implementer session",
        ),
    )
    for failed, reason, detail in checks:
        if failed:
            return _reject(reason, detail)
    return None


def extract_verdict_block(stdout: str, nonce: str) -> str | ReviewRejection:
    """Return the text between the single nonce-marked ``BEGIN``/``END`` lines."""
    begin, end = verdict_begin(nonce), verdict_end(nonce)
    lines = stdout.split("\n")
    begins = [index for index, line in enumerate(lines) if line.strip() == begin]
    ends = [index for index, line in enumerate(lines) if line.strip() == end]
    if len(begins) > 1 or len(ends) > 1:
        return _reject(RejectionReason.MULTIPLE_VERDICT_BLOCKS, "more than one verdict block")
    if not begins or not ends or ends[0] < begins[0]:
        return _reject(RejectionReason.NO_VERDICT_BLOCK, "no complete verdict block")
    body = "\n".join(lines[begins[0] + 1 : ends[0]])
    if len(body.encode("utf-8")) > MAX_BLOCK_BYTES:
        return _reject(
            RejectionReason.BLOCK_TOO_LARGE, f"verdict block exceeds {MAX_BLOCK_BYTES} bytes"
        )
    return body


def _key_order_ok(keys: Iterable[str], expected: tuple[str, ...]) -> bool | None:
    """``None`` if the key set differs (schema), else whether the order is exact."""
    listed = list(keys)
    if sorted(listed) != sorted(expected):
        return None
    return tuple(listed) == expected


def _decode(body: str) -> dict[str, Any] | ReviewRejection:
    try:
        raw: object = load_json_strict(body.encode("utf-8"))
    except EvidenceSchemaError as exc:
        if str(exc).startswith(_DUPLICATE_PREFIX):
            return _reject(RejectionReason.DUPLICATE_KEY, "verdict JSON repeats a key")
        return _reject(RejectionReason.MALFORMED_JSON, "verdict block is not strict JSON")
    if type(raw) is not dict:
        return _reject(RejectionReason.SCHEMA_VIOLATION, "verdict must be a JSON object")
    return raw


def parse_verdict_json(body: str) -> ReviewVerdict | ReviewRejection:
    """Decode and structurally validate one verdict object (no request-level checks)."""
    raw = _decode(body)
    if isinstance(raw, ReviewRejection):
        return raw
    order: list[bool | None] = [_key_order_ok(raw, VERDICT_KEY_ORDER)]
    for slot in ("spec_compliance", "quality"):
        node = raw.get(slot)
        if type(node) is dict:
            order.append(_key_order_ok(node, SLOT_KEY_ORDER))
    if None not in order and False in order:
        return _reject(
            RejectionReason.KEY_ORDER,
            "the justification and rationales must precede the verdicts and decision",
        )
    try:
        validate(raw, _schema())
    except EvidenceSchemaError:
        return _reject(RejectionReason.SCHEMA_VIOLATION, "verdict violates the JSON schema")
    try:
        return ReviewVerdict.from_dict(raw)
    except VerdictViolationError as exc:
        return _reject(exc.reason, exc.detail)
    except ReviewContractError:
        return _reject(RejectionReason.SCHEMA_VIOLATION, "verdict violates a contract bound")


def parse_review_output(
    observation: ReviewerObservation,
    request: ReviewRequest,
    nonce: str,
    *,
    prior_sessions: frozenset[str] = frozenset(),
) -> ReviewVerdict | ReviewRejection:
    """Return the accepted verdict of one reviewer run, or why it was rejected.

    ``prior_sessions`` are the implementer run ids the reviewer's run id must not repeat;
    the state fingerprints of the package ledger's attempts are added automatically.
    """
    if type(observation) is not ReviewerObservation or type(request) is not ReviewRequest:
        raise TypeError("parse_review_output needs a ReviewerObservation and a ReviewRequest")
    ledger = request.package.evidence.ledger
    sessions = prior_sessions | frozenset(
        attempt.state_fingerprint for attempt in (ledger.attempts if ledger else ())
    )
    rejected = _check_run(observation, request.package.head_sha, sessions)
    if rejected is not None:
        return rejected
    body = extract_verdict_block(observation.stdout, nonce)
    if isinstance(body, ReviewRejection):
        return body
    verdict = parse_verdict_json(body)
    if isinstance(verdict, ReviewRejection):
        return verdict
    try:
        check_verdict_against_request(verdict, request)
    except VerdictViolationError as exc:
        return _reject(exc.reason, exc.detail)
    return verdict
