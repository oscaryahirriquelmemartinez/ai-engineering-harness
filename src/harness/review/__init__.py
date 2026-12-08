"""Independent reviewer: agents audit agents (P3-06, ADR 0007).

- ``harness.review.model``: ``ReviewRequest``, ``ReviewVerdict``, ``ReviewFinding`` and the
  decision table; pure.
- ``harness.review.prompt``: deterministic prompt with nonce-fenced, passive evidence; pure.
- ``harness.review.parse``: strict, fail-closed extraction of the verdict; pure.
- ``harness.review.apply``: fills the P3-04 review slots (schema v2); pure.
- ``harness.review.record``: ``ReviewRecord`` and its atomic write to ``evidence/reviews/``.
- ``harness.review.reviewer``: ``IndependentReviewer`` over the P3-05 ``AgentRunner``.
- ``harness.review.gate``: ``ReviewGatedStepExecutor`` and the capped fix loop.
"""

from harness.review.apply import apply_verdict, format_cannot_verify, format_finding, reviewer_label
from harness.review.gate import (
    APPROVE_PREFIX,
    EDIT_PREFIX,
    ESCALATED_PREFIX,
    MAX_FIX_ROUNDS,
    FixAwareExecutor,
    FixBrief,
    Reviewer,
    ReviewGatedStepExecutor,
    render_fix_brief,
)
from harness.review.model import (
    REVIEWER_BINARIES,
    VERDICT_SCHEMA_VERSION,
    BindingConstraint,
    CannotVerifyItem,
    EvidenceRef,
    FindingCategory,
    FindingSeverity,
    ImplementerProfile,
    IndependenceError,
    IndependencePolicy,
    RejectionReason,
    ReviewContractError,
    ReviewDecision,
    ReviewerProfile,
    ReviewError,
    ReviewFinding,
    ReviewRejection,
    ReviewRequest,
    ReviewRequestError,
    ReviewStatus,
    ReviewVerdict,
    SlotAssessment,
    SlotVerdict,
    VerdictViolationError,
    check_independence,
    check_verdict_against_request,
)
from harness.review.parse import (
    MAX_BLOCK_BYTES,
    ReviewerObservation,
    extract_verdict_block,
    parse_review_output,
    parse_verdict_json,
    unwrap_result_envelope,
)
from harness.review.prompt import PROMPT_BUDGET_CHARS, render_review_prompt
from harness.review.record import (
    REVIEW_RECORD_SCHEMA_VERSION,
    REVIEWS_DIR,
    ReviewRecord,
    load_review_record,
    write_review_record,
)
from harness.review.reviewer import (
    IndependentReviewer,
    ReviewerConfig,
    ReviewOutcome,
    build_reviewer_argv,
)

__all__ = [
    "APPROVE_PREFIX",
    "EDIT_PREFIX",
    "ESCALATED_PREFIX",
    "MAX_BLOCK_BYTES",
    "MAX_FIX_ROUNDS",
    "PROMPT_BUDGET_CHARS",
    "REVIEWER_BINARIES",
    "REVIEWS_DIR",
    "REVIEW_RECORD_SCHEMA_VERSION",
    "VERDICT_SCHEMA_VERSION",
    "BindingConstraint",
    "CannotVerifyItem",
    "EvidenceRef",
    "FindingCategory",
    "FindingSeverity",
    "FixAwareExecutor",
    "FixBrief",
    "ImplementerProfile",
    "IndependenceError",
    "IndependencePolicy",
    "IndependentReviewer",
    "RejectionReason",
    "ReviewContractError",
    "ReviewDecision",
    "ReviewError",
    "ReviewFinding",
    "ReviewGatedStepExecutor",
    "ReviewOutcome",
    "ReviewRecord",
    "ReviewRejection",
    "ReviewRequest",
    "ReviewRequestError",
    "ReviewStatus",
    "ReviewVerdict",
    "Reviewer",
    "ReviewerConfig",
    "ReviewerObservation",
    "ReviewerProfile",
    "SlotAssessment",
    "SlotVerdict",
    "VerdictViolationError",
    "apply_verdict",
    "build_reviewer_argv",
    "check_independence",
    "check_verdict_against_request",
    "extract_verdict_block",
    "format_cannot_verify",
    "format_finding",
    "load_review_record",
    "parse_review_output",
    "parse_verdict_json",
    "render_fix_brief",
    "render_review_prompt",
    "reviewer_label",
    "unwrap_result_envelope",
    "write_review_record",
]
