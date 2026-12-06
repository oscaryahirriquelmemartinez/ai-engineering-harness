"""Review records: the full structured outcome of one review (P3-06, ADR 0007 point 5).

A ``ReviewRecord`` (schema 1.0.0) is written to ``evidence/reviews/<record_id>.json``. The
record id is the reviewer's run id, or a fresh random id for a review refused before any
process started. It must be exactly 32 lowercase hex characters, so it can hold no ``/``,
``\\`` or ``..``; the target must pass the P3-02 path gate, and the real path of the
directory must be exactly ``<repo>/evidence/reviews`` (no symlink may redirect it). The file
is written atomically by ``harness.runner.capture.write_json_atomic`` (``mkstemp`` in the
same directory, mode 0600, ``fsync``, ``os.replace``). A record holding anything the
redactor would change cannot be constructed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from harness.agents import CliBinary
from harness.autonomy import AutonomyLevel
from harness.evidence.errors import EvidenceSchemaError
from harness.evidence.redaction import find_unredacted
from harness.evidence.schema import load_json_strict, validate
from harness.path_gate import evaluate_path_edit
from harness.policy import POLICY_VERSION, Verdict
from harness.review.model import (
    RejectionReason,
    ReviewContractError,
    ReviewerProfile,
    ReviewError,
    ReviewRejection,
    ReviewStatus,
    ReviewVerdict,
    is_record_id,
)
from harness.review.parse import verdict_schema
from harness.runner.capture import write_json_atomic

__all__ = [
    "REVIEWS_DIR",
    "REVIEW_RECORD_SCHEMA_VERSION",
    "ReviewRecord",
    "load_review_record",
    "review_record_path",
    "write_review_record",
]

REVIEW_RECORD_SCHEMA_VERSION: Final[str] = "1.0.0"
REVIEWS_DIR: Final[Path] = Path("evidence") / "reviews"
"""Where review records are written, relative to the repository root."""
_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "policy_version",
        "record_id",
        "run_id",
        "status",
        "rejection",
        "package_digest",
        "request_digest",
        "reviewed_package_digest",
        "nonce",
        "prompt_sha256",
        "reviewer",
        "verdict",
        "tokens_used",
        "run_status",
    }
)


def _optional_id(value: object, name: str) -> None:
    if value is not None and not is_record_id(value):
        raise ReviewContractError(f"ReviewRecord.{name} must be 32 lowercase hex or null")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewRecord:
    """Redacted receipt of one review; ``ACCEPTED`` exactly when a verdict was accepted."""

    record_id: str
    run_id: str | None
    status: ReviewStatus
    rejection: ReviewRejection | None
    package_digest: str
    request_digest: str
    reviewed_package_digest: str | None
    nonce: str | None
    prompt_sha256: str | None
    reviewer: ReviewerProfile
    verdict: ReviewVerdict | None
    tokens_used: int
    run_status: str | None

    def __post_init__(self) -> None:
        """Reject inconsistent or unredacted records."""
        if not is_record_id(self.record_id):
            raise ReviewContractError("ReviewRecord.record_id must be 32 lowercase hex")
        _optional_id(self.run_id, "run_id")
        _optional_id(self.nonce, "nonce")
        if self.run_id is not None and self.run_id != self.record_id:
            raise ReviewContractError("ReviewRecord.record_id must equal the run id")
        if type(self.status) is not ReviewStatus or type(self.reviewer) is not ReviewerProfile:
            raise ReviewContractError("ReviewRecord.status/reviewer have the wrong type")
        if type(self.tokens_used) is not int or self.tokens_used < 0:
            raise ReviewContractError("ReviewRecord.tokens_used must be an int >= 0")
        accepted = self.status is ReviewStatus.ACCEPTED
        if accepted != (
            type(self.verdict) is ReviewVerdict
            and self.rejection is None
            and self.reviewed_package_digest is not None
            and self.run_id is not None
        ):
            raise ReviewContractError("an accepted record needs a verdict, a run and no rejection")
        if not accepted and (type(self.rejection) is not ReviewRejection or self.verdict):
            raise ReviewContractError("a rejected record needs a rejection and no verdict")
        leaks = find_unredacted(self.to_dict())
        if leaks:
            raise ReviewContractError(f"ReviewRecord holds unredacted text at {list(leaks)}")

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        return {
            "schema_version": REVIEW_RECORD_SCHEMA_VERSION,
            "policy_version": POLICY_VERSION,
            "record_id": self.record_id,
            "run_id": self.run_id,
            "status": self.status.value,
            "rejection": None if self.rejection is None else self.rejection.to_dict(),
            "package_digest": self.package_digest,
            "request_digest": self.request_digest,
            "reviewed_package_digest": self.reviewed_package_digest,
            "nonce": self.nonce,
            "prompt_sha256": self.prompt_sha256,
            "reviewer": self.reviewer.to_dict(),
            "verdict": None if self.verdict is None else self.verdict.to_dict(),
            "tokens_used": self.tokens_used,
            "run_status": self.run_status,
        }

    @classmethod
    def from_dict(cls, raw: object) -> ReviewRecord:
        """Parse an untrusted decoded record, failing closed with ``ReviewError``."""
        if type(raw) is not dict or set(raw) != _KEYS:
            raise ReviewError("review record has the wrong shape")
        if raw["schema_version"] != REVIEW_RECORD_SCHEMA_VERSION:
            raise ReviewError("unsupported review record schema_version")
        try:
            verdict = None
            if raw["verdict"] is not None:
                validate(raw["verdict"], verdict_schema())
                verdict = ReviewVerdict.from_dict(raw["verdict"])
            rejection = raw["rejection"]
            reviewer = raw["reviewer"]
            record = cls(
                record_id=raw["record_id"],
                run_id=raw["run_id"],
                status=ReviewStatus(raw["status"]),
                rejection=None
                if rejection is None
                else ReviewRejection(
                    reason=RejectionReason(rejection["reason"]), detail=rejection["detail"]
                ),
                package_digest=raw["package_digest"],
                request_digest=raw["request_digest"],
                reviewed_package_digest=raw["reviewed_package_digest"],
                nonce=raw["nonce"],
                prompt_sha256=raw["prompt_sha256"],
                reviewer=ReviewerProfile(
                    binary=CliBinary(reviewer["binary"]),
                    model=reviewer["model"],
                    max_turns=reviewer["max_turns"],
                ),
                verdict=verdict,
                tokens_used=raw["tokens_used"],
                run_status=raw["run_status"],
            )
        except (EvidenceSchemaError, ReviewError, ValueError, KeyError, TypeError) as exc:
            raise ReviewError(f"invalid review record ({type(exc).__name__})") from None
        if record.to_dict() != raw:
            raise ReviewError("review record is not in canonical form")
        return record


def _expected_dir(repo_root: Path) -> str:
    return os.path.join(os.path.realpath(repo_root), *REVIEWS_DIR.parts)


def review_record_path(repo_root: Path, record_id: str) -> Path:
    """Return ``<repo_root>/evidence/reviews/<record_id>.json`` after every path check."""
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise ReviewError("repo_root must be an absolute path")
    if not is_record_id(record_id):
        raise ReviewError("refusing a record id that is not 32 lowercase hex characters")
    relative = (REVIEWS_DIR / f"{record_id}.json").as_posix()
    if evaluate_path_edit(relative, AutonomyLevel.EXECUTE_LOCAL).verdict is not Verdict.ALLOW:
        raise ReviewError("the path gate refuses the review record path")
    directory = repo_root / REVIEWS_DIR
    if os.path.lexists(directory) and os.path.realpath(directory) != _expected_dir(repo_root):
        raise ReviewError("evidence/reviews resolves outside the repository")
    return directory / f"{record_id}.json"


def write_review_record(record: ReviewRecord, repo_root: Path) -> Path:
    """Write ``record`` atomically (0600) and return its path."""
    if type(record) is not ReviewRecord:
        raise TypeError("write_review_record expects a ReviewRecord")
    path = review_record_path(repo_root, record.record_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.is_symlink() or os.path.realpath(path.parent) != _expected_dir(repo_root):
            raise ReviewError("evidence/reviews must be a real directory in the repository")
        write_json_atomic(path, record.to_dict())
    except OSError as exc:
        raise ReviewError(f"cannot write review record ({type(exc).__name__})") from None
    return path


def load_review_record(repo_root: Path, record_id: str) -> ReviewRecord:
    """Read and validate ``evidence/reviews/<record_id>.json``."""
    path = review_record_path(repo_root, record_id)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ReviewError(f"cannot read review record ({type(exc).__name__})") from None
    try:
        raw = load_json_strict(data)
    except EvidenceSchemaError:
        raise ReviewError("review record is not strict JSON") from None
    record = ReviewRecord.from_dict(raw)
    if record.record_id != record_id:
        raise ReviewError("review record id does not match its file name")
    return record
