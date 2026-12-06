"""Fill the P3-04 review slots from an accepted verdict (P3-06, ADR 0007 point 5). Pure.

``apply_verdict`` uses only the public evidence API and keeps ``EVIDENCE_SCHEMA_VERSION``
"2": it replaces the two pending ``ReviewSlot`` values, re-derives ``missing_evidence`` with
``derive_missing_evidence`` and builds a new ``EvidencePackage``, whose constructor
re-validates the schema, the redaction check and every invariant. The structured verdict is
kept whole in the review record; each slot carries one deterministic line per finding and
per ``cannot_verify`` item. A rejected review never reaches this module, so its slots stay
pending.
"""

from __future__ import annotations

import dataclasses

from harness.evidence.package import (
    EvidencePackage,
    ReviewSlot,
    ReviewSlotName,
    derive_missing_evidence,
)
from harness.review.model import (
    CannotVerifyItem,
    ReviewContractError,
    ReviewerProfile,
    ReviewFinding,
    ReviewVerdict,
    is_record_id,
)

__all__ = ["apply_verdict", "format_cannot_verify", "format_finding", "reviewer_label"]


def reviewer_label(profile: ReviewerProfile, run_id: str) -> str:
    """``<binary>:<model|default>:run-<first 12 hex of the run id>``."""
    if type(profile) is not ReviewerProfile or not is_record_id(run_id):
        raise ReviewContractError("reviewer_label needs a ReviewerProfile and a run id")
    return f"{profile.binary.value}:{profile.model or 'default'}:run-{run_id[:12]}"


def format_finding(finding: ReviewFinding) -> str:
    """One deterministic line of a finding for its review slot."""
    location = ""
    if finding.path is not None:
        location = f" {finding.path}" + (f":{finding.line}" if finding.line is not None else "")
    constraint = f" ({finding.constraint_id})" if finding.constraint_id else ""
    return (
        f"{finding.id} [{finding.severity.value}] {finding.category.value}{location}"
        f"{constraint} via {finding.evidence_ref.value}: {finding.message}"
    )


def format_cannot_verify(item: CannotVerifyItem) -> str:
    """One deterministic line of a ``cannot_verify`` item for its review slot."""
    return f"{item.item}: {item.reason}"


def apply_verdict(
    package: EvidencePackage, verdict: ReviewVerdict, *, label: str
) -> EvidencePackage:
    """Return ``package`` with both review slots filled from ``verdict`` (schema v2)."""
    if type(package) is not EvidencePackage or type(verdict) is not ReviewVerdict:
        raise TypeError("apply_verdict needs an EvidencePackage and a ReviewVerdict")
    if type(label) is not str or not label.strip():
        raise ReviewContractError("apply_verdict needs a non-blank reviewer label")
    if verdict.package_digest != package.package_digest:
        raise ReviewContractError("verdict was produced for a different package")
    if any(slot.verdict is not None for slot in package.evidence.reviews):
        raise ReviewContractError("package review slots are not pending")
    slots = tuple(
        ReviewSlot(
            slot=assessment.slot,
            verdict=assessment.verdict,
            reviewer=label,
            findings=tuple(format_finding(f) for f in verdict.findings if f.slot is name),
            cannot_verify=tuple(
                format_cannot_verify(item) for item in verdict.cannot_verify if item.slot is name
            ),
        )
        for name, assessment in zip(ReviewSlotName, verdict.assessments, strict=True)
    )
    evidence = dataclasses.replace(package.evidence, reviews=slots)
    missing = derive_missing_evidence(
        commits=evidence.commits,
        verify=evidence.verify,
        policy_decisions=evidence.policy_decisions,
        ledger=evidence.ledger,
        reviews=evidence.reviews,
    )
    return EvidencePackage(
        evidence=evidence,
        missing_evidence=missing,
        redactions=package.redactions,
        schema_version=package.schema_version,
    )
