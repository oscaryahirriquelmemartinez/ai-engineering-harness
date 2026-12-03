"""Deterministic evidence package per change (P3-04, ADR 0005).

- ``harness.evidence.schema``: committed JSON Schema, strict stdlib validator, canonical JSON.
- ``harness.evidence.redaction``: secrets, PII, internal paths and tracebacks, idempotent.
- ``harness.evidence.package``: ``EvidencePackage``, valid by construction; pure assembly.
- ``harness.evidence.markdown``: deterministic pull request summary.
- ``harness.evidence.collect``: Level 2 collection from git, ``verify.sh`` and the ledger.

Run ``python -m harness.evidence --base origin/main`` to write
``evidence/<base7>..<head7>.json`` and ``.md``.
"""

from harness.evidence.collect import (
    DEFAULT_EVIDENCE_DIR,
    VERIFY_TIMEOUT_SECONDS,
    EvidenceArtifacts,
    EvidenceRequest,
    GitEvidenceReader,
    VerifyResult,
    VerifyRunner,
    collect_evidence,
    generate_evidence,
    run_verify_script,
    write_evidence_package,
)
from harness.evidence.errors import EvidenceCollectionError, EvidenceError, EvidenceSchemaError
from harness.evidence.markdown import MARKDOWN_OUTPUT_TAIL_LINES, render_markdown
from harness.evidence.package import (
    MAX_VERIFY_OUTPUT_CHARS,
    VERIFY_COMMAND,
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
    derive_missing_evidence,
    is_commit_sha,
)
from harness.evidence.redaction import RedactionCounts, Redactor, find_unredacted
from harness.evidence.schema import (
    EVIDENCE_SCHEMA_VERSION,
    canonical_json,
    evidence_schema,
    load_json_strict,
    pretty_json,
    validate,
)

__all__ = [
    "DEFAULT_EVIDENCE_DIR",
    "EVIDENCE_SCHEMA_VERSION",
    "MARKDOWN_OUTPUT_TAIL_LINES",
    "MAX_VERIFY_OUTPUT_CHARS",
    "VERIFY_COMMAND",
    "VERIFY_TIMEOUT_SECONDS",
    "CommitEntry",
    "EvidenceArtifacts",
    "EvidenceCollectionError",
    "EvidenceError",
    "EvidenceInputs",
    "EvidencePackage",
    "EvidenceRequest",
    "EvidenceSchemaError",
    "FileChange",
    "GitEvidenceReader",
    "MissingEvidence",
    "RedactionCounts",
    "Redactor",
    "ReviewSlot",
    "ReviewSlotName",
    "ReviewVerdict",
    "VerifyResult",
    "VerifyRun",
    "VerifyRunner",
    "assemble_evidence_package",
    "canonical_json",
    "collect_evidence",
    "default_review_slots",
    "derive_missing_evidence",
    "evidence_schema",
    "find_unredacted",
    "generate_evidence",
    "is_commit_sha",
    "load_json_strict",
    "pretty_json",
    "render_markdown",
    "run_verify_script",
    "validate",
    "write_evidence_package",
]
