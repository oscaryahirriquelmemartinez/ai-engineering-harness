"""Deterministic Markdown summary of an evidence package, for a pull request body (P3-04).

The summary is rendered only from a validated, redacted ``EvidencePackage``, so it can hold
nothing the JSON package does not. Free text from commits, file paths, reviewers and tool
output is untrusted: it is shown only inside code spans or fenced blocks whose fence is
longer than any backtick run in the text, so it cannot inject Markdown, HTML or
``@``-mentions into the pull request. "Missing evidence" is always present, even when empty.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Final

from harness.evidence.package import EvidencePackage, ReviewSlot, VerifyRun
from harness.loop.state import LoopLedger
from harness.policy import Decision

__all__ = ["MARKDOWN_OUTPUT_TAIL_LINES", "render_markdown"]

MARKDOWN_OUTPUT_TAIL_LINES: Final[int] = 60
"""Lines of ``verify.sh`` output quoted in the summary; the JSON package holds all of it."""

_BACKTICKS: Final[re.Pattern[str]] = re.compile(r"`+")


def _longest_backtick_run(text: str) -> int:
    return max((len(run) for run in _BACKTICKS.findall(text)), default=0)


def _code(text: str) -> str:
    """Inline code span on one line, fenced longer than any backtick run in ``text``."""
    flat = text.replace("\r", " ").replace("\n", " ")
    if not flat:
        return "` `"
    fence = "`" * (_longest_backtick_run(flat) + 1)
    pad = " " if flat.startswith("`") or flat.endswith("`") else ""
    return f"{fence}{pad}{flat}{pad}{fence}"


def _cell(text: str) -> str:
    """Inline code span for a GFM table cell, where ``|`` must be escaped."""
    return _code(text.replace("|", "\\|"))


def _fenced(text: str, info: str = "text") -> list[str]:
    fence = "`" * max(3, _longest_backtick_run(text) + 1)
    return [f"{fence}{info}", text.rstrip("\n"), fence]


def _verify_section(verify: VerifyRun | None) -> list[str]:
    lines = ["### Verification (`scripts/verify.sh`)", ""]
    if verify is None:
        return [*lines, "Not run.", ""]
    status = "passed" if verify.passed else "FAILED"
    interpreter = _code(verify.interpreter) if verify.interpreter else "_not reported_"
    return [
        *lines,
        f"- Result: **{status}** (exit code {_code(str(verify.exit_code))})",
        f"- Interpreter: {interpreter}",
        f"- Attested HEAD: {_code(verify.head_sha)}",
        f"- Clean working tree: {'yes' if verify.worktree_clean else '**no**'}",
        f"- Output truncated: {'**yes**' if verify.output_truncated else 'no'}",
        "",
    ]


def _commits_section(package: EvidencePackage) -> list[str]:
    commits = package.evidence.commits
    lines = [f"### Commits ({len(commits)})", ""]
    if not commits:
        return [*lines, "None.", ""]
    lines += [
        f"{index}. {_code(commit.sha[:7])} {_code(commit.subject)}"
        for index, commit in enumerate(commits, start=1)
    ]
    return [*lines, ""]


def _diff_section(package: EvidencePackage) -> list[str]:
    stat = package.content_dict()["diff_stat"]
    lines = [
        "### Diff stat",
        "",
        f"{stat['files_changed']} file(s) changed, {stat['insertions']} insertion(s)(+), "
        f"{stat['deletions']} deletion(s)(-)",
        "",
    ]
    if not package.evidence.files:
        return lines
    lines += ["| File | + | - |", "|---|---:|---:|"]
    for change in package.evidence.files:
        added = "bin" if change.added is None else str(change.added)
        deleted = "bin" if change.deleted is None else str(change.deleted)
        lines.append(f"| {_cell(change.path)} | {added} | {deleted} |")
    return [*lines, ""]


def _decision_rows(decisions: tuple[Decision, ...]) -> list[str]:
    counts = Counter(
        (decision.to_dict()["action"] or "-", decision.verdict.value, decision.rule)
        for decision in decisions
    )
    rows = ["| Action | Verdict | Rule | Count |", "|---|---|---|---:|"]
    rows += [
        f"| {_cell(action)} | {_cell(verdict)} | {_cell(rule)} | {count} |"
        for (action, verdict, rule), count in sorted(counts.items())
    ]
    return rows


def _policy_section(package: EvidencePackage) -> list[str]:
    decisions = package.evidence.policy_decisions
    lines = [f"### Policy decisions (P3-01): {len(decisions)} receipt(s)", ""]
    if not decisions:
        return [*lines, "None.", ""]
    return [*lines, *_decision_rows(decisions), ""]


def _ledger_section(ledger: LoopLedger | None) -> list[str]:
    lines = ["### Loop ledger (P3-03)", ""]
    if ledger is None:
        return [*lines, "Not supplied.", ""]
    receipts = sum(len(attempt.policy_decisions) for attempt in ledger.attempts)
    lines += [
        f"- Plan: {_code(ledger.binding.plan_id)} @ {_code(ledger.binding.plan_hash)}",
        f"- Status: {_code(ledger.status.value)}",
        f"- Iterations: {ledger.total_iterations}; tokens: {ledger.total_tokens}; "
        f"attempt receipts: {receipts}",
        "",
        "| Step | Status | Attempts | Commit |",
        "|---|---|---:|---|",
    ]
    for step in ledger.steps:
        commit = _code(step.completed_commit[:7]) if step.completed_commit else "-"
        lines.append(
            f"| {_cell(step.step_id)} | {_cell(step.status.value)} | {step.attempts} | {commit} |"
        )
    return [*lines, ""]


def _review_row(review: ReviewSlot) -> str:
    verdict = "_pending_" if review.verdict is None else _cell(review.verdict.value)
    reviewer = "-" if review.reviewer is None else _cell(review.reviewer)
    return (
        f"| {_cell(review.slot.value)} | {verdict} | {reviewer} | {len(review.findings)} "
        f"| {len(review.cannot_verify)} |"
    )


def _review_section(package: EvidencePackage) -> list[str]:
    return [
        "### Reviewer verdicts (P3-06)",
        "",
        "| Slot | Verdict | Reviewer | Findings | Cannot verify |",
        "|---|---|---|---:|---:|",
        *(_review_row(review) for review in package.evidence.reviews),
        "",
    ]


def _missing_section(package: EvidencePackage) -> list[str]:
    lines = [f"### Missing evidence ({len(package.missing_evidence)})", ""]
    if not package.missing_evidence:
        return [*lines, "None.", ""]
    # Items and reasons are generated text: ``from_dict`` requires them to equal the derived list.
    lines += [f"- {_code(entry.item)}: {entry.reason}" for entry in package.missing_evidence]
    return [*lines, ""]


def _output_section(verify: VerifyRun | None) -> list[str]:
    if verify is None:
        return []
    output_lines = verify.output.rstrip("\n").split("\n")
    tail = "\n".join(output_lines[-MARKDOWN_OUTPUT_TAIL_LINES:])
    shown = min(len(output_lines), MARKDOWN_OUTPUT_TAIL_LINES)
    return [
        "<details>",
        f"<summary>verify.sh output: last {shown} of {len(output_lines)} line(s)</summary>",
        "",
        *_fenced(tail),
        "",
        "</details>",
        "",
    ]


def render_markdown(package: EvidencePackage) -> str:
    """Render the package summary; equal packages always give byte-identical text."""
    if type(package) is not EvidencePackage:
        raise TypeError("package must be an EvidencePackage")
    redactions = package.redactions
    header = [
        f"## Evidence package {_code(package.name)}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| BASE | {_cell(package.base_sha)} |",
        f"| HEAD | {_cell(package.head_sha)} |",
        f"| Schema | {_cell(package.schema_version)} |",
        f"| Digest | {_cell(package.package_digest)} |",
        f"| Redactions | secret {redactions.secret}, email {redactions.email}, "
        f"path {redactions.path}, traceback {redactions.traceback} |",
        "",
    ]
    sections = [
        header,
        _missing_section(package),
        _verify_section(package.evidence.verify),
        _commits_section(package),
        _diff_section(package),
        _policy_section(package),
        _ledger_section(package.evidence.ledger),
        _review_section(package),
        _output_section(package.evidence.verify),
    ]
    text = "\n".join(line for section in sections for line in section)
    return text.rstrip("\n") + "\n"
