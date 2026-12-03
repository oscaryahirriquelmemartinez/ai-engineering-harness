"""Command line: ``python -m harness.evidence --base <ref>`` (P3-04, ADR 0005).

Writes ``<out-dir>/<base7>..<head7>.json`` and ``.md`` and prints their paths. Exit status is
0 when the package was written (whatever ``verify.sh`` reported; the package records it), 2
when no trustworthy package could be produced. Errors print one line, never a traceback.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from harness.evidence.collect import DEFAULT_EVIDENCE_DIR, EvidenceRequest, generate_evidence
from harness.evidence.errors import EvidenceError
from harness.loop.state import LedgerError

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m harness.evidence",
        description="Write a deterministic, redacted evidence package for BASE..HEAD.",
    )
    parser.add_argument("--base", required=True, help="BASE ref, e.g. origin/main (required)")
    parser.add_argument("--head", default="HEAD", help="HEAD ref (default: HEAD)")
    parser.add_argument("--repo", type=Path, default=Path(), help="repository root")
    parser.add_argument("--ledger", type=Path, default=None, help="P3-03 ledger JSON to include")
    parser.add_argument(
        "--out-dir", type=Path, default=DEFAULT_EVIDENCE_DIR, help="output directory in the repo"
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="do not run scripts/verify.sh (recorded as missing evidence)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its exit status."""
    args = _parser().parse_args(argv)
    try:
        request = EvidenceRequest(
            repo_root=args.repo,
            base_ref=args.base,
            head_ref=args.head,
            ledger_path=args.ledger,
            run_verify=not args.skip_verify,
            out_dir=args.out_dir,
        )
        artifacts = generate_evidence(request)
    except (EvidenceError, LedgerError, ValueError, TypeError) as exc:
        print(f"evidence: FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    package = artifacts.package
    verify = package.evidence.verify
    status = "not run" if verify is None else ("passed" if verify.passed else "FAILED")
    print(f"evidence: {artifacts.json_path}")
    print(f"evidence: {artifacts.markdown_path}")
    print(f"evidence: verify {status}; {len(package.missing_evidence)} missing evidence item(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
