"""Structured JSON logging of argv evaluations (P3-05, ADR 0006).

Each evaluation becomes one JSON object on one line. Its content is ``ArgvEvaluation.
to_dict()``, which is built only from catalog names, enum values, indices and counts: no
flag value, operand, ``git -c`` setting, unknown flag name or environment assignment ever
reaches it. That is structural redaction, so it does not depend on recognising a secret.
"""

import json
import logging
from typing import Final

from harness.agents.model import ArgvEvaluation
from harness.policy import Verdict

__all__ = ["LOGGER_NAME", "log_evaluation", "render_evaluation"]

LOGGER_NAME: Final[str] = "harness.agents"
"""Name of the logger ``log_evaluation`` writes to by default."""


def render_evaluation(evaluation: ArgvEvaluation) -> str:
    """Return the canonical one-line JSON record of ``evaluation``."""
    if type(evaluation) is not ArgvEvaluation:
        raise TypeError(f"expected ArgvEvaluation, got {type(evaluation).__name__}")
    return json.dumps(
        evaluation.to_dict(), sort_keys=True, ensure_ascii=True, separators=(",", ":")
    )


def log_evaluation(evaluation: ArgvEvaluation, logger: logging.Logger | None = None) -> str:
    """Log ``evaluation`` as JSON (INFO when allowed, WARNING otherwise) and return the line."""
    line = render_evaluation(evaluation)
    level = logging.INFO if evaluation.verdict is Verdict.ALLOW else logging.WARNING
    (logger or logging.getLogger(LOGGER_NAME)).log(level, "%s", line)
    return line
