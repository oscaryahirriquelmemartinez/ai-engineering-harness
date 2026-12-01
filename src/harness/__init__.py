"""Engineering Harness of the AI Engineering Operating System."""

from typing import Final

from harness.actions import Action, required_level
from harness.autonomy import AutonomyLevel, requires_human_approval
from harness.path_gate import evaluate_path_edit, is_protected_path
from harness.policy import Decision, Verdict, evaluate

__all__ = [
    "Action",
    "AutonomyLevel",
    "Decision",
    "Verdict",
    "__version__",
    "evaluate",
    "evaluate_path_edit",
    "is_protected_path",
    "required_level",
    "requires_human_approval",
]

__version__: Final = "0.3.0"
