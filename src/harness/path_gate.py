"""Path gate: hard-blocks edits to the verification gates (P3-02, ADR 0003).

``evaluate_path_edit`` maps the edit of one repository path to an ``Action`` and asks
``harness.policy.evaluate``. A protected gate path, an ancestor of one, or any input that is
not exactly a valid relative ``str`` maps to ``TAMPER_WITH_VERIFICATION_GATES``, which is
``FORBIDDEN``: it is denied at every autonomy level, with or without human approval. Every
other path is an ordinary ``EDIT_FILES``.

Paths are compared in canonical form (NFC, casefold, ``posixpath.normpath``), so case,
Unicode normalization, ``./``, ``//`` and ``a/../`` spellings cannot evade the gate. The
protected set lives in ``harness.verifier_guard``, the single source shared with
``scripts/verify.sh``. The gate is pure and never touches the filesystem: symlinks that would
alias a protected path are rejected by the verifier guard instead.
"""

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.policy import Decision, evaluate
from harness.verifier_guard import PROTECTED_DIRS, PROTECTED_FILES, is_protected_path

__all__ = [
    "PROTECTED_DIRS",
    "PROTECTED_FILES",
    "classify_path_edit",
    "evaluate_path_edit",
    "is_protected_path",
]


def classify_path_edit(path: object) -> Action:
    """Return the catalog action that editing ``path`` represents; never raises."""
    try:
        if type(path) is str and not is_protected_path(path):
            return Action.EDIT_FILES
    except Exception:  # fail closed: any surprise is treated as gate tampering
        return Action.TAMPER_WITH_VERIFICATION_GATES
    return Action.TAMPER_WITH_VERIFICATION_GATES


def evaluate_path_edit(
    path: object, granted: AutonomyLevel, *, human_approved: bool = False
) -> Decision:
    """Decide whether ``path`` may be edited at ``granted`` autonomy, failing closed.

    Never raises. Invalid ``granted`` or ``human_approved`` values (for example ``True`` as a
    level or ``1`` as approval) are denied by ``evaluate`` with ``rule="invalid_input"``.
    """
    return evaluate(classify_path_edit(path), granted, human_approved=human_approved)
