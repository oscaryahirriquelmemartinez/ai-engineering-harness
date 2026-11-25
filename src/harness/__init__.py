"""Engineering Harness: Phase 1 foundation of the AI Engineering Operating System."""

from enum import IntEnum
from typing import Final

__all__ = ["AutonomyLevel", "__version__", "requires_human_approval"]

__version__: Final = "0.1.0"


class AutonomyLevel(IntEnum):
    """Ordered levels of autonomy an agent may operate at inside this repository."""

    READ_ONLY = 0
    """Inspect code, docs and history without changing anything."""
    SUGGEST = 1
    """Propose changes (plans, diffs) for a human to apply."""
    EXECUTE_LOCAL = 2
    """Edit files, run local tooling and create local commits."""
    EXTERNAL_SIDE_EFFECTS = 3
    """Act outside the local workspace: push, publish, deploy or call external services."""


def requires_human_approval(level: AutonomyLevel) -> bool:
    """Return whether an action at ``level`` must be approved by a human first."""
    return level >= AutonomyLevel.EXTERNAL_SIDE_EFFECTS
