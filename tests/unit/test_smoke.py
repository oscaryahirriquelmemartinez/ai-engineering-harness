from importlib.metadata import version
from pathlib import Path

import pytest

from harness import AutonomyLevel, __version__, requires_human_approval


def test_version_matches_package_metadata() -> None:
    assert __version__ == version("harness")


def test_autonomy_levels_are_strictly_ordered() -> None:
    assert list(AutonomyLevel) == sorted(AutonomyLevel)
    assert [level.value for level in AutonomyLevel] == [0, 1, 2, 3]


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (AutonomyLevel.READ_ONLY, False),
        (AutonomyLevel.SUGGEST, False),
        (AutonomyLevel.EXECUTE_LOCAL, False),
        (AutonomyLevel.EXTERNAL_SIDE_EFFECTS, True),
    ],
)
def test_requires_human_approval(level: AutonomyLevel, expected: bool) -> None:
    assert requires_human_approval(level) is expected


AGENTS_MD_MAX_LINES = 80


def test_agents_md_stays_short() -> None:
    agents = Path(__file__).resolve().parents[2] / "AGENTS.md"
    assert len(agents.read_text(encoding="utf-8").splitlines()) <= AGENTS_MD_MAX_LINES
