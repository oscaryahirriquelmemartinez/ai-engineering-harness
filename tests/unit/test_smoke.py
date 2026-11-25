from importlib.metadata import version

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
