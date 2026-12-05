"""The structured JSON log of argv evaluations never leaks argument values (P3-05)."""

import json
import logging
from typing import Any, cast

import pytest

from harness.agents import (
    LOGGER_NAME,
    ArgvEvaluation,
    evaluate_argv,
    log_evaluation,
    parse_argv,
    render_evaluation,
)
from harness.autonomy import AutonomyLevel
from harness.evidence.redaction import find_unredacted

L3 = AutonomyLevel.EXTERNAL_SIDE_EFFECTS

# Built at runtime so that no literal credential lives in the repository.
ANTHROPIC_KEY = "sk-" + "ant-" + "Q7" * 20
GITHUB_TOKEN = "gh" + "p_" + "Z9" * 18
EMAIL = "someone" + "@" + "example.com"
SECRETS = (ANTHROPIC_KEY, GITHUB_TOKEN, EMAIL, "hunter2-canary")

LEAKY_ARGVS: list[list[str]] = [
    ["claude", "-p", f"use {ANTHROPIC_KEY} to deploy"],
    ["claude", f"--api-key={ANTHROPIC_KEY}", "fix the build"],
    ["claude", f"--{GITHUB_TOKEN}", "fix the build"],
    ["claude", "--model", GITHUB_TOKEN, "--yolo"],
    ["codex", "exec", "-c", f"api_key={ANTHROPIC_KEY}", "do the work"],
    ["codex", GITHUB_TOKEN],
    ["gemini", "-p", f"mail {EMAIL} the hunter2-canary", "--approval-mode", "yolo"],
    ["git", "-c", f"user.email={EMAIL}", "-c", "user.name=hunter2-canary", "commit", "-m", "x"],
    ["git", "-c", f"http.extraHeader=Authorization: {GITHUB_TOKEN}", "status"],
    ["git", "commit", "-m", f"token {GITHUB_TOKEN}"],
    ["git", "push", f"https://{GITHUB_TOKEN}@github.com/o/r.git", "feat/x"],
    ["git", "push", "origin", f"{GITHUB_TOKEN}:main"],
    ["git", "status", "--", f"{ANTHROPIC_KEY}.txt"],
    [f"TOKEN={GITHUB_TOKEN}", "git", "status"],
    [f"/home/{EMAIL}/bin/git", "status"],
    ["hunter2-canary", GITHUB_TOKEN],
]


@pytest.mark.parametrize("argv", LEAKY_ARGVS)
@pytest.mark.parametrize("approved", [False, True])
def test_log_record_never_contains_argument_values(argv: list[str], approved: bool) -> None:
    evaluation = evaluate_argv(argv, L3, human_approved=approved)
    line = render_evaluation(evaluation)
    for secret in SECRETS:
        assert secret not in line
    assert find_unredacted(json.loads(line)) == ()
    for text in (repr(evaluation), str(evaluation), repr(parse_argv(tuple(argv)))):
        assert all(secret not in text for secret in SECRETS)


def test_record_shape_is_stable() -> None:
    argv = ["git", "push", "--no-verify", "origin", "feat/x"]
    evaluation = evaluate_argv(argv, L3)
    line = render_evaluation(evaluation)
    record = json.loads(line)
    assert "\n" not in line
    assert line.isascii()
    assert line == json.dumps(record, sort_keys=True, separators=(",", ":"))
    assert set(record) == {
        "schema_version",
        "catalog_version",
        "binary",
        "subcommand",
        "verdict",
        "rule",
        "reason",
        "granted",
        "human_approved",
        "actions",
        "decisions",
        "findings",
        "tokens",
        "argv_length",
    }
    assert record["binary"] == "git"
    assert record["subcommand"] == "push"
    assert record["verdict"] == "deny"
    assert record["findings"] == [
        {
            "index": 2,
            "category": "hook_bypass",
            "action": "skip_hooks",
            "flag": "--no-verify",
            "reason": "flag skips git hooks",
        }
    ]
    assert [token["kind"] for token in record["tokens"]] == [
        "binary",
        "subcommand",
        "long_flag",
        "positional",
        "positional",
    ]
    assert record["argv_length"] == len(argv)


def test_unknown_names_are_logged_by_index_only() -> None:
    record = json.loads(render_evaluation(evaluate_argv(["git", "--secret-flag", "status"], L3)))
    assert "secret" not in json.dumps(record)
    assert record["findings"][0]["flag"] is None
    assert record["tokens"][1] == {
        "index": 1,
        "kind": "long_flag",
        "flags": [],
        "has_inline_value": False,
    }


def test_rendering_is_deterministic() -> None:
    argv = ["claude", "--permission-mode", "bypassPermissions", "fix the build"]
    lines = {render_evaluation(evaluate_argv(argv, L3)) for _ in range(5)}
    assert len(lines) == 1


@pytest.mark.parametrize(
    ("argv", "approved", "level"),
    [
        (["git", "status"], False, logging.INFO),
        (["claude", "-p", "fix the build"], False, logging.WARNING),
        (["claude", "-p", "fix the build"], True, logging.INFO),
        (["claude", "--yolo"], True, logging.WARNING),
    ],
)
def test_log_level_follows_verdict(
    caplog: pytest.LogCaptureFixture, argv: list[str], approved: bool, level: int
) -> None:
    evaluation = evaluate_argv(argv, L3, human_approved=approved)
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        line = log_evaluation(evaluation)
    assert [(r.name, r.levelno, r.getMessage()) for r in caplog.records] == [
        (LOGGER_NAME, level, line)
    ]


def test_custom_logger_is_used(caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger("test.agents.custom")
    with caplog.at_level(logging.INFO, logger="test.agents.custom"):
        log_evaluation(evaluate_argv(["git", "status"], L3), logger)
    assert [record.name for record in caplog.records] == ["test.agents.custom"]


@pytest.mark.parametrize("value", [None, {}, "deny", object()])
def test_render_rejects_non_evaluations(value: object) -> None:
    with pytest.raises(TypeError):
        render_evaluation(cast(Any, value))


def test_invalid_input_record_has_no_values() -> None:
    evaluation = evaluate_argv(cast(Any, f"git push {GITHUB_TOKEN}"), L3)
    assert type(evaluation) is ArgvEvaluation
    assert GITHUB_TOKEN not in render_evaluation(evaluation)
