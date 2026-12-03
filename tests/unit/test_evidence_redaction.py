"""Unit tests for deterministic secret, PII, path and traceback redaction (P3-04)."""

from __future__ import annotations

from pathlib import Path

import pytest

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.evidence.redaction import RedactionCounts, Redactor, find_unredacted
from harness.policy import evaluate

# Fake credentials assembled at runtime, so no literal secret is committed.
_GH = "ghp_" + "A1b2C3d4" * 5
_PAT = "github_pat_" + "Z9y8X7w6" * 5
_ANTHROPIC = "sk-ant-" + "api03-" + "q" * 30
_OPENAI = "sk-proj-" + "r" * 30
_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
_SLACK = "xoxb-" + "123456789012-abcdef"
_GOOGLE = "AIza" + "S" * 35
_GITLAB = "glpat-" + "g" * 20
_NPM = "npm_" + "n" * 36
_PYPI = "pypi-" + "p" * 60
_JWT = "eyJ" + "h" * 12 + "." + "b" * 12 + "." + "s" * 12
_KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
_PEM = "-----BEGIN RSA PRIVATE KEY-----\n" + _KEY_BODY + "\n-----END RSA PRIVATE KEY-----"

_SHA = "86fd85aa297ee43ed6986b6725eeb3c766887702"
TMP_ROOT = "/tmp"  # noqa: S108 - redaction input text; no file is ever opened there


@pytest.mark.parametrize(
    "secret", [_GH, _PAT, _ANTHROPIC, _OPENAI, _AWS, _SLACK, _GOOGLE, _GITLAB, _NPM, _PYPI, _JWT]
)
def test_known_token_formats_are_redacted(secret: str) -> None:
    result = Redactor().redact_text(f"value {secret} end")
    assert secret not in result.text
    assert result.text == "value [REDACTED:secret] end"
    assert result.counts == RedactionCounts(secret=1)


def test_private_key_block_is_redacted_even_unterminated() -> None:
    redactor = Redactor()
    assert redactor.redact_text(f"a\n{_PEM}\nb").text == "a\n[REDACTED:secret]\nb"
    unterminated = redactor.redact_text("-----BEGIN PRIVATE KEY-----\n" + _KEY_BODY)
    assert unterminated.text == "[REDACTED:secret]"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Authorization: Bearer abcdefghijklmnop123", "Authorization: Bearer [REDACTED:secret]"),
        ("basic dXNlcjpwYXNzd29yZA==", "basic [REDACTED:secret]"),
        (
            "remote https://user:hunter2hunter2@example.com/r.git",
            "remote https://[REDACTED:secret]@example.com/r.git",
        ),
        ("API_KEY=abcd1234efgh", "API_KEY=[REDACTED:secret]"),
        ('password: "correct-horse-battery"', 'password: "[REDACTED:secret]"'),
        ("db_passwd='s3cr3t-value'", "db_passwd='[REDACTED:secret]'"),
        ("client-secret = zzzzzzzzzz", "client-secret = [REDACTED:secret]"),
    ],
)
def test_credentials_are_redacted(text: str, expected: str) -> None:
    assert Redactor().redact_text(text).text == expected


@pytest.mark.parametrize(
    "text",
    [
        "max_tokens=100000",
        "tokens_used: 5",
        "reached token budget (5/10)",
        "tests/unit/test_loop_breaker.py::test_token_budget_trips PASSED [ 3%]",
        "token_budget",
        _SHA,
        f"sha256:{'a' * 64}",
        "uv_build>=0.13.8,<0.14.0",
        "Interpreter: Python 3.12.16",
        "Verifier BASE: " + _SHA,
    ],
)
def test_ordinary_text_is_left_alone(text: str) -> None:
    result = Redactor().redact_text(text)
    assert result.text == text
    assert result.counts.total == 0


def test_decision_receipts_are_left_alone() -> None:
    decision = evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL).to_dict()
    assert Redactor().redact_tree(decision) == (decision, RedactionCounts())


def test_emails_are_redacted() -> None:
    result = Redactor().redact_text("by Jane <jane.doe+ci@example.co.uk>, cc ops@corp.example")
    assert result.text == "by Jane <[REDACTED:email]>, cc [REDACTED:email]"
    assert result.counts == RedactionCounts(email=2)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("/Users/jane/proj/a.py", "/Users/<user>/proj/a.py"),
        ("see /home/ci-runner/.cache/x", "see /home/<user>/.cache/x"),
        (r"C:\Users\Jane Doe\repo", r"C:\Users\<user>\repo"),
        (f"{TMP_ROOT}/verify.Ab12/junit.xml done", "<tmp> done"),
        ("/private/var/folders/xy/abc/T/pytest-1/f.txt", "<tmp>"),
        ("'/var/folders/xy/abc/T/x'", "'<tmp>'"),
        (TMP_ROOT, "<tmp>"),
    ],
)
def test_internal_paths_are_redacted(text: str, expected: str) -> None:
    assert Redactor().redact_text(text).text == expected


def test_relative_and_repo_paths_are_kept() -> None:
    text = "src/harness/tmp/x.py and docs/home/y.md"
    assert Redactor().redact_text(text).text == text


def test_known_paths_become_placeholders_longest_first() -> None:
    redactor = Redactor({"/srv/build/repo": "<repo>", "/srv/build/repo/sub": "<sub>"})
    result = redactor.redact_text("/srv/build/repo/a.py /srv/build/repo/sub/b.py")
    assert result.text == "<repo>/a.py <sub>/b.py"
    assert result.counts == RedactionCounts(path=2)


def test_for_repository_maps_given_and_resolved_root(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    link = tmp_path / "link"
    link.symlink_to(repo)
    redactor = Redactor.for_repository(link)
    text = f"{link}/a {repo.resolve()}/b"
    assert redactor.redact_text(text).text == "<repo>/a <repo>/b"


@pytest.mark.parametrize("path", ["/", "/Users", "relative/path", "C:"])
def test_known_paths_that_are_too_broad_or_relative_are_refused(path: str) -> None:
    with pytest.raises(ValueError, match="known path"):
        Redactor({path: "<x>"})


def test_known_paths_require_strings() -> None:
    with pytest.raises(TypeError, match="known_paths"):
        Redactor({"/srv/build": ""})


def test_python_tracebacks_keep_only_frame_count_and_exception_line() -> None:
    text = "\n".join(
        [
            "before",
            "Traceback (most recent call last):",
            '  File "/home/alice/app/main.py", line 3, in <module>',
            "    run()",
            '  File "/home/alice/app/run.py", line 9, in run',
            "    raise ValueError(token)",
            f"ValueError: token={_GH}",
            "after",
        ]
    )
    result = Redactor().redact_text(text)
    assert result.text == "\n".join(
        [
            "before",
            "[traceback redacted: 2 frame(s)]",
            "ValueError: token=[REDACTED:secret]",
            "after",
        ]
    )
    assert result.counts == RedactionCounts(secret=1, traceback=1)


def test_prefixed_tracebacks_are_redacted() -> None:
    text = 'E   Traceback (most recent call last):\nE     File "x.py", line 1\nE   KeyError: 1'
    assert Redactor().redact_text(text).text == (
        "E   [traceback redacted: 1 frame(s)]\nE   KeyError: 1"
    )


_SAMPLES = (
    f"pwd=/home/a {_GH} jane@example.com /tmp/x Bearer abcdefghijklmnopqr",
    f'Traceback (most recent call last):\n  File "/Users/bob/x.py"\nE: {_JWT}',
    f"token: /home/ab password=/Users/b {_PEM} https://u:p4ssw0rd@h.example/x",
    "api_key=[REDACTED:secret] <tmp> /Users/<user> C:\\Users\\<user>",
)


@pytest.mark.parametrize("text", _SAMPLES)
def test_redaction_is_idempotent_and_leaves_nothing_detectable(text: str) -> None:
    redactor = Redactor()
    once = redactor.redact_text(text)
    twice = redactor.redact_text(once.text)
    assert twice.text == once.text
    assert twice.counts.total == 0
    assert find_unredacted({"v": once.text}) == ()


def test_redact_tree_redacts_values_not_keys_and_sums_counts() -> None:
    tree = {"jane@example.com": [f"{_GH}", {"k": f"{TMP_ROOT}/a"}], "n": 1, "f": 1.5, "b": True}
    redacted, counts = Redactor().redact_tree(tree)
    assert redacted == {
        "jane@example.com": ["[REDACTED:secret]", {"k": "<tmp>"}],
        "n": 1,
        "f": 1.5,
        "b": True,
    }
    assert counts == RedactionCounts(secret=1, path=1)
    assert counts.to_dict() == {"secret": 1, "email": 0, "path": 1, "traceback": 0}


@pytest.mark.parametrize("value", [(1,), {1: "a"}, object()])
def test_redact_tree_rejects_non_json(value: object) -> None:
    with pytest.raises(TypeError):
        Redactor().redact_tree(value)


def test_redact_text_requires_str() -> None:
    with pytest.raises(TypeError, match="str"):
        Redactor().redact_text(b"x")  # type: ignore[arg-type]


def test_find_unredacted_reports_json_pointers() -> None:
    tree = {"a": ["ok", f"x {_AWS}"], "b": {"c": "jane@example.com"}, "d": "fine"}
    assert find_unredacted(tree) == ("/a/1", "/b/c")
    assert find_unredacted(_GH) == ("/",)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            '{"api_key": "supersecret99", "model": "gemini-2.5-pro"}',
            '{"api_key": "[REDACTED:secret]", "model": "gemini-2.5-pro"}',
        ),
        (
            "'password': 'my secret phrase 123'",
            "'password': '[REDACTED:secret]'",
        ),
        (
            r'{"client_secret": "ab\"cd1234efgh"}',
            '{"client_secret": "[REDACTED:secret]"}',
        ),
        (
            "stripe=sk_live_51AbCdEfGhIjKlMnOpQrStUv hf=hf_aBcDeFgHiJkLmNoPqRsTuVwX",
            "stripe=[REDACTED:secret] hf=[REDACTED:secret]",
        ),
        (
            "Authorization: Token abcdefghijkl1234",
            "Authorization: Token [REDACTED:secret]",
        ),
        (
            "Authorization: ApiKey zzzzzzzzzzzz9999",
            "Authorization: ApiKey [REDACTED:secret]",
        ),
        (
            "token abcd1234efgh5678",
            "token [REDACTED:secret]",
        ),
        (
            r"C:\Users\Juan Perez\repo\app.py | C:\Users\alice failed to open config",
            r"C:\Users\<user>\repo\app.py | C:\Users\<user> failed to open config",
        ),
        (
            r"C:\Users\Mary Jane Watson\docs\a.txt",
            r"C:\Users\<user>\docs\a.txt",
        ),
    ],
)
def test_hardened_secret_and_path_cases(raw: str, expected: str) -> None:
    redactor = Redactor()
    once = redactor.redact_text(raw)
    twice = redactor.redact_text(once.text)
    assert once.text == expected
    assert twice.text == once.text
    assert twice.counts.total == 0
    assert find_unredacted({"out": once.text}) == ()


@pytest.mark.parametrize(
    "text",
    [
        '{"token": "expired", "password": "invalid"}',
        "token authentication failed before token serialization",
        '{"api_key": "<repo>/config.yaml", "secret_dir": "<tmp>/run"}',
    ],
)
def test_hardened_rules_avoid_false_positives(text: str) -> None:
    result = Redactor().redact_text(text)
    assert result.text == text
    assert result.counts.total == 0
    assert find_unredacted({"out": text}) == ()
