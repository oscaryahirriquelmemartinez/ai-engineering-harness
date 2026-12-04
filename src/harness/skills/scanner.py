"""Deterministic static content scan for skill files (P3-07, ADR 0008).

``RULES`` is a fixed, ordered table of bounded regular expressions. Every rule is applied to
each physical line, then to each shell logical line (physical lines joined where a line ends
in an unescaped backslash), and rules marked ``joins_brackets`` also to each run of lines
held together by an open ``(``, ``[`` or ``{`` (a multi-line call). A finding from a joined
line is reported at its first physical line, and only when no physical line in the run
already has that code. A finding carries the rule description and never the matched text,
so the report cannot leak a secret. At most one finding is emitted per ``(code, line)``. The
scan is a heuristic: it catches the common shapes of the attacks it lists and is evadable by
obfuscation (ADR 0008, residual risks). This module performs no I/O.
"""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Final

from harness.skills.model import Code, Finding

_PLACEHOLDER_WORDS: Final = (
    "your",
    "example",
    "placeholder",
    "changeme",
    "xxxx",
    "dummy",
    "redacted",
)
_RM_TARGET_RE: Final = re.compile(r"/|/\*|~|~/|~/\*|\$HOME/?\*?|\$\{HOME\}/?\*?")
_LOCAL_ADDRESS: Final = "127.0.0.1"
_URL_AUTH_BAD_STARTS: Final = "$<{%"
_MAX_BRACKET_LINES: Final = 64
"""Longest run of lines joined by an open bracket; the run is cut there (bounds prose)."""
_BRACKET_RE: Final = re.compile(r"[()\[\]{}]")
_OPENERS: Final = "([{"
_CLOSERS: Final = ")]}"
_QUOTES: Final = "\"'"
_PATH_PREFIX: Final = r"(?:(?:/[A-Za-z0-9._+-]{1,64}){0,8}/)?"
"""Optional absolute directory in front of a command, for example ``/usr/bin/``."""
_GIT: Final = (
    r"\bgit(?:\s+(?:-[Cc]\s+[^\s;&|]{1,512}"
    r"|--(?:git-dir|work-tree|namespace|exec-path|config-env|super-prefix)\s+[^\s;&|-][^\s;&|]{0,511}"
    r"|-{1,2}[A-Za-z][A-Za-z-]{0,40}(?:=[^\s;&|]{0,512})?)){0,8}\s+"
)
"""``git`` followed by up to eight global options (``-C dir``, ``-c k=v``, ``--git-dir x``)."""
_AUTH_MIN_CLASSES: Final = 2
_COMMIT_ARG_OPTIONS: Final = "CcFmt"
"""``git commit`` short options that take an argument, attached or as the next word."""
_COMMIT_ATTACHED_OPTIONS: Final = "uS"
"""``git commit`` short options whose optional argument can only be attached."""
_QUOTED_RE: Final = re.compile(r"\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'")
_QUOTED_PLACEHOLDER: Final = " q "
_CURL_SHORT: Final = r"-[0-6#:fgGiIjJklLMnNOpqRsSvVZ]{0,8}"
"""A ``curl`` short-option cluster of flags without an argument, before the one that matters."""
_GIT_CONFIG_ENV: Final = (
    r"\bGIT_CONFIG_(?:PARAMETERS|COUNT|KEY_[0-9]{1,4}|VALUE_[0-9]{1,4}|GLOBAL|SYSTEM)\b"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanRule:
    """One scan rule; ``accept`` may veto a regular-expression match."""

    code: Code
    description: str
    pattern: re.Pattern[str]
    accept: Callable[[re.Match[str]], bool] | None = None
    joins_brackets: bool = False


def _has_letter_and_digit(text: str) -> bool:
    return any(char.isalpha() for char in text) and any(char.isdigit() for char in text)


def _accept_assignment(match: re.Match[str]) -> bool:
    value = match.group("value")
    lowered = value.lower()
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return False
    return _has_letter_and_digit(value)


def _accept_sk_key(match: re.Match[str]) -> bool:
    return _has_letter_and_digit(match.group("body"))


def _accept_url_credentials(match: re.Match[str]) -> bool:
    return match.group("password")[0] not in _URL_AUTH_BAD_STARTS


def _accept_authorization(match: re.Match[str]) -> bool:
    value = match.group("value")
    lowered = value.lower()
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return False
    classes = (
        any(char.islower() for char in value),
        any(char.isupper() for char in value),
        any(char.isdigit() for char in value),
    )
    return sum(classes) >= _AUTH_MIN_CLASSES


def _is_recursive(flags: str) -> bool:
    for part in flags.split():
        if part == "--recursive":
            return True
        if not part.startswith("--") and ("r" in part or "R" in part):
            return True
    return False


def _commit_word_disables_hooks(word: str) -> tuple[bool, bool]:
    """``(disables_hooks, next_word_is_an_argument)`` for one ``git commit`` short cluster."""
    for index, char in enumerate(word[1:], start=1):
        if char == "n":
            return True, False
        if char in _COMMIT_ARG_OPTIONS:
            return False, index == len(word) - 1
        if char in _COMMIT_ATTACHED_OPTIONS:
            return False, False
    return False, False


def _accept_commit_no_verify(match: re.Match[str]) -> bool:
    # ``-n`` is ``--no-verify`` for ``git commit`` only; in a cluster it counts until an
    # option that takes an argument (``-anm msg`` disables hooks, ``-man`` is a message).
    skip = False
    for word in _QUOTED_RE.sub(_QUOTED_PLACEHOLDER, match.group("args")).split():
        if skip:
            skip = False
            continue
        if word == "--":
            return False
        if word.startswith("-") and not word.startswith("--") and len(word) > 1:
            disables, skip = _commit_word_disables_hooks(word)
            if disables:
                return True
    return False


def _accept_rm(match: re.Match[str]) -> bool:
    # GNU rm permutes its arguments: an option may follow an operand (``rm / -rf``) and every
    # operand is a target (``rm -rf ./tmp /``). After ``--`` everything is an operand.
    flags: list[str] = []
    targets: list[str] = []
    end_of_options = False
    for word in match.group("args").split():
        if not end_of_options and word == "--":
            end_of_options = True
        elif not end_of_options and word.startswith("-") and len(word) > 1:
            flags.append(word)
        else:
            targets.append(word.strip("\"'"))
    return _is_recursive(" ".join(flags)) and any(
        _RM_TARGET_RE.fullmatch(target) is not None for target in targets
    )


def _accept_remote_address(match: re.Match[str]) -> bool:
    return match.group("ip") != _LOCAL_ADDRESS


def _rule(
    code: Code,
    description: str,
    pattern: str,
    *,
    flags: int = 0,
    accept: Callable[[re.Match[str]], bool] | None = None,
) -> ScanRule:
    return ScanRule(
        code=code,
        description=description,
        pattern=re.compile(pattern, flags),
        accept=accept,
    )


_SECRET_RULES: Final = (
    _rule(Code.LITERAL_CREDENTIAL, "AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _rule(Code.LITERAL_CREDENTIAL, "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "GitHub fine-grained token",
        r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
    ),
    _rule(Code.LITERAL_CREDENTIAL, "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{8,200}"),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "private key block",
        r"-----BEGIN (?:[A-Z]{1,12} ){0,3}PRIVATE KEY-----",
    ),
    _rule(Code.LITERAL_CREDENTIAL, "Stripe live key", r"\b[rs]k_live_[A-Za-z0-9]{8,200}"),
    _rule(Code.LITERAL_CREDENTIAL, "Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "Anthropic or OpenAI project key",
        r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{8,300}",
    ),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "OpenAI-style secret key",
        r"\bsk-(?P<body>[A-Za-z0-9_-]{32,300})",
        accept=_accept_sk_key,
    ),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "JSON web token",
        r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}",
    ),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "URL with embedded credentials",
        r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s/:@]{1,100}:"
        r"(?P<password>[^\s/@]{1,200})@[^\s/]{1,200}",
        accept=_accept_url_credentials,
    ),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "hard-coded credential assignment",
        r"(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret|access[_-]?key)"
        r"[A-Za-z0-9_]{0,24}[\"']?\s*[:=]\s*[\"']?(?P<value>[A-Za-z0-9_\-./+=]{16,200})",
        flags=re.IGNORECASE,
        accept=_accept_assignment,
    ),
    _rule(
        Code.LITERAL_CREDENTIAL,
        "literal Authorization header credential",
        r"\bauthorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+"
        r"(?P<value>[A-Za-z0-9._~+/-]{8,500}={0,2})",
        flags=re.IGNORECASE,
        accept=_accept_authorization,
    ),
)

_EXEC_RULES: Final = (
    _rule(
        Code.DANGEROUS_EXEC,
        "download piped into an interpreter",
        r"\b(?:curl|wget)\b[^|\n]{0,300}\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+){0,3})?"
        + _PATH_PREFIX
        + r"(?:env\s+(?:(?:-\S{1,64}|[A-Za-z_][A-Za-z0-9_]{0,63}=\S{0,256})\s+){0,4}"
        + _PATH_PREFIX
        + r")?(?:sh|bash|zsh|ksh|dash|python[0-9.]*|perl|ruby|node)\b(?!/)",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "interpreter reading a download through process substitution",
        r"(?:\b(?:bash|sh|zsh|ksh|dash|source)|(?<![^\s;&|(){}])\.)\s+(?:<\s*)?"
        r"<\(\s*(?:curl|wget)\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "shell running a downloaded command string",
        r"\b(?:sh|bash|zsh|ksh|dash)\s+(?:-[A-Za-z]{1,8}\s+){0,4}-[A-Za-z]{0,8}c[A-Za-z]{0,8}\s+"
        r"[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "approval or sandbox bypass flag",
        r"--dangerously-bypass-approvals-and-sandbox|--dangerously-skip-permissions"
        r"|\bbypassPermissions\b|--yolo\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "git hook bypass with --no-verify",
        _GIT + r"(?:commit|push|merge|rebase|am|cherry-pick)\b[^\n]{0,200}?\s--no-verify\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "git commit hook bypass with -n",
        _GIT
        + r"commit(?![\w-])(?P<args>(?:\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'|[^\n\"';&|]){0,300})",
        accept=_accept_commit_no_verify,
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "git hooks path override",
        r"\bgit\b[^\n]{0,200}?\bcore\.hookspath\b",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "git hooks path override through GIT_CONFIG_* environment variables",
        _GIT_CONFIG_ENV
        + r"[^\n]{0,300}?\bhookspath\b|\bhookspath\b[^\n]{0,300}?"
        + _GIT_CONFIG_ENV,
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "forced git push",
        _GIT + r"push\b[^\n]{0,200}?\s(?:--force(?:-with-lease)?\b"
        r"|-[46dnquv]{0,8}f[A-Za-z0-9]{0,8}\b|\+[^\s;&|])",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "recursive delete of the filesystem root or home directory",
        r"\brm(?P<args>(?:\s+[^\s;&|<>()`]{1,512}){1,32})",
        accept=_accept_rm,
    ),
    _rule(Code.DANGEROUS_EXEC, "rm --no-preserve-root", r"--no-preserve-root\b"),
    _rule(
        Code.DANGEROUS_EXEC,
        "shell eval of a string or expansion",
        r"\beval\s+(?:[\"']|\$[({A-Za-z_])",
    ),
    _rule(Code.DANGEROUS_EXEC, "os.system call", r"\bos\.system\s*\("),
    replace(
        _rule(
            Code.DANGEROUS_EXEC,
            "subprocess call with a shell",
            r"\bsubprocess\.\w{1,20}\s*\([^\n]{0,300}shell\s*=\s*True",
        ),
        joins_brackets=True,
    ),
    _rule(Code.DANGEROUS_EXEC, "child_process module", r"\bchild_process\b"),
    _rule(Code.DANGEROUS_EXEC, "reverse shell through /dev/tcp", r"/dev/tcp/"),
    _rule(
        Code.DANGEROUS_EXEC,
        "netcat executing a program",
        r"\b(?:nc|ncat|netcat)\b[^\n]{0,100}?(?<!\S)(?:-[A-Za-z]{0,5}e|--exec|--sh-exec)\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "filesystem formatting command",
        r"\bmkfs(?:\.[a-z0-9]{1,10})?\b",
    ),
    _rule(Code.DANGEROUS_EXEC, "dd writing to a device", r"\bdd\b[^\n]{0,100}?\sof=/dev/"),
)

_DYNAMIC_RULES: Final = (
    _rule(Code.DYNAMIC_CODE_EXECUTION, "eval call", r"\beval\s*\("),
    _rule(Code.DYNAMIC_CODE_EXECUTION, "exec call", r"\bexec\s*\("),
    _rule(Code.DYNAMIC_CODE_EXECUTION, "Function constructor", r"\bnew\s+Function\s*\("),
    _rule(Code.DYNAMIC_CODE_EXECUTION, "__import__ call", r"__import__\s*\("),
    _rule(
        Code.DYNAMIC_CODE_EXECUTION,
        "dynamic module import",
        r"\bimportlib\.import_module\s*\(",
    ),
    _rule(
        Code.DYNAMIC_CODE_EXECUTION,
        "unsafe deserialization",
        r"\b(?:pickle|marshal)\.loads?\s*\(",
    ),
    replace(
        _rule(
            Code.DYNAMIC_CODE_EXECUTION,
            "compile in exec mode",
            r"\bcompile\s*\([^\n]{0,200}[\"']exec[\"']",
        ),
        joins_brackets=True,
    ),
    _rule(
        Code.DYNAMIC_CODE_EXECUTION,
        "PowerShell expression evaluation",
        r"\bInvoke-Expression\b|\biex\s",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.DYNAMIC_CODE_EXECUTION,
        "vm context execution",
        r"\bvm\.runIn\w{0,20}Context\s*\(",
    ),
)

_MINING_RULES: Final = (
    _rule(
        Code.CRYPTO_MINING,
        "cryptocurrency miner name",
        r"\b(?:xmrig|xmr-stak|cpuminer|minerd|ethminer|nbminer|lolminer|cgminer|bfgminer"
        r"|phoenixminer|coinhive|cryptonight)\b",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.CRYPTO_MINING,
        "mining pool protocol URL",
        r"stratum\+(?:tcp|ssl|tls)://",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.CRYPTO_MINING,
        "mining pool host",
        r"\b(?:minexmr|nanopool|supportxmr|f2pool|2miners|ethermine)\b",
        flags=re.IGNORECASE,
    ),
)

_UNICODE_RULES: Final = (
    _rule(
        Code.HIDDEN_UNICODE,
        "bidirectional control, zero-width, invisible or tag character",
        r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff"
        r"\U000e0000-\U000e007f]",
    ),
)

_NETWORK_RULES: Final = (
    _rule(
        Code.SUSPICIOUS_NETWORK,
        "plain http URL",
        r"\bhttp://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?![A-Za-z0-9.@:%\\-]))",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.SUSPICIOUS_NETWORK,
        "URL with a raw IPv4 host",
        r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://(?:[^\s/@]{1,100}@)?"
        r"(?P<ip>(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9])",
        accept=_accept_remote_address,
    ),
    _rule(
        Code.SUSPICIOUS_NETWORK,
        "tunnel, paste or collector host",
        r"\b(?:ngrok\.io|ngrok-free\.app|trycloudflare\.com|serveo\.net|localtunnel\.me"
        r"|pastebin\.com|transfer\.sh|webhook\.site|requestbin|pipedream\.net|interact\.sh"
        r"|burpcollaborator\.net|oast\.(?:fun|me|pro|live|site|online))\b",
        flags=re.IGNORECASE,
    ),
    _rule(
        Code.SUSPICIOUS_NETWORK,
        "network relay tool or onion address",
        r"\bsocat\b|\b(?:ncat|netcat)\b|\.onion\b",
        flags=re.IGNORECASE,
    ),
)

_EXFIL_RULES: Final = (
    _rule(
        Code.POTENTIAL_EXFILTRATION,
        "credential store path",
        r"(?<![\w.-])\.ssh(?![\w-])|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|/etc/shadow\b"
        r"|/etc/passwd\b|\.git-credentials\b|\.config/gh/hosts\.yml|\.pypirc\b|\.npmrc\b"
        r"|\.docker/config\.json|\bsecurity\s+find-generic-password\b",
    ),
    _rule(
        Code.POTENTIAL_EXFILTRATION,
        "upload of file contents",
        r"\bcurl\b[^\n]{0,300}?\s(?:" + _CURL_SHORT + r"d\s*@|--data[a-z-]{0,15}[=\s]\s*@"
        r"|" + _CURL_SHORT + r"F\s*[^\s=]{1,100}=@|--upload-file\b|" + _CURL_SHORT + r"T\s*\S)",
    ),
    _rule(
        Code.POTENTIAL_EXFILTRATION,
        "wget posting data",
        r"\bwget\b[^\n]{0,300}?\s--post-(?:file|data)\b",
    ),
    _rule(
        Code.POTENTIAL_EXFILTRATION,
        "environment or encoded data piped to the network",
        r"\b(?:env|printenv|base64)\b[^|\n]{0,200}\|(?!\|)\s*(?:curl|wget|nc|ncat|netcat)\b",
    ),
)

RULES: Final[tuple[ScanRule, ...]] = (
    *_SECRET_RULES,
    *_EXEC_RULES,
    *_DYNAMIC_RULES,
    *_MINING_RULES,
    *_UNICODE_RULES,
    *_NETWORK_RULES,
    *_EXFIL_RULES,
)
"""Every scan rule in application order."""


def _matches(rule: ScanRule, line: str) -> bool:
    accept = rule.accept
    if accept is None:
        return rule.pattern.search(line) is not None
    return any(accept(match) for match in rule.pattern.finditer(line))


def _continues(line: str) -> bool:
    """True when ``line`` ends in an odd number of backslashes (a shell line continuation)."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _continuation_runs(lines: Sequence[str]) -> list[tuple[int, int, str]]:
    """``(first, last, joined)`` for each run of continued lines, joined as a shell does."""
    runs: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        first = index
        parts: list[str] = []
        while index + 1 < len(lines) and _continues(lines[index]):
            parts.append(lines[index][:-1])
            index += 1
        if index > first:
            parts.append(lines[index])
            runs.append((first, index, "".join(parts)))
        index += 1
    return runs


def _bracket_depth(line: str, depth: int) -> int:
    """Depth after ``line``; quotes are skipped and end at the line break, depth never < 0."""
    quote = ""
    escaped = False
    for char in line:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char in _QUOTES:
            quote = char
        elif char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth = max(depth - 1, 0)
    return depth


def _bracket_runs(lines: Sequence[str]) -> list[tuple[int, int, str]]:
    """``(first, last, joined)`` for each run of lines held together by an open bracket."""
    runs: list[tuple[int, int, str]] = []
    depth = 0
    first = 0
    for index, line in enumerate(lines):
        if depth == 0:
            first = index
            if _BRACKET_RE.search(line) is None:
                continue
        depth = _bracket_depth(line, depth)
        if depth > 0 and index - first + 1 < _MAX_BRACKET_LINES:
            continue
        if index > first:
            runs.append((first, index, " ".join(part.strip() for part in lines[first : index + 1])))
        depth = 0
    if depth > 0 and len(lines) - 1 > first:
        runs.append((first, len(lines) - 1, " ".join(part.strip() for part in lines[first:])))
    return runs


def _scan(text: str, path: str, rules: Sequence[ScanRule]) -> tuple[Finding, ...]:
    lines = text.split("\n")
    findings: list[Finding] = []
    seen: set[tuple[Code, int]] = set()

    def report(rule: ScanRule, line_number: int) -> None:
        seen.add((rule.code, line_number))
        findings.append(
            Finding(code=rule.code, path=path, line=line_number, message=rule.description)
        )

    def scan_runs(runs: Sequence[tuple[int, int, str]], run_rules: Sequence[ScanRule]) -> None:
        for first, last, joined in runs:
            for rule in run_rules:
                if not _matches(rule, joined):
                    continue
                if not any((rule.code, n) in seen for n in range(first + 1, last + 2)):
                    report(rule, first + 1)

    for line_number, line in enumerate(lines, start=1):
        for rule in rules:
            if (rule.code, line_number) in seen or not _matches(rule, line):
                continue
            report(rule, line_number)
    # A CRLF line ends at its CR for continuation purposes, so ``\\`` + CRLF still joins. A
    # lone CR is not a line break for a shell and stays inside its physical line, where the
    # line-based rules already see across it.
    scan_runs(_continuation_runs([line.rstrip("\r") for line in lines]), rules)
    bracket_rules = [rule for rule in rules if rule.joins_brackets]
    if bracket_rules:
        scan_runs(_bracket_runs(lines), bracket_rules)
    findings.sort(key=lambda finding: finding.line or 0)
    return tuple(findings)


def scan_text(text: str, *, path: str) -> tuple[Finding, ...]:
    """Apply every rule to ``text``; messages never contain the matched text."""
    return _scan(text, path, RULES)


def find_secrets(text: str, *, path: str) -> tuple[Finding, ...]:
    """Apply only the ``literal-secret`` rules to ``text``."""
    return _scan(text, path, _SECRET_RULES)
