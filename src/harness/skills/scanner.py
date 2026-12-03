"""Deterministic static content scan for skill files (P3-07, ADR 0008).

``RULES`` is a fixed, ordered table of bounded regular expressions applied line by line. A
finding carries the rule description and never the matched text, so the report cannot leak
a secret. At most one finding is emitted per ``(code, line)``. The scan is a heuristic: it
catches the common shapes of the attacks it lists and is evadable by obfuscation (ADR 0008,
residual risks). This module performs no I/O.
"""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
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


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanRule:
    """One scan rule; ``accept`` may veto a regular-expression match."""

    code: Code
    description: str
    pattern: re.Pattern[str]
    accept: Callable[[re.Match[str]], bool] | None = None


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


def _is_recursive(flags: str) -> bool:
    for part in flags.split():
        if part == "--recursive":
            return True
        if not part.startswith("--") and ("r" in part or "R" in part):
            return True
    return False


def _accept_rm(match: re.Match[str]) -> bool:
    target = match.group("target").strip("\"'")
    return _is_recursive(match.group("flags")) and _RM_TARGET_RE.fullmatch(target) is not None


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
)

_EXEC_RULES: Final = (
    _rule(
        Code.DANGEROUS_EXEC,
        "download piped into an interpreter",
        r"\b(?:curl|wget)\b[^|\n]{0,300}\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+){0,3})?"
        r"(?:sh|bash|zsh|ksh|dash|python[0-9.]*|perl|ruby|node)\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "interpreter reading a download through process substitution",
        r"\b(?:bash|sh|zsh|ksh|dash|source)\s+<\(\s*(?:curl|wget)\b",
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
        r"\bgit\s+(?:commit|push|merge|rebase|am|cherry-pick)\b[^\n]{0,200}?\s--no-verify\b",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "forced git push",
        r"\bgit\s+push\b[^\n]{0,200}?\s(?:--force(?:-with-lease)?\b|-f\b)",
    ),
    _rule(
        Code.DANGEROUS_EXEC,
        "recursive delete of the filesystem root or home directory",
        r"\brm\s+(?P<flags>(?:-{1,2}[A-Za-z][A-Za-z-]*\s+|--\s+){1,5})(?P<target>[^\s;&|]+)",
        accept=_accept_rm,
    ),
    _rule(Code.DANGEROUS_EXEC, "rm --no-preserve-root", r"--no-preserve-root\b"),
    _rule(
        Code.DANGEROUS_EXEC,
        "shell eval of a string or expansion",
        r"\beval\s+(?:[\"']|\$[({A-Za-z_])",
    ),
    _rule(Code.DANGEROUS_EXEC, "os.system call", r"\bos\.system\s*\("),
    _rule(
        Code.DANGEROUS_EXEC,
        "subprocess call with a shell",
        r"\bsubprocess\.\w{1,20}\s*\([^\n]{0,300}shell\s*=\s*True",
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
    _rule(
        Code.DYNAMIC_CODE_EXECUTION,
        "compile in exec mode",
        r"\bcompile\s*\([^\n]{0,200}[\"']exec[\"']",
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
        "bidirectional control, zero-width or tag character",
        r"[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff\U000e0000-\U000e007f]",
    ),
)

_NETWORK_RULES: Final = (
    _rule(
        Code.SUSPICIOUS_NETWORK,
        "plain http URL",
        r"\bhttp://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![A-Za-z0-9.-]))",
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
        r"~/\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|/etc/shadow\b"
        r"|/etc/passwd\b|\.git-credentials\b|\.config/gh/hosts\.yml|\.pypirc\b|\.npmrc\b"
        r"|\.docker/config\.json|\bsecurity\s+find-generic-password\b",
    ),
    _rule(
        Code.POTENTIAL_EXFILTRATION,
        "upload of file contents",
        r"\bcurl\b[^\n]{0,300}?\s(?:-d\s*@|--data[a-z-]{0,15}[=\s]\s*@|-F\s*[^\s=]{1,100}=@"
        r"|--upload-file\b|-T\s)",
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


def _scan(text: str, path: str, rules: Sequence[ScanRule]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    seen: set[tuple[Code, int]] = set()
    for line_number, line in enumerate(text.split("\n"), start=1):
        for rule in rules:
            if (rule.code, line_number) in seen or not _matches(rule, line):
                continue
            seen.add((rule.code, line_number))
            findings.append(
                Finding(code=rule.code, path=path, line=line_number, message=rule.description)
            )
    return tuple(findings)


def scan_text(text: str, *, path: str) -> tuple[Finding, ...]:
    """Apply every rule to ``text``; messages never contain the matched text."""
    return _scan(text, path, RULES)


def find_secrets(text: str, *, path: str) -> tuple[Finding, ...]:
    """Apply only the ``literal-secret`` rules to ``text``."""
    return _scan(text, path, _SECRET_RULES)
