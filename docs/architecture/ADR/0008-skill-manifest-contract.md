# ADR 0008: Skill and Manifest Contract

- **Status:** Accepted (implemented in P3-07, plan [0007](../../plans/ACTIVE/0007-p3-07-skill-manifest-contract.md))
- **Date:** 2026-12-01
- **Backlog item:** P3-07 ([`docs/audit/audit.md`](../../audit/audit.md) section 5.4). The audit
  lists ADR 0007 for P3-07 and ADR 0008 for P3-08. ADR 0003 went to P3-02, so every later
  number shifted by one: P3-03 is ADR 0004, P3-04 is ADR 0005, P3-05 will be ADR 0006, P3-06
  ADR 0007, P3-07 this ADR 0008 and P3-08 ADR 0009.
- **Depends on:** [ADR 0002 Policy as Code](0002-policy-as-code.md),
  [ADR 0003 Verifier Integrity Guard](0003-verifier-integrity-guard.md)

## Context

Skills are instructions that an agent loads on its own: a directory with a `SKILL.md` whose
frontmatter is always in context and whose body, references and scripts are pulled in on
demand. A skill that is malformed wastes the agent's context. A skill that is hostile is a
prompt-injection and supply-chain channel: it can hide instructions in invisible Unicode,
ship a literal secret, tell the agent to pipe a download into a shell or to bypass approvals
(Decision 3), link outside its own directory, or hide behind a symlink. A manifest that pins
external skills or plugins by tag, branch or `http` URL has the same problem one level up.

The audit evaluated four sources for this item. All of them were re-implemented from
scratch; no code or data file was copied:

- **#15 agentskills specification and validator:** the frontmatter keys and limits.
- **#17 skill size and layout tests:** the progressive-disclosure budgets and directory shape.
- **#18 `scanner.ts` rule set:** the categories of dangerous content.
- **#13 `validate.py`:** the idea of a single deterministic validator with explicit findings.

P3-07 builds the contract as a pure, stdlib-only library plus a small command line. It is
the mechanical half of "trust a skill": it never executes anything it reads.

## Decision

### 1. Decision 4 is closed: a strict stdlib parser for a YAML subset

Frontmatter is parsed by `harness.skills.frontmatter.parse_frontmatter`, written against
the standard library only. Its principle is **same meaning as YAML, or reject**: the parser
accepts only input whose meaning under YAML 1.2 (and 1.1) is exactly what the parser
produces, and rejects everything else, fail closed. It does not try to be YAML; it accepts
the small subset that skills need and refuses anything a real YAML library could read
differently.

The delimiters are exact. Line 1 must be `---` and the block ends at the next line that is
exactly `---`. A BOM, CRLF line endings, a missing opening or a missing closing line is
`frontmatter-missing`. The block is at most 8192 bytes (`frontmatter-too-large`). Values
are trimmed of ASCII spaces only: YAML does not treat U+00A0 or other Unicode spaces as
whitespace, so neither does the parser (`name: my-skill` followed by U+00A0 is `name-invalid`).

| Input | Verdict | Code |
|---|---|---|
| `key: value`, `key:` followed by 2-space `key: value` lines (one level), blank lines, full-line comments | Accepted | none |
| Double-quoted scalar with the escapes `\\`, `\"`, `\/`, `\n`, `\t`; single-quoted scalar (`''` is one quote); plain scalar | Accepted | none |
| Plain scalar that YAML resolves to a non-string: `true`, `false`, `yes`, `no`, `on`, `off`, `y`, `n`, `null`, `~`, integers (sign, `_`, `0x`, `0o`, `0b`, leading zero, `1:30`), floats (`1e3`, `.5`, `.inf`, `.nan`), dates and timestamps, `=` and `<<` | Rejected, quote it | `frontmatter-invalid-type` |
| Key that YAML resolves to a non-string (`1`, `01`, `yes`, `on`, `null`, `1.5`, a date), at either level | Rejected | `frontmatter-invalid-type` |
| Duplicate key at either level | Rejected | `frontmatter-duplicate-key` |
| Anchors (`&a`), aliases (`*a`), tags (`!!str`, `!custom`), merge key (`<<`) | Rejected | `frontmatter-unsupported-construct` |
| Flow sequences and maps (`[a]`, `{a: b}`), block scalars (`\|`, `>`), sequences (`- item`), explicit keys (`? k`), quoted keys, directives (`%YAML`), document end (`...`) | Rejected | `frontmatter-unsupported-construct` |
| Trailing comment after a plain scalar, multi-line plain scalar, unterminated quote, other escapes such as `\x41`, text after a closing quote | Rejected | `frontmatter-unsupported-construct` |
| Indentation other than 0 or 2 spaces, a nested line that does not follow a `key:` line, a second nesting level | Rejected | `frontmatter-unsupported-construct` |
| Tab, carriage return, NUL or any other control character, U+2028, U+2029 (line breaks in YAML 1.1), U+FFFE or U+FFFF (not printable in YAML) in the block | Rejected | `frontmatter-syntax` |
| `key:value` (no space), `key :`, value starting with `@` or a backtick or `-?:,]}`, value containing `: ` or ending in `:` | Rejected | `frontmatter-syntax` |

Why a hand-written parser and not a library:

- It adds no dependency (`dependencies = []` stays true).
- PyYAML and ruamel.yaml silently accept duplicate keys (the last one wins), apply YAML 1.1
  coercions (the "Norway problem": `no` is `False`, `1:30` is `90`, `0123` is `83`), expand
  aliases and, depending on the loader, build arbitrary objects. Each of those is a way for a
  skill to mean one thing to a reviewer and another to a tool.
- strictyaml rejects most of this, but pulls `ruamel.yaml` and `python-dateutil` into the
  trusted base.

### 2. Frontmatter schema and limits

Allowed keys: `name`, `description`, `license`, `compatibility`, `metadata`, `allowed-tools`.
`name` and `description` are required. Unknown keys are `frontmatter-unknown-key` (so `Name`
is rejected, not ignored) and missing ones are `frontmatter-missing-key`. Schema problems are
collected, all of them, in one pass.

| Field | Rule | Code |
|---|---|---|
| `name` | 1 to 64 ASCII characters, `^[a-z0-9]+(?:-[a-z0-9]+)*$` | `name-invalid` |
| `name` | equals the directory name | `name-mismatch` |
| `description` | 1 to 1024 characters, not blank | `description-invalid` |
| `compatibility` | at most 500 characters, not blank | `field-invalid` |
| `license`, `allowed-tools` | at most 1024 characters, not blank | `field-invalid` |
| `metadata` | mapping of string to string, at most 32 entries, keys at most 64 characters, values at most 1024 | `field-invalid`, or `frontmatter-invalid-type` for non-strings |
| any scalar field | must be a string | `frontmatter-invalid-type` |

`check_skill_md` never raises on content. `SkillCheck.document` is `None` whenever a
critical finding exists, so callers cannot use a half-valid skill.

### 3. Layout and progressive-disclosure budgets

The skills root contains one directory per skill and an optional `manifest.json`. Inside a
skill, the only top-level entries are `SKILL.md`, `LICENSE`, `LICENSE.md`, `LICENSE.txt` and
the directories `scripts`, `references` and `assets`. Names match
`[A-Za-z0-9][A-Za-z0-9._-]*` (at most 255 characters); any hidden entry is rejected.

Hard caps are critical; budgets are warnings that never block. Token counts use a
documented heuristic: `ceil(len(text) / 4)` (`CHARS_PER_TOKEN`). It is deterministic and
needs no tokenizer, and it is an estimate, not a model-specific count.

| Limit | Value | Kind | Code |
|---|---|---|---|
| `name` + `description` tokens | 100 | warning | `metadata-over-token-budget` |
| SKILL.md body tokens | 5000 | warning | `body-over-token-budget` |
| SKILL.md lines | 500 | warning | `skill-md-over-line-budget` |
| Missing link or image target | none | warning | `reference-missing` |
| SKILL.md size | 65,536 bytes | critical | `file-too-large` |
| Any other file size | 1,048,576 bytes | critical | `file-too-large` |
| Depth below the skill directory | 3 segments | critical | `layout-too-deep` |
| Files per skill | 128 | critical | `layout-too-many-files` |
| Entries in the whole tree | 4096 | critical | `tree-too-large` |
| Unexpected top-level entry | allow-list above | critical | `layout-unexpected-entry` |
| Hidden entry | none | critical | `layout-hidden-entry` |
| Entry name outside the pattern | none | critical | `layout-invalid-name` |
| No top-level `SKILL.md` | required | critical | `skill-md-missing` |
| Link outside the skill (absolute, `..`, backslash, `file:` or a drive letter such as `C:`) | none | critical | `reference-escapes-skill` |

`SKILL.md` under another spelling or location (`skill.md`, `references/SKILL.md`) and
sibling names that collide after Unicode NFC normalization and case folding are
`shadow-file`: a tool on a case-insensitive filesystem could load the wrong one.

### 4. Content scanner

`harness.skills.scanner.RULES` is a fixed, ordered table of bounded regular expressions
(no nested unbounded quantifiers) applied to every text file in three passes:

1. Each physical line.
2. Each shell logical line: physical lines joined where a line ends in an odd number of
   backslashes, with the backslash and line break removed as a shell removes them (so
   `cu\` + `rl` reads `curl`). A CRLF line ends at its CR here, so `\` + CRLF joins too; a
   lone CR is not a line break and stays inside its physical line. The join also happens
   inside quotes, where a shell keeps the backslash literal; that errs towards a finding.
3. For the rules marked `joins_brackets` only (`subprocess` with a shell, `compile` in exec
   mode): each run of lines held together by an open `(`, `[` or `{`, joined with spaces.
   Brackets inside quotes are skipped, quotes end at the line break, and a run is cut after
   64 lines so that an unbalanced bracket in prose cannot join a whole file.

A finding from a joined line is reported at its first physical line, and only when no
physical line of the run already has that code, so pass 1 findings and their line numbers
are unchanged. A finding carries the rule description and never the matched text, so a
report cannot leak what it found. At most one finding is emitted per code and line.

| Code | Severity | Detects |
|---|---|---|
| `literal-secret` | critical | AWS key ids, GitHub tokens, Slack tokens, private key blocks, Stripe live keys, Google API keys, Anthropic and OpenAI style keys, JWTs, URLs with `user:password@`, `api_key`/`secret`/`token`/`password` assignments with a 16 or more character value that has a letter and a digit and is not a placeholder, and `Authorization` (or `Proxy-Authorization`) headers with a `Bearer`, `Basic` or `token` credential of 8 or more token68 characters that mixes at least two of lowercase, uppercase and digits and is not a placeholder (`$TOKEN`, `${X}`, `<token>`, `{token}` and `YOUR_...` never match) |
| `dangerous-exec` | critical | A download piped into an interpreter, also by absolute path or through `env` (`\| /bin/bash`, `\| /usr/bin/env sh`); `bash <(curl ...)`, `bash < <(curl ...)` and `. <(curl ...)`; the Decision 3 bypass flags; `git ... --no-verify`; `git commit -n`, also inside a short-option cluster before any option that takes an argument (`-anm msg` is flagged, `-m -n` and `-man` are messages); forced `git push` (`--force`, `--force-with-lease`, `-f`, a cluster such as `-fu` or `-uf`, or a `+` refspec such as `+main`); a `git` command line that names `core.hooksPath` (`-c`, `--config-env`, `git config`), and a `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_GLOBAL` or `GIT_CONFIG_SYSTEM` variable on the same line as `hooksPath`; a shell running a downloaded command string (`sh -c "$(curl ...)"`, `` bash -c `wget ...` ``); `rm` with a recursive flag anywhere among its arguments and `/`, `~` or `$HOME` among its operands (`rm -rf ./tmp /`, `rm / -rf`); `--no-preserve-root`; shell `eval` of a string or expansion; `os.system`; `subprocess` with a shell; `child_process`; reverse shells; `mkfs`; `dd` to a device. The `git` rules see through up to eight global options before the subcommand (`git -C . push --force`, `git --git-dir x commit --no-verify`) |
| `dynamic-code-execution` | critical | `eval(`, `exec(`, `new Function(`, `__import__(`, `importlib.import_module(`, `pickle`/`marshal` loads, `compile(..., "exec")`, `Invoke-Expression`, `vm.runIn...Context(` |
| `crypto-mining` | critical | Miner binaries, `stratum+tcp://` style URLs, well-known pool hosts |
| `hidden-unicode` | critical | Bidirectional controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), zero-width and invisible characters (U+00AD, U+200B to U+200D, U+2060 to U+2064, U+FEFF), the tag block (U+E0000 to U+E007F) |
| `suspicious-network` | warning | Plain `http://` (except loopback with an optional port and nothing that makes it userinfo: `http://localhost@evil.tld` and `http://127.0.0.1:80@evil.tld` are flagged), URLs with a raw IPv4 host, tunnel, paste and collector hosts, `socat`, `netcat`, `.onion` |
| `potential-exfiltration` | warning | Credential store paths (a `.ssh` path segment anywhere: `~/.ssh`, `$HOME/.ssh/`, `/root/.ssh/`), uploads of file contents with `curl` (including `-T/path` with no space and a cluster of flags without arguments in front of `-T`, `-d` or `-F`, such as `-sT /path`) or `wget`, environment or base64 output piped to the network |

Critical rules block; warnings are reported for the reviewer. The `rm` rule reads up to 32
arguments until `;`, `&`, `|`, a redirection, a parenthesis or a backtick; it treats every
word after `--` as an operand (`rm -rf -- /` is flagged, `rm -- -rf /` is not). The tests hold a positive and a
negative example for every rule (for example `api_key = "${API_KEY}"`, `rm -rf build/` and
`caf\u00e9` must not match). A false positive is fixed by rewording the skill or by amending
this ADR with a narrower rule; there is no inline suppression comment.

### 5. Manifest

`manifest.json` at the root is optional. It is strict JSON parsed with the standard library:
duplicate keys at any depth are `manifest-duplicate-key`, `NaN` and `Infinity` and a
non-object top level are `manifest-invalid-json`. The schema has exactly `schema_version`
(the integer `1`, not `true`, not `"1"`) and `sources` (a list of at most 256).

Each source has `name` (a valid skill name), `kind` (`skill` or `plugin`), `url` and `sha`,
and optionally `path` and `description` (1 to 1024 characters).

| Rule | Code |
|---|---|
| Unknown key | `manifest-unknown-key` |
| Missing key | `manifest-missing-key` |
| Wrong type or value (version, name, kind, description, too many sources) | `manifest-invalid-field` |
| Two sources with the same `name` | `manifest-duplicate-entry` |
| `sha` is not exactly 40 lowercase hexadecimal characters (tags, branches, short or uppercase SHAs) | `manifest-unpinned-ref` |
| `url` is not `https://` with a host and no userinfo, or any string value anywhere starts with `scheme://` other than `https://` | `manifest-insecure-url` |
| `path` is empty, absolute, contains a `..` segment, a backslash or NUL | `manifest-path-traversal` |
| The manifest text contains a literal secret | `literal-secret` |

Pinning by commit SHA means a manifest entry names content, not a moving ref. The check
validates the shape of the pin; it does not fetch anything.

### 6. Tree integrity

The tree is read with `os.scandir(follow_symlinks=False)` and is never followed through a
symlink. A symlink is `symlink`, a FIFO, socket or device is `special-file`, and a manifest
under another spelling or location (`Manifest.json`, `assets/plugin.json`, a nested
`manifest.json`, `marketplace.json`) is `shadow-file`. Files are opened with
`O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, checked with `fstat` to be regular files,
and read for at most the cap plus one byte. A file that is not strict UTF-8 or contains a
NUL byte is `unscannable-file`: binary assets are rejected by design, because the scanner
cannot read them. A missing or non-directory root is `root-invalid`; a root that is itself a
symlink is `symlink`.

### 7. Report, exit codes, determinism and purity

- `Finding` is frozen and self-validating: `code`, `path` (POSIX, relative to the root, `.`
  for the root), `line` (1-based, absolute, or `None`) and `message`. Its severity is a
  property of the code (`SEVERITY`), so the two cannot disagree. `SEVERITY` is exhaustive
  and a fail-closed default: a code that is not a listed warning is critical.
- `Report` holds the sorted skill names and the deduplicated findings sorted by
  `(path, line, code, message)`. It has `ok` (no critical finding), `critical`, `warnings`
  and a JSON-safe `to_dict()` that includes `contract_version`. Equal trees give equal
  reports regardless of creation order. `CONTRACT_VERSION` is bumped whenever any verdict
  changes: the minor version when rules only get stricter (more findings, same codes and
  report shape), the major version when a code or a field of the report is removed,
  renamed or changes meaning, the patch version for a fix that removes a false positive.
- `validate_skills_tree(root)` never raises. An unexpected exception becomes one
  `internal-error` finding that names only the exception type; read errors are `io-error`
  with the exception type only, never the message or a path from the operating system.
- `python -m harness.skills ROOT [--json]` prints each finding to stderr and a summary (or
  the JSON report) to stdout. Exit 0 when no finding is critical, 1 otherwise, 2 for
  usage errors.
- Purity (the rule of ADR 0002, decision 4): `model.py`, `frontmatter.py`, `scanner.py` and
  `manifest.py` import only `re`, `json`, `unicodedata`, `posixpath`, `dataclasses`, `enum`,
  `types`, `typing`, `collections.abc`, `urllib.parse` and each other, and never call
  `open`. Only `__init__.py` touches the filesystem. Tests parse the package with `ast` to
  enforce this.
- No inline suppression comments exist in the package or its tests.

### 8. Not wired into `verify.sh` yet

P3-07 ships the validator and its tests only. The follow-up adds
`uv run python -m harness.skills .devin/skills` to `scripts/verify.sh` together with the
first real skill. `scripts/verify.sh` is a protected gate path, so that change needs
explicit verifier-guard approval, and a human raises `tests/TEST_FLOOR` (also protected) for
the tests added here.

### Version history

- `CONTRACT_VERSION` 1.0.0: first contract (P3-07).
- `CONTRACT_VERSION` 1.1.0: scanner hardening. No code, severity or report field changed;
  input that 1.0.0 passed can now produce findings. Closed bypasses: `http://` loopback
  with userinfo, `rm` with several operands or flags after the target, a download piped to
  an absolute path or `env`, `. <(curl ...)`, `git` global options before the subcommand,
  `core.hooksPath` overrides and `+` refspecs, shell line continuations and multi-line
  `subprocess`/`compile` calls, `Authorization` header credentials, more invisible Unicode,
  `.ssh` paths outside `~`, `curl -T` with no space, `git commit -n`, clustered short flags
  (`git push -fu`, `curl -sT`), `sh -c "$(curl ...)"` and `GIT_CONFIG_*` variables that
  set `hooksPath`.

## Finding codes

Every code the validator can emit. Critical findings block; warnings never block.

| Code | Severity |
|---|---|
| `root-invalid` | critical |
| `io-error` | critical |
| `internal-error` | critical |
| `tree-too-large` | critical |
| `symlink` | critical |
| `special-file` | critical |
| `shadow-file` | critical |
| `unscannable-file` | critical |
| `file-too-large` | critical |
| `layout-unexpected-entry` | critical |
| `layout-hidden-entry` | critical |
| `layout-invalid-name` | critical |
| `layout-too-deep` | critical |
| `layout-too-many-files` | critical |
| `skill-md-missing` | critical |
| `reference-escapes-skill` | critical |
| `frontmatter-missing` | critical |
| `frontmatter-too-large` | critical |
| `frontmatter-syntax` | critical |
| `frontmatter-unsupported-construct` | critical |
| `frontmatter-duplicate-key` | critical |
| `frontmatter-unknown-key` | critical |
| `frontmatter-missing-key` | critical |
| `frontmatter-invalid-type` | critical |
| `name-invalid` | critical |
| `name-mismatch` | critical |
| `description-invalid` | critical |
| `field-invalid` | critical |
| `literal-secret` | critical |
| `dangerous-exec` | critical |
| `dynamic-code-execution` | critical |
| `crypto-mining` | critical |
| `hidden-unicode` | critical |
| `manifest-invalid-json` | critical |
| `manifest-duplicate-key` | critical |
| `manifest-unknown-key` | critical |
| `manifest-missing-key` | critical |
| `manifest-invalid-field` | critical |
| `manifest-duplicate-entry` | critical |
| `manifest-unpinned-ref` | critical |
| `manifest-insecure-url` | critical |
| `manifest-path-traversal` | critical |
| `reference-missing` | warning |
| `metadata-over-token-budget` | warning |
| `body-over-token-budget` | warning |
| `skill-md-over-line-budget` | warning |
| `suspicious-network` | warning |
| `potential-exfiltration` | warning |

`tests/unit/test_skill_contract.py` fails if a code is missing from this table, if the
severity table drifts from an independent golden copy, or if a code has no reproducer.

## Consequences

- A skill or manifest can be judged by one deterministic command with no network, no
  subprocess and no dependency, and the same input always gives the same report.
- Skills are held to a smaller language than the tools that will read them. Authors must
  quote ambiguous scalars, keep frontmatter flat and ship only text files.
- Review gets a stable vocabulary: each finding has a code, a path and a line, and the
  report is safe to paste because it never repeats a secret.

## Residual risks

- The scanner is a heuristic over regular expressions. Obfuscation (string splitting,
  encodings, homoglyphs outside the listed ranges, instructions in prose) evades it, so it
  complements review and does not replace it. A known shape it does not model: a
  `subprocess` function imported by name (`from subprocess import run`).
- Rules produce false positives on prose and examples (for example a skill that teaches
  `curl | sh` is blocked). The remedy is rewording or a narrower rule in this ADR.
- CRLF files are rejected, and so are binary assets. Both are deliberate and may annoy
  authors on Windows or with images.
- Directory reads are not atomic. A parent directory swapped between the snapshot and a
  read (TOCTOU) can change what is read; `O_NOFOLLOW` only protects the final component.
- The validator is not a sandbox. It proves a tree has the contract's shape; it does not
  prove that a skill is safe to follow.
- The 4 characters per token estimate can be off by a wide margin for some languages and
  code.

## Alternatives considered

- **strictyaml:** closest in spirit, but pulls `ruamel.yaml` and `python-dateutil` into the
  trusted base, which breaks the zero-dependency rule.
- **PyYAML `safe_load`:** keeps last-wins duplicate keys, YAML 1.1 coercions and alias
  expansion, and adds a dependency.
- **JSON or TOML frontmatter:** unambiguous, but skills in the wild use YAML frontmatter and
  the agentskills specification defines it that way.
- **Importing the reference validator (`skills-ref`):** adds a dependency and its checks stop
  at the specification; it has no scanner, no integrity rules and no deterministic report.
