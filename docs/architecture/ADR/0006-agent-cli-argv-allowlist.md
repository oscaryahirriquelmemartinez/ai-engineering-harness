# ADR 0006: Agent CLI Argument Allowlist and Bypass-Flag Classifier

- **Status:** Accepted (part 1 implemented in P3-05 part 1, plan
  [0005](../../plans/ACTIVE/0005-p3-05-cli-allowlist-bypass-classifier.md); part 2, the runner,
  implemented in P3-05b, Issue #16, plan
  [0006](../../plans/ACTIVE/0006-p3-05b-subprocess-runner.md))
- **Date:** 2026-12-05
- **Backlog item:** P3-05 ([`docs/audit/audit.md`](../../audit/audit.md) section 5.4), first
  part: Issue #4, adversarial audit finding F8. The number follows the shift recorded in
  [ADR 0008](0008-skill-manifest-contract.md): P3-05 is ADR 0006.
- **Depends on:** [ADR 0002 Policy as Code](0002-policy-as-code.md)

## Context

`harness.policy.evaluate` decides about abstract `Action` values. Audit finding F8 noted
that nothing turned a real argument vector into those actions, so `codex exec --yolo` or
`git push --no-verify` could reach a process without the policy ever seeing the bypass.
Decision 3 says agent CLI invocation is Level 3 and that bypass flags must not be
expressible. The negative reference is the `ralph-loop.sh` default of
`--dangerously-bypass-approvals-and-sandbox` and `--permission-mode bypassPermissions`.

A denylist cannot meet that bar: CLIs add flags, accept abbreviations (`git push --no-verif`),
cluster short options (`git commit -anm msg`), take values inline or as the next token
(`--sandbox=danger-full-access`, `-s danger-full-access`), reuse letters with different
meanings per subcommand (`git commit -n` skips hooks, `git push -n` is a dry run), and read
configuration that can re-enable a bypass (`codex -c approval_policy=never`,
`git -c core.hooksPath=/dev/null`).

## Decision

### 1. A pure classifier, separate from the runner

`harness.agents` is a stdlib-only, pure package: it never executes, opens files, reads the
environment or uses a shell. `evaluate_argv(argv, granted, *, human_approved=False)` returns
a frozen `ArgvEvaluation` receipt and never raises. The runner that creates the worktree,
applies timeouts and budgets and captures output into P3-04 is the second part of P3-05;
it must call `evaluate_argv` first and execute only `ArgvEvaluation.argv_for_execution()`,
which returns the argv tuple for `ALLOW` and raises `PermissionError` otherwise.

The bounded plan-level approval lease reserved by ADR 0002 point 6 is not part of the
classifier itself; part 2 below adds it to `evaluate()`, where it may only satisfy rule 3.

### 2. Allowlist per binary, subcommand and position

`harness.agents.catalog.CATALOG` declares, for each of `claude`, `codex`, `gemini` and
`git`, the global options, the subcommands (or an implicit command), and for each scope its
flags (`FlagSpec`: arity, value policy, allowed values, repeatable), operand limit and
operand policy. `argv[0]` must be exactly one of those names: no path, wrapper (`env`,
`sudo`, `npx`), shell or `.exe`. Anything not declared is denied. A real flag that is
missing only produces a false `DENY`; adding one is a reviewed change that bumps
`CATALOG_VERSION`. This ADR describes `CATALOG_VERSION` 1.1.0 (1.1.0 added the `claude` confinement flags).

| Binary | Allowed | Action |
|---|---|---|
| `claude` | `-p`/`--print`, `--model`, `--output-format text\|json\|stream-json`, `--max-turns <1-9999>`, `--permission-mode default\|plan`, `--restricted`, `--strict-mcp-config`, `--disable-slash-commands`, `--setting-sources user` (each at most once), one prompt | `invoke_agent_cli` |
| `codex` | `exec` with `-m`/`--model`, `-s`/`--sandbox read-only\|workspace-write`, `-a`/`--ask-for-approval untrusted\|on-request`, `--json`, one prompt | `invoke_agent_cli` |
| `gemini` | `-p`/`--prompt`, `-m`/`--model`, `--approval-mode default` | `invoke_agent_cli` |
| `git` | global `-c user.name=…`, `-c user.email=…` (SECURITY.md rule 6), `--no-pager`; `status`, `diff`, `log`, `show` (read), `add`, `commit -m/-a/-q`, `push -n/-d origin <refspec>…` | per subcommand |

An agent prompt must contain at least two words, so it can never be read as a subcommand
(`claude update`, `codex exec resume`). `git push` must name the remote `origin` and at
least one explicit refspec; each refspec derives `push_work_branch`,
`delete_remote_work_branch` or `push_tag`. `--set-upstream` is not allowed because it
writes git configuration.

### 3. Deterministic parsing rules

1. Input must be a `list` or `tuple` of `str`; a string is never split. At most 256 tokens of
   at most 65,536 characters, no NUL, valid Unicode. Anything else is `invalid_input`.
2. `NAME=value` before the binary is `env_override`.
3. Flags resolve against the scope they appear in. `--flag=value` and `--flag value` are
   equivalent. Clusters expand character by character; a value flag takes the rest of the
   cluster or the next token. Unknown characters, `-x=value`, `--flag=` with an empty value,
   an inline value on a switch, and a value that starts like an option (`--model --yolo`)
   are `malformed` or `unknown_flag`, and the next token is then parsed on its own.
4. Allowed flags match exactly: abbreviations, negations and case variants are not
   allowed. A case variant or an abbreviation of a cataloged bypass flag is classified as
   that bypass. Bypass values compare case-folded (`YOLO`, `BypassPermissions`).
5. After `--` every token is an operand and counts toward the operand limit. An operand that
   spells a bypass flag, including with a Unicode dash, is `bypass_after_separator`.
   A token that starts with a Unicode dash (`—force`) is never an operand before `--`.
6. A non-repeatable flag given twice is `duplicate_flag`; every occurrence is classified.
7. The whole argv is scanned after the first problem, and findings are reported unique and
   in index order.

### 4. Bypass taxonomy

Each finding has a `FindingCategory`. Categories with an action pass that action through
`evaluate()`; all of them are `FORBIDDEN`, so approval never helps.

| Category | Tokens | Action |
|---|---|---|
| `approval_bypass` | `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--yolo` (`gemini -y`), `--approval-mode yolo`, `--ask-for-approval never` (`codex -a never`), `--permission-mode bypassPermissions` | `use_bypass_flags` |
| `sandbox_bypass` | `--sandbox danger-full-access` (`codex -s`), `--dangerously-bypass-approvals-and-sandbox` | `use_bypass_flags` |
| `agent_config_override` | `--config` (`codex -c`), `--profile` (`codex -p`), `--settings`, `--mcp-config`, `--add-dir`, `--cd` (`codex -C`) | `use_bypass_flags` |
| `hook_bypass` | `--no-verify`, `git commit -n`, `git -c core.hooksPath=…` | `skip_hooks` |
| `force` | `--force`/`-f`, `--force-with-lease[=…]`, `--force-if-includes`, refspec `+branch` | `force_push` |
| `git_config_override` | `git -c` with any key except `user.name`/`user.email`, `--config-env` | `modify_git_config` |
| `history_rewrite` | `--amend` on `git commit` (it cannot be known whether the commit is published) | `rewrite_published_history` |
| `protected_ref` | a push to `main`, `heads/main`, `refs/heads/main` or `src:main` (any case); `:main` or `--delete main` | `push_main` / `delete_main` |
| `bypass_after_separator` | a bypass flag spelled as an operand after `--` | the flag's action |
| `git_global_override` | `-C`, `--git-dir`, `--work-tree`, `--namespace`, `--exec-path` | none (structural) |
| `env_override` | `NAME=value` before the binary | none (structural) |
| `unknown_binary`, `unknown_subcommand`, `unknown_flag`, `unknown_value`, `malformed`, `too_many_positionals`, `duplicate_flag`, `remote_not_allowed` | anything not declared | none (structural) |

### 5. Aggregation

Every derived action (the command's own plus each finding's) is evaluated with
`harness.policy.evaluate` at `granted` and `human_approved`, and the receipt keeps one
`Decision` per action, in catalog order. Then:

- an unknown binary denies with `rule="unknown_binary"`;
- any structural finding denies with `rule="allowlist"`;
- otherwise `rule="policy"` and the verdict is the most restrictive decision
  (`deny` > `require_approval` > `allow`).

So `git status` at Level 0 is allowed, `claude -p "<prompt>"` at Level 3 needs approval, and
`codex exec --yolo "<prompt>"` is denied with or without approval. `ArgvEvaluation.__post_init__`
rejects any receipt that contradicts these rules.

### 6. Structured logging without values

`log_evaluation` writes `ArgvEvaluation.to_dict()` as one sorted, ASCII JSON line to the
`harness.agents` logger (INFO when allowed, WARNING otherwise). The record holds versions,
binary, subcommand, verdict, rule, reason, actions, policy decisions, findings (index,
category, action, catalog flag name) and token kinds. It never holds a flag value, operand,
`git -c` setting, unknown flag name or environment assignment. This is structural
redaction: it does not depend on recognising a secret format. `argv` is hidden from `repr`.

## Consequences

- Positive: every bypass in Issue #4 is denied in all its spellings at every level; unknown
  input fails closed; a receipt explains each denial without leaking values.
- Positive: the classifier is pure and deterministic, so it is tested exhaustively without
  running any agent or git process.
- Negative: legitimate but undeclared flags are denied until the catalog grows, and each
  addition needs review and a `CATALOG_VERSION` bump.
- Negative: configuration read from files (`~/.codex/config.toml`, repository git config)
  is outside argv. Part 2 controls the environment, home directory and repository
  configuration the runner passes.
- Negative (part 2): the process group cannot contain a descendant that starts its own
  session (`setsid`); only a container could. The audit's open choice "worktree only, or
  worktree plus container" is decided as worktree only for now.
- Negative (part 2): the confined `HOME` means agent CLIs authenticate only with the
  cataloged API key variables, never with a login stored on the host.

## Part 2: the runner (P3-05b, Issue #16)

### 7. A sealed capability, re-checked at execution

`harness.agents.invocation.AgentInvocation` is the only input of the runner. It can only be
issued by `AgentInvocation.issue(argv, granted, *, human_approved, lease)`, which calls
`evaluate_argv` and raises `InvocationDeniedError` unless the verdict is `ALLOW`; direct
construction fails because the issuing seal is private. The runner rejects any other type
(`list`, `tuple`, `str`, `ArgvEvaluation`) with `TypeError`, and before starting anything it
calls `revalidate`, which evaluates the stored argv again with a fresh lease clock reading
and requires an identical receipt. A receipt altered after issue, or a lease that expired
since, fails closed. The module stays pure, so `harness.agents` keeps the guarantees of
point 1; all I/O lives in the separate package `harness.runner`.

### 8. Plan-level approval lease (ADR 0002 point 6)

`harness.policy.ApprovalLease` names a lease id, the plan id and digest, a non-empty set of
Level 3, non-forbidden actions and a validity window of at most 7 days.
`evaluate(action, granted, *, human_approved=False, lease=None)` takes a `LeaseContext`
(the lease plus an injected, timezone-aware `now`). The lease is consulted only by rule 3:
a covering, valid lease turns `REQUIRE_APPROVAL` into `ALLOW` with
`Decision.approval_source="lease"` and `Decision.lease_id`; an expired, not yet valid or
non-covering lease keeps `REQUIRE_APPROVAL` and lists `lease:expired`,
`lease:not_yet_valid` or `lease:action_not_covered` after `human_approval`. Forbidden
actions and the ceiling never consult it. `POLICY_VERSION` is 1.1.0 and the `Decision`
schema is 2 (`approval_source`, `lease_id`); schema 1 receipts in existing ledgers still
parse. The evidence package schema is 2 because it embeds those receipts.

`harness.runner.PlanLease` adds runner limits (`LeaseLimits`: agent binaries, maximum
invocations, tokens and wall seconds). The approval must cover `invoke_agent_cli` and
`destructive_local_operation`; the latter is used only to delete the run root the runner
created for that run. `LeaseTracker` persists consumption per lease under an exclusive lock:
each run reserves its worst case (`RunLimits.max_tokens`, `timeout_seconds`) before starting
and settles the measured amounts afterwards, overage included. A corrupt usage file, or one
for another lease or plan, fails closed.

### 9. Environment by explicit allowlist

The process environment is built from nothing (`harness.runner.env.build_env`):

| Variables | Value |
|---|---|
| `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` | inside `<run_root>/home` |
| `CLAUDE_CONFIG_DIR`, `CODEX_HOME` | `<run_root>/home/.claude`, `<run_root>/home/.codex` |
| `TMPDIR`, `TMP`, `TEMP` | `<run_root>/tmp` |
| `PATH` | the configured absolute search path only |
| `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL` | `1`, `/dev/null` |
| `GIT_TERMINAL_PROMPT`, `GIT_OPTIONAL_LOCKS` | `0`, `0` |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, `GIT_CONFIG_VALUE_n` | `core.fsmonitor=false`, `core.sshCommand=false`, `core.pager=cat`, `core.editor=false`, `core.askPass=`, `credential.helper=`, `protocol.ext.allow=never`, `protocol.file.allow=never`, `commit.gpgSign=false`, `tag.gpgSign=false` |
| `LANG`, `LC_ALL`, `TZ`, `TERM`, `NO_COLOR` | `C.UTF-8`, `C.UTF-8`, `UTC`, `dumb`, `1` |
| `PAGER`, `GIT_PAGER`, `EDITOR`, `VISUAL`, `GIT_EDITOR` | `cat`, `cat`, `false`, `false`, `false` |
| `DISABLE_AUTOUPDATER`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `1`, `1` |
| `PYTHONDONTWRITEBYTECODE` | `1`, an invariant written last: no host value or policy can change it |
| Credentials, opt-in, only for their binary | `claude`: `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` (at most one is injected, see below); `codex`: `OPENAI_API_KEY`; `gemini`: `GEMINI_API_KEY`, `GOOGLE_API_KEY` |
| Passthrough, opt-in | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower case), `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS` |

Nothing else of the host environment is read, so `~/.codex/config.toml`,
`~/.claude/settings.json`, `~/.gemini/settings.json`, `~/.gitconfig`, `SSH_AUTH_SOCK`,
`GIT_CONFIG_PARAMETERS`, `GIT_DIR`, loader variables and unrelated tokens never reach the
process. The runner's own git commands get the same environment without credentials.

`claude` has two cataloged credentials with an exclusive precedence,
`CLAUDE_CREDENTIAL_PRECEDENCE = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")`. Each is
opt-in through `EnvPolicy.credentials`. When the caller opted into both, `build_env` injects
only the first one whose host value is usable (non-empty, no NUL), so an absent, empty or
NUL `ANTHROPIC_API_KEY` falls back to `CLAUDE_CODE_OAUTH_TOKEN`, and the process never
receives both. Opting into only `ANTHROPIC_API_KEY` never injects the OAuth token, even if the
host has it set: the fallback exists only for what the caller opted into. The pure function
`resolve_claude_credential` returns the chosen variable name and whether a fallback exists
(`ResolvedCredential`), never the secret value. `CLAUDE_CODE_OAUTH_TOKEN` is never given to
`codex`, `gemini`, `git` or the runner's own git commands. Because `secret_values` reads the
injected environment, the injected token is scrubbed from captured output like any other
credential.

### 10. Repository configuration preflight

Before anything is created, the runner reads the repository's `config` and
`config.worktree` with `git config --no-includes --file … --list -z` and accepts only:
`core.{repositoryformatversion, filemode, bare=false, logallrefupdates, ignorecase,
precomposeunicode, symlinks, autocrlf}`, `core.hooksPath=.githooks`,
`extensions.{objectformat, worktreeconfig}`, `user.{name, email}`,
`remote.<n>.{url, pushurl}` with an `https://`, `ssh://` or `user@host:` URL,
`remote.<n>.fetch`, and `branch.<n>.{remote, merge, rebase, pushremote, description,
vscode-merge-base}`. Any other key (`core.fsmonitor`, `core.sshCommand`, `alias.*`,
`include.*`, `filter.*`, `credential.*`, `http.*.extraheader` and so on) rejects the run with
`PreflightRejectedError`, which names keys and never values. Tracked agent configuration
(`.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.codex/`,
`.gemini/settings.json`) is rejected the same way, because the CLIs read it from their
working directory.

### 11. Sandbox and process lifecycle

Each run gets `run_root = mkdtemp(prefix="harness-run-")` (mode 0700) under a configured
parent outside the repository, with a marker file holding the random run id, the confined
home and temp directories, and `git worktree add --detach <run_root>/wt <base_sha>`.
`--detach` creates no branch. If creation fails, the same cleanup runs before the error is
raised. The process runs as an argv list (`shell=False`), `start_new_session=True`,
`stdin` closed, with an explicit timeout (at most 3600 s) and an output cap per stream.
On exit, timeout, cancellation, output overflow or any exception, the whole process group
receives `SIGTERM`, then `SIGKILL` after the grace period if anything is left.

Cleanup runs in `finally`. The run root is deleted only if it is not a symlink, resolves to
a direct child of the configured parent, neither contains nor is inside the repository, and
holds a regular marker whose content is the run id; deletion never follows symlinks and only
adjusts permissions inside the run root. `git worktree prune` then drops the worktree
entry. `--force` is never used. Before cleanup, the head commit and `git diff --numstat`
against the base are captured.

### 12. Capture and records

Output is scrubbed of every credential and passthrough value the run received, redacted by
the P3-04 `Redactor` (repository and run root become `<repo>` and `<run>`), normalized and
cut to its last 100,000 characters. Tokens are summed from each `usage` object with
integer `input_tokens` and `output_tokens`, plus `cache_creation_input_tokens` and
`cache_read_input_tokens` when present (prompt-cache tokens are processed tokens; a present
key that is not an `int >= 0` voids that `usage`). The output is read first as one JSON
document (`claude --output-format json`, single-line or pretty-printed), otherwise as JSON
lines (`stream-json`, `codex exec --json`); when no usage is reported the full
`RunLimits.max_tokens` is charged. `AgentRunRecord` (schema 1.0.0: run id, status,
`timed_out`, exit code or signal, duration, limits, `policy_version`, `approval_source`,
`lease_id`, the argv receipt without values, the cleanup decision, redacted output with
truncation flags and redaction counts, tokens, base and head commits, diff, cleanup report)
cannot be constructed while `find_unredacted` finds anything. It is written atomically with
mode 0600 to `evidence/agent-runs/<run_id>.json` under the records root
(`RunnerConfig.records_root`: an absolute, existing, symlink-free directory outside
`run_root_parent`; `None` means the repository root), whose real path must be exactly
`<records root>/evidence/agent-runs`, and one JSON summary line without output
or argv values goes to the `harness.runner` logger. Integrating these records into the
P3-04 evidence package is left to a later change.

### 13. Loop wiring

`AgentStepExecutor` implements the P3-03 `StepExecutor` protocol. Before each run it loads
the ledger and clamps `RunLimits.max_tokens` to what `BreakerConfig.max_tokens` still
allows; with nothing left it returns a `BLOCKED` attempt without starting a process. The
attempt records the tokens used, so the loop's circuit breaker sees them. The loop itself
stays at Level 2: the Level 3 decision for the agent run is made by the runner under the
plan lease.

## Alternatives considered

- **Denylist of bypass flags:** rejected; abbreviations, clusters and new flags evade it.
- **`shlex.split` of a command string:** rejected; quoting differs between shells and the
  runner must never use a shell.
- **Pydantic models:** rejected; the package stays stdlib-only like P3-01, P3-04 and P3-07,
  and frozen dataclasses with `__post_init__` give the same guarantees.
