# ADR 0006: Agent CLI Argument Allowlist and Bypass-Flag Classifier

- **Status:** Accepted (implemented in P3-05 part 1, plan [0005](../../plans/ACTIVE/0005-p3-05-cli-allowlist-bypass-classifier.md))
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

The bounded plan-level approval lease reserved by ADR 0002 point 6 is not added here. It
belongs to the runner part, and it may still only satisfy rule 3 of `evaluate()`.

### 2. Allowlist per binary, subcommand and position

`harness.agents.catalog.CATALOG` declares, for each of `claude`, `codex`, `gemini` and
`git`, the global options, the subcommands (or an implicit command), and for each scope its
flags (`FlagSpec`: arity, value policy, allowed values, repeatable), operand limit and
operand policy. `argv[0]` must be exactly one of those names: no path, wrapper (`env`,
`sudo`, `npx`), shell or `.exe`. Anything not declared is denied. A real flag that is
missing only produces a false `DENY`; adding one is a reviewed change that bumps
`CATALOG_VERSION`. This ADR describes `CATALOG_VERSION` 1.0.0.

| Binary | Allowed | Action |
|---|---|---|
| `claude` | `-p`/`--print`, `--model`, `--output-format text\|json\|stream-json`, `--max-turns <1-9999>`, `--permission-mode default\|plan`, one prompt | `invoke_agent_cli` |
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
  is outside argv. The runner must control the environment and home directory it passes.

## Alternatives considered

- **Denylist of bypass flags:** rejected; abbreviations, clusters and new flags evade it.
- **`shlex.split` of a command string:** rejected; quoting differs between shells and the
  runner must never use a shell.
- **Pydantic models:** rejected; the package stays stdlib-only like P3-01, P3-04 and P3-07,
  and frozen dataclasses with `__post_init__` give the same guarantees.
