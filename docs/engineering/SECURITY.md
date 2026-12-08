# Security Policy

## Autonomy and push policy (Level 3)

Actions are cataloged in `harness.actions` (`REQUIRED_LEVEL`, `FORBIDDEN`) and evaluated by
the pure, fail-closed `harness.policy.evaluate` ([ADR 0002](../architecture/ADR/0002-policy-as-code.md)).
Level 3, `EXTERNAL_SIDE_EFFECTS`, always requires explicit human approval for each action.
Approval only unlocks Level 3 inside the granted level: it never raises the granted level and
never unlocks a forbidden action. Level 3 includes:

- `git push` to any remote, including creating or deleting remote branches and tags.
- Opening pull requests.
- Merging pull requests into `main`.
- Publishing packages, creating releases or deploying.
- Calling external APIs with real-world side effects (messages, payments, tickets).
- Invoking an external agent CLI. This happens only through the typed adapter of P3-05,
  inside an isolated worktree or sandbox, with explicit budgets and timeouts (Decision 3).
  Its argv is first judged by `harness.agents.evaluate_argv`
  ([ADR 0006](../architecture/ADR/0006-agent-cli-argv-allowlist.md)).
- Destructive local operations that irreversibly discard work, such as `git reset --hard`
  or `rm -rf` (`destructive_local_operation`).

Rules for pushing and agent execution:

1. Push only after `scripts/verify.sh` exits 0 on the exact commit being pushed.
2. Push only to a remote named `origin` that the human has configured; agents never add or
   change remotes.
3. Never push to or delete `main`. Changes reach `main` only through a pull request from a
   work branch with `Quality gates` passing.
4. Never use `--force`, `--force-with-lease` or `--no-verify`.
5. Never rewrite published history (`rebase`, `reset --hard`, `commit --amend` on pushed
   commits).
6. Agents never modify `git config`, except `core.hooksPath` through
   `scripts/install-hooks.sh`; commit identity is passed per command with `git -c`.
7. Never pass approval or sandbox bypass flags to an agent CLI
   (`--dangerously-bypass-approvals-and-sandbox`, `--permission-mode bypassPermissions`,
   `--dangerously-skip-permissions`, `--yolo`, `--approval-mode yolo`,
   `--sandbox danger-full-access`, `--ask-for-approval never`).
8. Never edit the verification gates (`scripts/verify.sh`, `scripts/install-hooks.sh`,
   `src/harness/verifier_guard.py`, `src/harness/path_gate.py`, `tests/TEST_FLOOR`,
   `.githooks/`, `.github/workflows/`, `[tool.*]` in `pyproject.toml`) inside the change
   those gates verify. `harness.path_gate` denies edits to these paths at every autonomy
   level, even with approval, and `scripts/verify.sh` rejects weakened `[tool.*]` tables
   (ADR 0003). A gate change is its own reviewed pull request.

The prohibitions in rules 3 to 8, the "never add or change remotes" clause of rule 2 and the
secrets rule below are the `FORBIDDEN` actions in `harness.actions`. Rule 1 (verify before
pushing) and the `origin`-only clause of rule 2 are not separate catalog actions: rule 1 is
enforced by `.githooks/pre-push`, and the remote a push targets is checked by the argv
classifier of P3-05 (`harness.agents`), which allows `git push` only to `origin`. `tests/unit/test_actions.py` fails if this policy and the catalog drift
apart. `tests/unit/test_git_hooks.py` runs `.githooks/pre-push` and `evaluate()` over one
shared table of pushes and deletions and requires both outcomes.

## Verifier integrity (P3-02)

The verifier integrity guard ([ADR 0003](../architecture/ADR/0003-verifier-integrity-guard.md))
runs inside `scripts/verify.sh` against `BASE`, under `python -I -S` so that no `.pth` path
or `sitecustomize` from the tree runs inside it. It rejects weakened `[tool.ruff]`,
`[tool.mypy]` and `[tool.pytest]` tables, any change to `[build-system]` or another
`[tool.*]` table (only `[tool.uv] exclude-newer` may move, to at least 7 days in the past),
a `uv.lock` that swaps or downgrades the toolchain, shadow configuration files,
`sitecustomize`/`usercustomize` modules, symlinks out of the repository or onto protected
paths, new file-wide suppressions (`# ruff:`, `# flake8:`, `# mypy:` directives and a
module-level PEP 484 ignore comment) beyond the `BASE` copy of each file, skipped or xfailed
tests, and a test count or floor below `tests/TEST_FLOOR`. On pull requests CI also runs the
guard copy from the target branch, on a separate runner where no code from the pull request
executes, so a pull request cannot loosen or overwrite the guard that judges it.
`tests/unit/test_verify_sabotage.py` proves each attack fails.

Residual risks:

- GitHub runs the workflow from the pull request, so a pull request that edits `ci.yml` can
  drop the trusted-copy step. GitHub Free offers no required workflows for private
  repositories. Rule 8, human review and the guard's notice of changed protected paths are
  the controls.
- The pytest report comes from the pull request's own pytest process, so a `conftest.py`
  hook can rewrite test outcomes. The cross-checked JUnit counts narrow this but do not
  close it.
- Line-level `# noqa` and `# type: ignore` are a review rule, not a guard check.
- mypy and pytest run with `site`, so `src/` is on their `sys.path`; a module named like one
  of their optional imports would run inside them. A new PyPI dependency can register a
  pytest plugin. Both reach review through the changed-file notices; the guard itself runs
  without `site`.
- `VERIFY_BASE_REF` is chosen by whoever runs `verify.sh` locally. CI sets it itself, and
  any value must be an ancestor of `HEAD`.

## Evidence redaction (P3-04)

Evidence packages ([ADR 0005](../architecture/ADR/0005-evidence-package.md)) are meant to be
pasted into pull requests, so every string is redacted before the package is validated,
digested or written. The redaction rules cover Python tracebacks (reduced to a frame count
and the exception line), the repository root (`<repo>`), private keys, known token formats,
JWTs, `Bearer`/`Basic` credentials, URL userinfo, secret-like `key=value` assignments,
e-mail addresses, temporary directories and home directories. A package that still matches
any rule cannot be constructed or parsed. Commits are recorded without author identity. The
Markdown summary shows untrusted text only inside code spans or fences, so commit subjects
cannot inject HTML or `@`-mentions. Redaction is pattern-based: a token in an unknown format,
with no secret-like name next to it, is not caught. Writing to a gate path is denied by
`harness.path_gate` after symlinks are resolved.

## CLI argument allowlist (P3-05)

`harness.agents.evaluate_argv(argv, granted, *, human_approved)`
([ADR 0006](../architecture/ADR/0006-agent-cli-argv-allowlist.md)) is a pure, fail-closed
allowlist for the argv of `claude`, `codex`, `gemini` and `git`. Only declared binaries,
subcommands, flags, values and operand counts are allowed; anything else is denied. It
classifies every spelling of a bypass (`--flag=value` and `--flag value`, short clusters,
case variants, abbreviations, operands after `--`) into its forbidden action:
`use_bypass_flags` for approval, sandbox and configuration overrides of agent CLIs,
`skip_hooks` for `--no-verify` and `core.hooksPath`, `force_push`, `modify_git_config`,
`rewrite_published_history`, `push_main` and `delete_main`. Each derived action goes through
`harness.policy.evaluate`, so approval never unlocks a finding. The structured log record of
an evaluation never contains an argument value. The argv is only ever executed as a list,
never through a shell.

## Agent CLI runner and plan lease (P3-05b)

`harness.runner.AgentRunner` ([ADR 0006](../architecture/ADR/0006-agent-cli-argv-allowlist.md)
part 2) is the only path from an argv to an agent process:

- It accepts only a sealed `AgentInvocation` issued after an `ALLOW` from `evaluate_argv`,
  and evaluates the argv again just before running it. Raw lists, strings and receipts are
  rejected; there is no shell.
- Level 3 approval comes from explicit human approval or a bounded plan-level
  `ApprovalLease` (plan id and digest, Level 3 actions only, at most 7 days). A lease can
  only satisfy rule 3 of `evaluate()`: forbidden actions (`use_bypass_flags`, `push_main`,
  `delete_main`, `skip_hooks`, `force_push`, ...) and the granted ceiling never consult it.
  Each receipt records `approval_source` and `lease_id`. Invocation, token and wall-time
  limits are reserved before a run and persisted.
- The environment is an explicit allowlist: `HOME`, `XDG_*` and `TMPDIR` point into a
  per-run directory, system and global git configuration are disabled, git settings that
  run programs are forced off, and only the cataloged API key of the binary being run (if
  opted in) and opted-in proxy or CA variables are passed. Host agent and git configuration
  files are therefore never read.
- Repository git configuration outside a fixed allowlist (`core.fsmonitor`,
  `core.sshCommand`, `alias.*`, `include.*`, a `core.hooksPath` other than `.githooks`, ...)
  and tracked agent configuration files reject the run before anything is created.
- Every run uses a detached worktree (no branch) in a 0700 run root. The process runs in
  its own process group with a mandatory timeout; the group receives `SIGTERM`, then
  `SIGKILL`. The run root is removed in `finally` after symlink, containment and marker
  checks, and the worktree entry is pruned; `--force` is never used.
- `claude` may be given `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`, each only if the
  caller opted into it. If both are opted into, only `ANTHROPIC_API_KEY` is injected, and
  `CLAUDE_CODE_OAUTH_TOKEN` only when the API key is absent, empty or contains NUL; never
  both, and never a credential that was not opted into. No other binary receives the token.
- Output is scrubbed of every credential value passed (including the injected
  `CLAUDE_CODE_OAUTH_TOKEN`), redacted by the P3-04 `Redactor` and
  truncated; a run record that still holds a redactable string cannot be created. Records are
  written with mode 0600; log lines carry no output and no argument value.

## Independent reviewer (P3-06)

`harness.review` ([ADR 0007](../architecture/ADR/0007-independent-reviewer.md)) decides
completion, so a compromised or confused reviewer must not be able to approve or write:

- The reviewer receives only the evidence package and the binding constraints. Every
  artifact is one ASCII-escaped JSON line inside fences carrying a 128-bit nonce drawn after
  the package is sealed; the verdict must sit in exactly one nonce-marked block, so evidence
  cannot forge a verdict and an echoed prompt never forms one.
- The output is parsed fail-closed: duplicate keys, `NaN`, wrong key order (justification
  after a verdict), schema or length violations, a wrong digest echo, an inconsistent
  decision, a `pass` despite missing evidence, `approve` with a failing `verify.sh`, a
  secret in the output (counted by the run's redaction), truncation and timeouts are all
  rejected with an explicit `RejectionReason`. A verdict is never rewritten, and a rejected
  output leaves the review slots pending.
- The reviewer runs through the P3-05 runner only, in a new session, with a read-only argv
  built in code (`claude --permission-mode plan --restricted --strict-mcp-config
  --setting-sources user --disable-slash-commands`, `codex exec --sandbox read-only`) and a
  mandatory timeout. The `claude` flags are confirmed in `claude --help` (2.1.337) and keep
  repository `.mcp.json`, project hooks and slash commands from running; `codex` has no
  confinement flag beyond its read-only sandbox and has not been live-verified.
  `PYTHONDONTWRITEBYTECODE=1` is always set in the child environment. `gemini` has no cataloged read-only mode and cannot review in v1. The
  repository must be clean and at the package HEAD before and after the run, and any change
  in the reviewer's worktree (tracked, untracked or ignored, or a commit) rejects the review.
- Review records are written atomically with mode 0600 under `evidence/reviews/` of the
  records root (the repository, or a configured `records_root` that must be absolute,
  existing and free of symlinks); the record id must be 32 lowercase hex characters, the
  path passes the path gate, and a symlinked directory is refused. Run records under
  `evidence/agent-runs/` get the same symlinked-directory check. The reviewer writes its run
  record only after the post-run repository check, and a reviewer that writes anywhere in
  its worktree (including `evidence/`) is still `worktree_modified`.
- `claude` review output is the `--output-format json` envelope, unwrapped fail-closed
  (malformed or `is_error` envelopes are rejected, never read as plain text) and redacted
  again after JSON decoding. Records and log lines hold no unredacted text.
- Residual risk: repository files the reviewer reads are not fenced. Containment relies on the
  read-only flags, the post-run checks and the output contract, not on the model.

## Skill and manifest contract (P3-07)

The skill and manifest contract ([ADR 0008](../architecture/ADR/0008-skill-manifest-contract.md))
judges a skills directory without executing anything in it. It blocks, as critical
findings: frontmatter that YAML could read differently (duplicate keys, anchors, aliases,
tags, ambiguous scalars), names and sizes outside the limits, files outside the layout,
links that leave the skill, symlinks, special files and shadow files, literal secrets,
dangerous execution (piping a download into a shell, bypass flags, `--no-verify`, forced
pushes, recursive deletes), dynamic code execution, crypto mining, hidden or bidirectional
Unicode, and manifest sources that are not pinned by a full commit SHA over `https`.
Findings never contain the text they matched. Suspicious network use and likely
exfiltration are warnings.

This is not yet a gate: `scripts/verify.sh` does not run it, and adding it needs verifier
guard approval together with the first skill.

Residual risks:

- The scanner is a regular-expression heuristic. Obfuscation evades it and prose can trip
  it, so it complements review and does not replace it.
- Reading a path is not atomic: a parent directory swapped during validation is a
  time-of-check to time-of-use gap that `O_NOFOLLOW` does not close.
- The validator is not a sandbox. A clean report means the tree has the contract's shape,
  not that following the skill is safe.

## Protection of `main`

### Platform limitation

The repository is private on GitHub Free. On that plan the API rejects both branch
protection and repository rulesets for private repositories:

- `GET /repos/{owner}/{repo}/branches/main/protection` and `GET /repos/{owner}/{repo}/rulesets`
  return `403` with `"Upgrade to GitHub Pro or make this repository public to enable this
  feature."`
- `PUT .../branches/main/protection` and `POST .../rulesets` return `500` with an empty body.
- `GET .../branches/main` reports `"protected": false`.

Server-side enforcement is therefore unavailable, and nothing on GitHub prevents a direct
push to `main`.

### Compensating control (active)

`.githooks/pre-push`, enabled per clone by `./scripts/install-hooks.sh`
(`git config --local core.hooksPath .githooks`), enforces the push rules locally:

| Push | Result |
|---|---|
| Any ref to `refs/heads/main`, including deletion | Rejected, exit 1 |
| A ref whose commit is not `HEAD` | Rejected, exit 1 (verify would not test it) |
| Any update while the working tree is dirty | Rejected, exit 1 |
| Work branch at `HEAD`, clean tree | Allowed only if `./scripts/verify.sh` exits 0 |
| Deletion of a work branch | Allowed, verify not needed |

The hook has no environment variable or flag to skip it. `tests/unit/test_git_hooks.py`
proves the rejection paths in isolated temporary repositories on every `verify.sh` run.

Limits of this control: it runs only in clones where `install-hooks.sh` was executed, and
`git push --no-verify` bypasses client-side hooks. Using `--no-verify` is forbidden by rule 4
and is a policy violation, but it is not technically prevented. Review the commit history of
`main` (`git log --first-parent origin/main`) to detect direct pushes.

### Upgrade trigger

Move the repository to GitHub Pro (personal) or Team (organization) as soon as either holds:
a second collaborator gets write access, or Phase 2 starts producing deployable code. Then
apply server-side protection to `main` via `gh api` and keep the hook as defense in depth:

- Pull request required before merging, `required_approving_review_count: 0` (single
  maintainer), stale reviews dismissed.
- Required status check `Quality gates` with `strict: true`.
- `enforce_admins: true`, `allow_force_pushes: false`, `allow_deletions: false`.

Confirm with `gh api repos/{owner}/{repo}/branches/main --jq .protected` returning `true`.

## Supply chain

- Dependencies resolve only to releases published at least 7 days ago via
  `[tool.uv] exclude-newer`. Moving the cutoff is a reviewed change.
- `uv.lock` records hashes; CI and `scripts/verify.sh` run with `UV_LOCKED=1`.
- The interpreter is pinned to exactly `3.12.16` and must be uv-managed
  (`UV_PYTHON_PREFERENCE=only-managed`) so local runs and CI use the same build.
- New dependencies are added with `uv add`, never by editing the lockfile.
- No AI provider SDKs or LLM client libraries are allowed in Phase 1.

## CI hardening

- Every action is pinned to a full 40-character commit SHA with a version comment.
- Pinned action versions must be at least 7 days old when adopted.
- Workflow `permissions` default to `contents: read`.
- `actions/checkout` runs with `persist-credentials: false`.

## Secrets

- Never commit secrets, tokens or keys. `.env` and `.env.*` are git-ignored.
- Never print secrets in logs or CI output.
- Store CI secrets only in the platform secret store.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the repository maintainers rather than in a
public issue. Include affected files, reproduction steps and impact.
