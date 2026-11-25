# Security Policy

## Autonomy and push policy (Level 3)

Actions are classified with `harness.AutonomyLevel`. Level 3, `EXTERNAL_SIDE_EFFECTS`,
always requires explicit human approval for each action. Level 3 includes:

- `git push` to any remote, including creating or deleting remote branches and tags.
- Publishing packages, creating releases or deploying.
- Calling external APIs with real-world side effects (messages, payments, tickets).

Rules for pushing:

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
