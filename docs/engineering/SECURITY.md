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
3. Never use `--force`, `--force-with-lease` or `--no-verify`.
4. Never rewrite published history (`rebase`, `reset --hard`, `commit --amend` on pushed
   commits).
5. Agents never modify `git config`; commit identity is passed per command with `git -c`.

## Supply chain

- Dependencies resolve only to releases published at least 7 days ago via
  `[tool.uv] exclude-newer`. Moving the cutoff is a reviewed change.
- `uv.lock` records hashes; CI and `scripts/verify.sh` run with `UV_LOCKED=1`.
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
