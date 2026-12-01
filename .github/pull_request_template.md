## Scope

<!-- What changes and why, in one or two sentences. -->

-

## Evidence

- [ ] `./scripts/verify.sh` exits 0 on the head commit of this branch (paste the summary):

```text

```

- [ ] `Interpreter: Python 3.12.16` appears in the local `verify.sh` output and in the
      `Quality gates` CI log.
- [ ] New or changed behaviour is covered by tests.
- [ ] `tests/TEST_FLOOR` was not lowered; it was raised if tests were added.
- [ ] Every `verifier-guard: NOTICE protected path changed` line is explained in Scope.

## Safety

- [ ] No secrets, tokens or credentials in the diff, logs or this description.
- [ ] No new dependency, or it was added with `uv add` and respects `exclude-newer`.
- [ ] No AI provider SDKs or LLM client libraries.
- [ ] GitHub Actions remain pinned by full commit SHA with `contents: read`.
- [ ] Docs in `docs/` and `AGENTS.md` updated when behaviour or policy changed.

## Merge

- [ ] Branch was pushed through `.githooks/pre-push` (no `--no-verify`, no `--force`).
- [ ] `Quality gates` is green on the latest commit before merging.
