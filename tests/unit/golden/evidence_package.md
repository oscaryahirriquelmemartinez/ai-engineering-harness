## Evidence package `1111111..bbbbbbb`

| Field | Value |
|---|---|
| BASE | `1111111111111111111111111111111111111111` |
| HEAD | `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` |
| Schema | `2` |
| Digest | `sha256:bf65d00a703bf3fda6265476ebbf9ba4d3a35cbcb478486143dc192bd1dea79d` |
| Redactions | secret 1, email 1, path 2, traceback 1 |

### Missing evidence (2)

- `reviews.quality`: reviewer verdict pending
- `reviews.spec_compliance`: reviewer verdict pending

### Verification (`scripts/verify.sh`)

- Result: **passed** (exit code `0`)
- Interpreter: `Python 3.12.16`
- Attested HEAD: `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`
- Clean working tree: yes
- Output truncated: no

### Commits (2)

1. `aaaaaaa` `Add evidence package (P3-04)`
2. `bbbbbbb` ``Fix | pipes, `ticks` and @mention <b>html</b>``

### Diff stat

3 file(s) changed, 403 insertion(s)(+), 1 deletion(s)(-)

| File | + | - |
|---|---:|---:|
| `README.md` | 3 | 1 |
| `docs/img/diagram.png` | bin | bin |
| `src/harness/evidence/package.py` | 400 | 0 |

### Policy decisions (P3-01): 3 receipt(s)

| Action | Verdict | Rule | Count |
|---|---|---|---:|
| `edit_files` | `allow` | `allow` | 1 |
| `read_repository` | `allow` | `allow` | 1 |
| `run_local_tooling` | `allow` | `allow` | 1 |

### Loop ledger (P3-03)

- Plan: `0004-p3-04-evidence-package` @ `sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`
- Status: `running`
- Iterations: 1; tokens: 1200; attempt receipts: 2

| Step | Status | Attempts | Commit |
|---|---|---:|---|
| `collect` | `completed` | 1 | `aaaaaaa` |
| `render` | `pending` | 0 | - |

### Reviewer verdicts (P3-06)

| Slot | Verdict | Reviewer | Findings | Cannot verify |
|---|---|---|---:|---:|
| `spec_compliance` | _pending_ | - | 0 | 0 |
| `quality` | _pending_ | - | 0 | 0 |

<details>
<summary>verify.sh output: last 9 of 9 line(s)</summary>

```text
Interpreter: Python 3.12.16
Verifier BASE: 1111111111111111111111111111111111111111
All checks passed!
export GITHUB_TOKEN=[REDACTED:secret]
[traceback redacted: 1 frame(s)]
RuntimeError: boom
<tmp> written
tests/unit/test_x.py::test_pipe_|_and_`tick` PASSED
1590 passed in 12.34s
```

</details>
