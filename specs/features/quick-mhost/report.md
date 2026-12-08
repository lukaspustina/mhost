# Report: quick-mhost

## Phase 1 — Recipe, delta and full-or-nothing selection

### Criteria

| id | criterion | status | test file |
|----|-----------|--------|-----------|
| C1 | R1: root justfile gains `harness-quick base:` running `scripts/harness-quick.sh {{base}}`; existing lines unchanged; script cds to `git rev-parse --show-toplevel` first | green | src/harness_quick_tests/c01.rs |
| C2 | R2: delta = sorted, de-duplicated union of `git diff --no-renames --name-only <base>` and untracked (`ls-files --others --exclude-standard`), `core.quotepath=off`, `LC_ALL=C`, `<base>` compared directly; first matching rule wins | green | src/harness_quick_tests/c02.rs |
| C3 | R3: root-relative global inputs (justfile, Cargo.toml, Cargo.lock, build.rs, rust-toolchain.toml, .rustfmt.toml, deny.toml, adlc.toml, harness.toml, .cargo/, scripts/, hooks/, .github/workflows/, .gitea/workflows/) select full; `fuzz/Cargo.toml` is not global | green | src/harness_quick_tests/c03.rs |
| C4 | R4: a path under `src/` selects full | green | src/harness_quick_tests/c04.rs |
| C5 | R5: a path under `specs/` or `.adlc/` selects none | green | src/harness_quick_tests/c05.rs |
| C6 | R7: a path under `fuzz/` selects none | green | src/harness_quick_tests/c06.rs |
| C7 | R10: any other path selects full, never nothing | green | src/harness_quick_tests/c07.rs |
| C8 | R11: full runs alone; otherwise lint then filtered lib tests, each at most once | green | src/harness_quick_tests/c08.rs |
| C9 | R12: no target (empty delta included) prints `harness-quick: nothing selected`, exits 0, runs no cargo | green | src/harness_quick_tests/c09.rs |
| C10 | R13: buffered output; on failure first line `harness-quick: refused: <check>`, then merged output on stdout, no later check, exit 1; any non-zero exit is failure; all pass exits 0 | green | src/harness_quick_tests/c10.rs |
| C11 | R14: missing argument, unresolvable `<base>`, failing git print `harness-quick: could not check: <what>`, exit 2, no check | green | src/harness_quick_tests/c11.rs |
| C12 | R15: `--plan <base>` prints `<path> -> <target>` per path then `selected: <targets>`, runs no check, exits 0; only `--plan <base>` order accepted | green | src/harness_quick_tests/c12.rs |
| C13 | R16: POSIX tools, bash, git only, no GNU-only flags; `just` only to run checks; English output; deterministic selection | green | src/harness_quick_tests/c13.rs |
| C14 | S: only `specs/x/spec.md` changed -> `just harness-quick <base>` prints `harness-quick: nothing selected`, exit 0 | green | src/harness_quick_tests/c14.rs |
| C15 | S: change under `.adlc/measurements/` plus untracked `fuzz/x.rs` -> exit 0, `nothing selected` | green | src/harness_quick_tests/c15.rs |
| C16 | S: `Cargo.lock` changed, stub exits 0 -> stub ran, exit 0 | green | src/harness_quick_tests/c16.rs |
| C17 | S: `src/lib.rs` changed, stub prints `boom` exits 1 -> first line `harness-quick: refused: adlc-verify`, `boom` follows, exit 1 | green | src/harness_quick_tests/c17.rs |
| C18 | S: untracked `NOTES.txt` -> `--plan` prints `NOTES.txt -> full` | green | src/harness_quick_tests/c18.rs |
| C19 | S: rename `specs/a.md` -> `src/a.rs` -> `--plan` lists `specs/a.md -> none` and `src/a.rs -> full` | green | src/harness_quick_tests/c19.rs |
| C20 | S: deleted tracked `build.rs` -> `--plan` lists `build.rs -> full` | green | src/harness_quick_tests/c20.rs |
| C21 | S: `<base>` = `nosuchref` -> first line `harness-quick: could not check: ...`, exit 2 | green | src/harness_quick_tests/c21.rs |
| C22 | S: no change -> `nothing selected`, exit 0; `--plan` prints only `selected: none` | green | src/harness_quick_tests/c22.rs |
| C23 | S: `fuzz/Cargo.toml` changed -> `--plan` prints `fuzz/Cargo.toml -> none` | green | src/harness_quick_tests/c23.rs |
| C24 | S: stub exits 2, `src/lib.rs` changed, run from a subdirectory -> stub ran from root, first line `harness-quick: refused: adlc-verify`, exit 1 | green | src/harness_quick_tests/c24.rs |
| C25 | S: `<base> --plan` -> exit 2 | green | src/harness_quick_tests/c25.rs |
| C26 | S: no argument -> exit 2 with `harness-quick: could not check:` | green | src/harness_quick_tests/c26.rs |
| C27 | S: root justfile has `harness-quick base:` and the `adlc-verify`, `lint`, `test-doc`, `test-offline` lines unchanged | green | src/harness_quick_tests/c27.rs |

### Test corrections

Three committed tests carried setup defects, each returned once to its writer and fixed under a
`Harness-Test-Change` trailer: c01 and c10 ran on an empty delta (R12 selects nothing, so the stub
never ran; 196864a), c19 ran `git mv` into a missing `src/` (1705277).

### Runs

| group | coder runs | green by | tokens | seconds |
|-------|-----------|----------|--------|---------|
| G1 (C27) | 1 | sonnet | 19346 | 7 |
| G2 (C1–C26) | 1 | sonnet | 33577 | 27 |

### Reader

- `specs/features/quick-mhost/reader.p1.md`: 1 BLOCKER (newline in a delta path), fixed under decision quick-mhost/triage-1 (`could_not` before the NUL-to-newline conversion).
- `specs/features/quick-mhost/reader.p1.2.md`: 0 BLOCKER, 2 AMENDMENT (`repaired_in_phase: no`): recipe quoting -> requirement 17 (triage-2), test module compiled without `just` on PATH -> requirement 18 (triage-3); both assigned to Phase 2. Its tree-guard refusal named only orchestrator changes; the pass was accepted as clean through grant quick-mhost/grant-3 (decision quick-mhost/triage-4).

### Behavioural verification

```
$ scripts/harness-quick.sh --plan HEAD     # on the uncommitted phase 1 tree
justfile -> full
scripts/harness-quick.sh -> full
specs/features/quick-mhost/spec.md -> none
.adlc/measurements/step.jsonl -> none
...
selected: full
exit 0

$ just harness-quick nosuchref
harness-quick: could not check: base nosuchref does not resolve
exit 2
```

`cargo test --lib harness_quick_tests`: 32 passed, 0 failed.
