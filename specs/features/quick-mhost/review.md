
## db2f58b..4dc2c1c

### Reader

COUNTS blockers=0 majors=0 minors=1
LENSES Engineering, Security, Testing

MINOR | build.rs:42 | The `mhost_just` cfg is decided only when the build script reruns, and with PATH, `justfile` and `cli_parser.rs` unchanged it does not rerun, so the 46 harness-quick tests stay silently uncompiled in `just adlc-verify` and the gate passes without them | Build once while `just` is not yet in a PATH directory (for example before `brew install just` puts it into `/opt/homebrew/bin`, which is already on PATH), then install `just` and run `just adlc-verify` with the same PATH string. The PATH value is unchanged, so `cargo::rerun-if-env-changed=PATH` does not fire. The cached build output still lacks `cargo::rustc-cfg=mhost_just`, so `#[cfg(all(test, mhost_repo, mhost_just))] mod harness_quick_tests;` compiles to nothing and the contract reports green with no trace that these tests were skipped.

```quote build.rs:38
    println!("cargo::rerun-if-env-changed=PATH");
```

```quote build.rs:42
        if env::split_paths(&path).any(|dir| dir.join("just").is_file()) {
```

```quote src/lib.rs:90
#[cfg(all(test, mhost_repo, mhost_just))]
```

Traced and found sound:
- `scripts/harness-quick.sh`: argument parsing and exit codes 0, 1 and 2; the `--end-of-options` guards on `<base>`; the delta as the union of NUL-separated diff output and untracked files, with the newline refusal; the rule order 3 to 10 in `classify`; and `named` turning a git grep error into exit 2 through the `$(...) || could_not` path.
- `markdown_target`: the pathspecs `src/*.rs`, which match nested files (checked: `src/website_tests/repo.rs` is found for `/CHANGELOG.md`), and `:(exclude,literal)$p`. Its handling of an unstaged deletion of a namer was checked against git grep.
- Buffered output in `check`, with the refusal line printed first.
- The just recipe `{{quote(base)}}`.
- The test fixtures' isolation from global git config (`GIT_CONFIG_GLOBAL=/dev/null`, `commit.gpgsign=false`).
- Every tracked path of this repository was classified with the script's own functions. No path that a contract check reads maps to a target narrower than the checks that read it: LICENSE-* and `.gitignore` go to website_tests, `tests/lit` and `examples` to lint, and `docs/adr/*.md`, `AGENTS.md` and `.github/ISSUE_TEMPLATE/*.md` to none. No lib, doc or clippy target reads those last paths.
### Spec reader

COUNTS blockers=0 majors=2 minors=2
REQUIREMENTS met=16 partial=2 missed=0 contradicted=0
MAJOR | scripts/harness-quick.sh:59 | The Markdown reader scan searches only tracked `.rs` files (`git grep` without `--untracked`), so an untracked `.rs` file under `src/` or `tests/` that names the Markdown path or its parent directory is never seen. | R9: delta = modified `docs/a.md` plus untracked `tests/new.rs` containing `// docs/a.md`; `--plan HEAD` prints `docs/a.md -> none`, R9 requires `docs/a.md -> full` (the overall selection is still `full` because of `tests/new.rs`)
MAJOR | scripts/harness-quick.sh:79 | The website_tests namer scan searches only tracked, non-binary files under `src/website_tests/` (`git grep -I`), so an untracked file there that names the path is never seen. | R8: delta = modified `.gitignore` plus untracked `src/website_tests/extra.rs` containing `// .gitignore`; `--plan HEAD` prints `.gitignore -> full`, R8 requires `.gitignore -> website_tests` (the overall selection is still `full` because of the `src/` path)
MINOR | scripts/harness-quick.sh:133 | When `just` or `cargo` is missing, the script exits 2 with `could not check: just is missing` or `cargo is missing`, a case R13 and R14 do not name; with lint and website_tests both selected, this exit 2 comes after lint has already run. | Unrequested behaviour: R13 counts any non-zero check exit as refusal (exit 1), and R14 limits exit 2 to argument, base and git failures and says it happens "without running any check"
MINOR | build.rs:40 | build.rs now prints `rerun-if-changed` for `src/app/mhost/cli_parser.rs` and `justfile`, which switches off Cargo's default rule of rerunning the build script on any package change; R18 asks only for a rerun when `PATH` changes. | Unrequested behaviour: a changed build-script rerun rule; for example, a `justfile` created after the first build no longer reruns the script, so `mhost_repo` stays unset

#### Anchors

R9, requirement text:

```quote specs/features/quick-mhost/spec.md:77
9. A Markdown path (`*.md`) outside `website/`, `specs/` and `.adlc/` selects the full contract
   when its path or its parent directory appears literally in any `.rs` file under `src/` or `tests/`,
   or when another tracked non-binary file of the working tree outside `specs/` and `.adlc/`, the
   file itself excluded, names its repository-relative path (`grep -IF`); otherwise it selects no
   target. A Markdown file at the repository root skips the parent-directory test.
```

R9, code (`named` greps tracked files only):

```quote scripts/harness-quick.sh:47
  git grep -q -I -F -e "$pattern" -- "$@" || rc=$?
```

```quote scripts/harness-quick.sh:59
  if named "$p" 'src/*.rs' 'tests/*.rs'; then echo full; return 0; fi
  if [ "${p#*/}" != "$p" ] && named "${p%/*}" 'src/*.rs' 'tests/*.rs'; then echo full; return 0; fi
```

R8, requirement text:

```quote specs/features/quick-mhost/spec.md:73
8. A delta path under `website/`, and a path outside `website/` that is neither Markdown nor
   classified by 3-7 whose repository-relative path appears literally in a file under
   `src/website_tests/` (fixed-string substring match, `grep -F`), selects the lib tests filtered to `website_tests`
   (`cargo test --lib --all-features website_tests`).
```

```quote scripts/harness-quick.sh:79
    *) if named "$1" src/website_tests; then echo website_tests; else echo full; fi ;;
```

Trace of both cases, run in a throwaway repository holding a copy of the script, with `docs/a.md`, `.gitignore` and `src/website_tests/mod.rs` committed, then `docs/a.md` and `.gitignore` modified and the untracked `tests/new.rs` (`// docs/a.md`) and `src/website_tests/extra.rs` (`// .gitignore`) added:

```
.gitignore -> full
docs/a.md -> none
src/website_tests/extra.rs -> full
tests/new.rs -> full
selected: full
```

Missing-tool exit, requirement texts and code:

```quote specs/features/quick-mhost/spec.md:90
    `website_tests`, and any non-zero exit of a check counts as a failure. All checks passing exits 0.
```

```quote specs/features/quick-mhost/spec.md:91
14. A missing argument, a `<base>` git cannot resolve, or a failing git command prints
    `harness-quick: could not check: <what>` and exits 2 without running any check.
```

```quote scripts/harness-quick.sh:139
if [ "$lint" -eq 1 ]; then
  command -v just > /dev/null 2>&1 || could_not "just is missing"
  check lint just lint
fi
if [ "$website" -eq 1 ]; then
  command -v cargo > /dev/null 2>&1 || could_not "cargo is missing"
```

Build-script rerun rule, requirement text and code:

```quote specs/features/quick-mhost/spec.md:104
18. `src/harness_quick_tests` compiles only when `build.rs` finds `just` on `PATH` (a cfg beside
    `mhost_repo`, rerun when `PATH` changes), so `cargo test --lib` stays green where `just` is
```

```quote build.rs:31
    if fs::metadata("justfile").is_ok() {
        println!("cargo::rustc-cfg=mhost_repo");
        println!("cargo::rerun-if-changed=justfile");
    }
```

```quote build.rs:38
    println!("cargo::rerun-if-env-changed=PATH");
    // Cargo's default rerun rule is off once a rerun directive is printed; this is the one file included above.
    println!("cargo::rerun-if-changed=src/app/mhost/cli_parser.rs");
```

Phase shape: the spec directory holds `intent.md`, not `bug.md`. Neither phase header has a Spike, After or documentation-only marker. Both phases have scenarios whose THEN lies at the system boundary, for example Phase 1's "THEN stdout is `harness-quick: nothing selected` and the exit code is 0" and Phase 2's "THEN it prints `examples/x.rs -> lint` and `selected: lint`". So Rules 1-3 report nothing.

### Refutation

F1 | scripts/harness-quick.sh:59 | CONFIRMED — named() uses git grep without --untracked; spec R9 says "any .rs file under src/ or tests/" (only the third clause says tracked), so untracked .rs must count. Overall selection CAN change: an untracked tests/lit/x.rs (pathspec tests/*.rs matches subdirs) naming docs/a.md classifies as lint, so with the Markdown line wrongly none the selection is lint instead of full — confidence 8 — fix right (add --untracked to the git grep for clauses 1-2 only) — class Markdown path named by an untracked .rs under src/ or tests/; neighbours untracked tests/lit/*.rs or examples-adjacent file selecting only lint; parent-directory clause (line 60) same defect — new
F2 | scripts/harness-quick.sh:79 | CONFIRMED — git grep skips untracked files, spec R8 says "a file under src/website_tests/". Only the per-path plan line is wrong: any untracked file under src/ is classified full by rule 4, so the overall selection is full regardless; no selection change possible — confidence 8 — fix right (--untracked for the src/website_tests grep) — class non-Markdown path named only by an untracked file under src/website_tests/; neighbours deleted path named by untracked file; untracked non-.rs data file there — new

### Calibration

| finding | refuter | confidence | result | command |
|---|---|---|---|---|
| F1 | CONFIRMED | 8 | held | scratch clone at 4dc2c1c: append to `.github/ISSUE_TEMPLATE/bug_report.md`, untracked `tests/lit/x.rs` naming it; `scripts/harness-quick.sh --plan HEAD` prints `bug_report.md -> none`, `selected: lint` |
| F2 | CONFIRMED | 8 | held | scratch clone at 4dc2c1c: append to `.claude/settings.json`, untracked `src/website_tests/extra.rs` naming it; `--plan HEAD` prints `.claude/settings.json -> full` (R8: website_tests); selection stays `full` |

### Findings

F1 | MAJOR | scripts/harness-quick.sh:59 | Markdown path named by an untracked .rs under src/ or tests/ | fixed
F2 | MAJOR | scripts/harness-quick.sh:79 | non-Markdown path named only by an untracked file under src/website_tests/ | fixed

### Minors

M1 | build.rs:42 | The `mhost_just` cfg is decided only when the build script reruns; with PATH, `justfile` and `cli_parser.rs` unchanged it does not rerun, so the harness-quick tests stay silently uncompiled in `just adlc-verify` | deferred quick-mhost/review-1
M2 | scripts/harness-quick.sh:133 | A missing `just` or `cargo` exits 2, a case R13 and R14 do not name; with lint and website_tests both selected the exit 2 comes after lint already ran | deferred quick-mhost/review-2
M3 | build.rs:40 | `rerun-if-changed` for `cli_parser.rs` and `justfile` switches off Cargo's default rerun on any package change; R18 asks only for a PATH rerun | deferred quick-mhost/review-3

## 5f50cbc..aba89c7

### Reader

COUNTS blockers=0 majors=0 minors=0
LENSES Engineering, Testing

I traced `named --untracked` (scripts/harness-quick.sh:45-57) and its three call sites (lines 64, 65, 84) for each of the seven questions, and ran the script in a scratch repository with git 2.56.1. `git grep --untracked` searches untracked files and skips ignored ones, the same filter `ls-files --exclude-standard` applies to the delta. (1) Nothing gives a wrong result. (2) A Markdown file named only by an untracked src/*.rs file plans `full`, and that untracked file is a delta path classified `full` too. (3) An untracked tests/lit/x.rs naming a changed docs/a.md plans `docs/a.md -> full`, `tests/lit/x.rs -> lint`, `selected: full`. That runs more checks than lint, never fewer, and the script's header documents that rule. (4) A parent-directory name in an untracked .rs file selects `full` through line 65. (5) and (7) An untracked src/website_tests file, .rs or data (d.txt), naming `.gitignore` plans `.gitignore -> website_tests`. The untracked file is itself `src/* -> full`, so the selection stays full. (6) A deleted docs/a.md or .gitignore classifies by its path alone and plans the same way. The new tests c47/c48 fail against the parent commit (the target was `none`, then `full`), so they can fail. The ignore-file behaviour was checked with an ignored tests/lit/x.rs (grep exit 1).
### Spec reader

skipped: re-review over fix commits spawns the correctness reader only

### Findings

### Summary

Re-review over fix commits ed7067f, 3e999c0 (round 2). Reader: 0/0/0 before and after refutation; spec reader skipped (re-review spawns the correctness reader only). No refutation (no BLOCKER or MAJOR). verified 0, held 0. Roll call: none run.
