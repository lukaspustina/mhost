## Phase 2 — Narrow targets: lint, website_tests, Markdown readers

## Groups
G1: C4 · G2: C5 · G3: C1, C2, C3, C6, C7, C8, C9, C11, C13, C15, C16, C17, C19

## Plan
### G1
Production file: `justfile` only. Tests: `cargo test --lib --all-features harness_quick_tests::c31`, plus `harness_quick_tests::c27` and `website_tests::repo`, which pin the gate lines.

1. justfile — change — rewrite the one body line of `harness-quick base:` (justfile:148) from `    scripts/harness-quick.sh {{base}}` to `    scripts/harness-quick.sh {{quote(base)}}`, keeping the four-space indent. Change no other line. The script already names the raw base in its refusal: `could_not "base $base does not resolve"` at scripts/harness-quick.sh:26. That gives c31 its first line holding `no such base $(touch pwned)`, so the script needs no change here — hangs on the `harness-quick` recipe, justfile:147-148.

Test defect to route back before G1 can go green: c01 (line 20) and c27 (line 57) still require the body line `scripts/harness-quick.sh {{base}}`, while c31 requires `scripts/harness-quick.sh {{quote(base)}}`. A recipe holding both lines would run the unquoted one too, and the shell would evaluate `$(touch pwned)`. No justfile can satisfy all three. The spec's decision log (R17) already says "c01 and c27 updated", so both assertions and their messages move to `{{quote(base)}}`, with an `ADLC-Test-Change:` trailer per file. Production must not special-case it.

### G2
Production files: `build.rs`, then `src/lib.rs`. Tests: `cargo test --lib --all-features harness_quick_tests::c32`, then all of `harness_quick_tests` to show that the module still compiles where `just` is on `PATH`.

1. build.rs — change — directly after the `mhost_repo` block (build.rs:30-33):
   - Print `cargo::rustc-check-cfg=cfg(mhost_just)` on its own line, because c32 parses `cfg(<name>)` up to the first `)`.
   - Print `cargo::rerun-if-env-changed=PATH`.
   - Emit `println!("cargo::rustc-cfg=mhost_just")` only when `env::var_os("PATH")` is set and `env::split_paths(&path).any(|dir| dir.join("just").is_file())`. The words `PATH` and `just` must appear in the source before that emit line, as c32 checks.
   - Match only the bare name `just`. Windows (`just.exe`) therefore never sets the cfg, which also keeps c46's unconditional `std::os::unix` import out of a Windows build.

   This hangs on the `mhost_repo` detection, build.rs:28-33.
2. build.rs — change — the rerun directive above turns off Cargo's default rule of rerunning the build script when any package file changes. Without a fix, the completions built from `src/app/mhost/cli_parser.rs` and the `justfile` test for `mhost_repo` would go stale. Fix it like this:
   - Print `cargo::rerun-if-changed=src/app/mhost/cli_parser.rs` unconditionally. It is the only file `build.rs` includes, via `#[path]` at build.rs:13-15.
   - Print `cargo::rerun-if-changed=justfile` inside the `if fs::metadata("justfile").is_ok()` branch only. A path that does not exist makes Cargo rerun the script on every build, which would hit the packaged crate.

   This hangs on `main`, build.rs:17, and the `#[path]` module at build.rs:13-15.
3. src/lib.rs — change — make the gate on `mod harness_quick_tests;` `#[cfg(all(test, mhost_repo, mhost_just))]`. The attribute must stay on the line directly above the `mod` line, as c32 reads `idx - 1` — hangs on the existing gate at src/lib.rs:90-91.

### G3
Production file: `scripts/harness-quick.sh` only. It needs G2 first, because the tests compile only under the new cfg, and it does not touch G1's justfile. Tests: `cargo test --lib --all-features harness_quick_tests::cNN` for c28, c29, c30, c33, c34, c35, c36, c38, c40, c42, c43, c44 and c46. Then run all of `harness_quick_tests`, because c37, c39, c41 and c45 (C10, C12, C14, C18) must stay green through the new rules. Run cargo outside a sandbox that blocks the temp-dir git repositories.

Fixture constraint for every step: each fixture tracks a copy of this script, so the rule 9 scan of tracked files reads the script's own text. Its comments and strings must not contain a literal Markdown file path: no `README.md`, `NOTES.md` or `docs/a.md`, and no other `*.md` path. Write "Markdown" in prose instead. The parent-directory test reads only `.rs` files, so directory names in the script are harmless.

1. scripts/harness-quick.sh — change — add a helper `named <pattern> <pathspec>...` above `classify`. It runs `git grep -q -I -F -e "$pattern" -- "$@"`, which covers tracked files and their working-tree content: deleted files are skipped silently and binary files are skipped by `-I`. It returns 0 on status 0 and 1 on status 1. Any other status `exit 2`s from the calling subshell; git uses 128 for a bad pathspec. It never touches stdout, so a hit prints nothing — hangs on nothing existing; it is new, beside `could_not`, scripts/harness-quick.sh:12-15.
2. scripts/harness-quick.sh — change — add a helper `markdown_target <path>` for rule 9 (C3, C11, C13, C15, C17). It prints `full` in three cases:
   - `named "$p" 'src/*.rs' 'tests/*.rs'` hits. A git pathspec `*` crosses `/`, so nested `.rs` files count.
   - The path holds a `/` and `named "${p%/*}" 'src/*.rs' 'tests/*.rs'` hits. A root Markdown file skips this parent-directory test, which is what C15 needs.
   - `named "$p" . ':(exclude)specs' ':(exclude).adlc' ":(exclude,literal)$p"` hits. This scans the other tracked files and excludes the file itself (C17) and the `specs/` and `.adlc/` namers (C13).

   Otherwise it prints `none`. A failing `named` ends it with status 2 — hangs on `named` (step 1).
3. scripts/harness-quick.sh — change — `classify` gets these arms, first match winning. The rule 3, 4 and 5 arms are unchanged.
   - Replace the rule 6 placeholder comment with the arm `tests/cli_output_tests.rs | tests/lit/* | examples/*) echo lint ;;`. It comes before `fuzz/*` and before any Markdown arm, so `examples/README.md` gives lint (C1, C6, C7, C16).
   - Replace the rules 8/9 placeholder comment with `website/*) echo website_tests ;;` (C2, C8, C19), then `*.md) markdown_target "$1" ;;`.
   - The last arm becomes `*) if named "$1" src/website_tests; then echo website_tests; else echo full; fi ;;`. It covers rule 8's named path (C2 `data.json`, C9 `.gitignore`) and rule 10 (C10 `LICENSE` stays full). A missing `src/website_tests` is git status 1, so it gives full, not an error.
   - Rewrite the comment above `classify` to describe the rules as they now stand.

   This hangs on `classify`, scripts/harness-quick.sh:39-50.
4. scripts/harness-quick.sh — change — in the selection loop, write `target=$(classify "$path") || could_not "git grep failed for $path"`, so a git error is exit 2 (R14). Initialise `lint=0 website=0` beside `full=0`. Extend the `case $target` with `lint) lint=1 ;;` and `website_tests) website=1 ;;`. Build `selected` like this:
   - `full` alone when `full=1`.
   - Otherwise `lint`, then `website_tests`, each added only when its flag is set and joined with a single space. Use `if` rather than a trailing `&&`, because of `set -e`.
   - Otherwise `none`.

   This hangs on the loop and the `selected` block, scripts/harness-quick.sh:52-66.
5. scripts/harness-quick.sh — change — after the full branch (scripts/harness-quick.sh:98-103), which stays as is and exits, add the narrow run (R11, C7, C19):
   - When `lint=1`: `command -v just` or `could_not "just is missing"`, then `check lint just lint`.
   - When `website=1`: `command -v cargo` or `could_not "cargo is missing"`, then `check website_tests cargo test --lib --all-features website_tests`. This is plain `cargo` resolved through `PATH`, as c46 stubs it, not `just`.
   - Then `cat "$tmp/log"` and `exit 0`.

   Each check runs at most once and lint always comes first. A refusal is already the first line, via `check` — hangs on `check`, scripts/harness-quick.sh:85-96.
6. scripts/harness-quick.sh — change — update the header comment (scripts/harness-quick.sh:2-4) to cover the lint, website_tests and Markdown rules. It is still subject to the fixture constraint above — hangs on nothing existing; comment only.
