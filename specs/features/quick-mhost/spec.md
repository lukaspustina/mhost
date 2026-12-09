# Spec: harness-quick recipe for mhost

Status: Done
Created: 2026-12-08
Finished: 2026-12-09

## Goal

`just harness-quick <base>` in mhost's root justfile checks only what the delta from `<base>` to
the working tree can break, following harness's contract (`harness help verify`): a delta of block
files exits 0 without running cargo, a delta touching a global input, `src/` or an unknown path
runs the full contract `just adlc-verify`, a delta under `website/` runs only the lib tests of
`website_tests`, a failing check exits 1 with first line `harness-quick: refused: <check>`, and a
delta it cannot compute exits 2.

## Non-goals

- The gate recipes `adlc-verify`, `lint`, `test-offline`, `test-doc` stay byte-identical.
- No narrowing inside `src/`: a `src/` change runs the full contract, no module dependants closure.
- No network tests in the quick run: lit tests and the seven skipped network tests stay out.
- No change to harness, its global-input list or its `--quick` conditions.
- No change to `.github/workflows/`.
- `fuzz/` (a separate crate the contract never builds) selects no target.

## Context and constraints

- Contract: `adlc-verify: lint test-offline test-doc` (justfile:32); `lint: clippy fmt-check`
  (justfile:41); clippy `cargo clippy --bins --tests --benches --examples --all-features -- -D
  warnings` (justfile:77-78); fmt `cargo fmt -- --check` (justfile:80-81); `test-offline` is
  `cargo test --lib --all-features` with seven `--skip`s (justfile:52-60); `test-doc` (justfile:67-68).
- `src/website_tests/repo.rs:64-93` pins the `adlc-verify`, `lint`, `test-doc` and `test-offline`
  lines of the justfile; adding a recipe is allowed.
- Single crate, all unit tests in the one lib test binary (`#[cfg(test)]` modules under `src/`);
  integration tests only `tests/cli_output_tests.rs` (lit, network, `[exceptions] not-tests`,
  adlc.toml:12).
- `src/website_tests` compiles under `cfg(all(test, feature = "app-lib", mhost_repo))`
  (src/lib.rs:99-100); `build.rs:30-33` sets `mhost_repo` when a `justfile` exists. Its tests read
  `website/**` (copy.rs, readme.rs, config.rs, package.rs), `.gitignore` (repo.rs:36), the justfile,
  the Cargo.toml include list and `.github/workflows/{website,ci,release}.yml` (workflows.rs);
  `repo.rs:121-143` walks
  `website/`.
- `build.rs:13-15` includes `src/app/mhost/cli_parser.rs`.
- Pins: `rust-toolchain.toml` (1.100.0), `.rustfmt.toml`, `deny.toml`, `Cargo.lock`; only `adlc.toml`
  exists, no `harness.toml`.
- Harness's own global-input list holds the justfile, adlc.toml, harness.toml, `scripts/`, `hooks/`,
  `.github/workflows/`, `.gitea/workflows/`, but not Cargo.toml, Cargo.lock, build.rs or
  rust-toolchain.toml (`harness help verify`); harness runs the recipe only when the delta holds none
  of its globals, exit 1 is a refusal, any exit other than 0 and 1 runs the full contract.
- Reference: `site-radiant/scripts/harness-quick.sh` (delta via `git diff --no-renames --name-only`
  plus untracked, classify, `--plan`, buffered output, exit 0/1/2).
- CLAUDE.md: no heavy dependencies, deterministic tests, English CLI output.
- `scripts/` is outside Cargo.toml `include` (Cargo.toml:14-22), so the script is not published.

## Requirements

1. The root justfile gains a recipe `harness-quick base:` that runs `scripts/harness-quick.sh
   {{base}}`; every existing justfile line stays unchanged. The script changes to
   `git rev-parse --show-toplevel` first, so checks run from the repository root whatever the cwd.
2. The delta is the sorted, de-duplicated union of `git diff --no-renames --name-only <base>`
   (committed and uncommitted tracked changes, deletions, both sides of a rename) and
   `git ls-files --others --exclude-standard`, both read with `-c core.quotepath=off` and sorted
   under `LC_ALL=C`; `<base>` is compared directly, never as `<base>...HEAD`. Classification takes the
   first matching rule in the order 3, 4, 5, 6, 7, 8, 9, 10.
3. A delta path that is a global input selects the full contract `just adlc-verify`: `justfile`,
   `Cargo.toml`, `Cargo.lock`, `build.rs`, `rust-toolchain.toml`, `.rustfmt.toml`, `deny.toml`,
   `adlc.toml`, `harness.toml`, and any path under `.cargo/`, `scripts/`, `hooks/`,
   `.github/workflows/`, `.gitea/workflows/`. Globals match repository-root-relative paths only:
   `fuzz/Cargo.toml` is not a global.
4. A delta path under `src/` selects the full contract.
5. A delta path under `specs/` or `.adlc/` selects no target.
6. A delta path that is `tests/cli_output_tests.rs`, under `tests/lit/` or under `examples/` selects
   `just lint`.
7. A delta path under `fuzz/` selects no target.
8. A delta path under `website/`, and a path outside `website/` that is neither Markdown nor
   classified by 3-7 whose repository-relative path appears literally in a file under
   `src/website_tests/` (fixed-string substring match, `grep -F`), selects the lib tests filtered to `website_tests`
   (`cargo test --lib --all-features website_tests`).
9. A Markdown path (`*.md`) outside `website/`, `specs/` and `.adlc/` selects the full contract
   when its path or its parent directory appears literally in any `.rs` file under `src/` or `tests/`,
   or when another tracked non-binary file of the working tree outside `specs/` and `.adlc/`, the
   file itself excluded, names its repository-relative path (`grep -IF`); otherwise it selects no
   target. A Markdown file at the repository root skips the parent-directory test.
10. Any other delta path selects the full contract, never nothing.
11. When the full contract is selected it runs alone; otherwise the selected checks run in the
    order `just lint`, then the filtered lib tests, each at most once.
12. Without `--plan`, a delta that selects no target, the empty delta included, prints
    `harness-quick: nothing selected` and exits 0 without running cargo; `--plan` prints per 15.
13. Every check's output is buffered; when a check fails, stdout's first line is
    `harness-quick: refused: <check>` followed by that check's stdout and stderr (merged, printed on
    stdout), no later check runs, and the exit code is 1; `<check>` is `adlc-verify`, `lint` or
    `website_tests`, and any non-zero exit of a check counts as a failure. All checks passing exits 0.
14. A missing argument, a `<base>` git cannot resolve, or a failing git command prints
    `harness-quick: could not check: <what>` and exits 2 without running any check.
15. `scripts/harness-quick.sh --plan <base>` prints one line per delta path, `<path> -> <target>`
    with target `full`, `lint`, `website_tests` or `none`, followed by `selected: <targets>` (the
    targets space-separated in run order, `full` alone when selected, `none` when empty), runs no
    check and exits 0 (or 2 as in 14). Only the order `--plan <base>` is accepted; anything else
    exits 2 as in 14.
16. The script uses only POSIX shell tools, bash and git, with no GNU-only flags (no `grep -P`), and
    invokes `just` only to run checks; all its output is English and its selection depends only on
    the delta and the tree.
17. The recipe passes `base` quoted, `scripts/harness-quick.sh {{quote(base)}}`: a `<base>` holding a
    space or shell metacharacters reaches the script as one argument and is never evaluated by the
    shell. This refines the recipe line of 1.
18. `src/harness_quick_tests` compiles only when `build.rs` finds `just` on `PATH` (a cfg beside
    `mhost_repo`, rerun when `PATH` changes), so `cargo test --lib` stays green where `just` is
    missing, such as the GitHub CI runners, whose workflows stay unchanged.

## Phases

One branch per feature; review and finish run once, after the last phase.

## Phase 1 — Recipe, delta and full-or-nothing selection

**Depends on:** none
**Requirements:** 1, 2, 3, 4, 5, 7, 10, 11, 12, 13, 14, 15, 16

Builds the recipe and the script end to end: from a `<base>` to the delta, classified into full
contract or no target, run with buffered output and the exit codes harness reads, plus `--plan`.
Tests run the script inside a throwaway git repository whose justfile defines a stub `adlc-verify`
recipe, so no cargo runs inside the test.

### Test Scenarios

GIVEN a repository whose only change since `<base>` is `specs/x/spec.md` WHEN `just harness-quick <base>` runs THEN stdout is `harness-quick: nothing selected` and the exit code is 0.
GIVEN a change under `.adlc/measurements/` and an untracked `fuzz/x.rs` WHEN harness-quick runs THEN it exits 0 with `nothing selected`.
GIVEN a change to `Cargo.lock` and a stub `adlc-verify` that exits 0 WHEN harness-quick runs THEN the stub ran and the exit code is 0.
GIVEN a change to `src/lib.rs` and a stub `adlc-verify` that prints `boom` and exits 1 WHEN harness-quick runs THEN stdout's first line is `harness-quick: refused: adlc-verify`, `boom` follows, and the exit code is 1.
GIVEN an untracked file `NOTES.txt` WHEN `--plan` runs THEN it prints `NOTES.txt -> full`.
GIVEN a file renamed from `specs/a.md` to `src/a.rs` WHEN `--plan` runs THEN both paths are listed, `specs/a.md -> none` and `src/a.rs -> full`.
GIVEN a deleted tracked `build.rs` WHEN `--plan` runs THEN it lists `build.rs -> full`.
GIVEN `<base>` = `nosuchref` WHEN harness-quick runs THEN stdout's first line is `harness-quick: could not check: ...` and the exit code is 2.
GIVEN no change since `<base>` WHEN harness-quick runs THEN it prints `harness-quick: nothing selected` and exits 0; `--plan` prints only `selected: none`.
GIVEN a change to `fuzz/Cargo.toml` WHEN `--plan` runs THEN it prints `fuzz/Cargo.toml -> none`.
GIVEN a stub `adlc-verify` that exits 2 and a change to `src/lib.rs` WHEN harness-quick runs from a subdirectory THEN the stub ran from the root, the first line is `harness-quick: refused: adlc-verify` and the exit code is 1.
GIVEN `<base> --plan` WHEN the script runs THEN it exits 2.
GIVEN no argument WHEN the script runs THEN it exits 2 with `harness-quick: could not check:`.
GIVEN the root justfile of this repository WHEN it is read THEN it has a `harness-quick base:` recipe and the `adlc-verify`, `lint`, `test-doc` and `test-offline` lines are unchanged.

## Phase 2 — Narrow targets: lint, website_tests, Markdown readers

**Depends on:** Phase 1
**Requirements:** 6, 8, 9, 17, 18

Adds the narrow targets: lint for not-test paths, the filtered `website_tests` run for `website/`
and data files those tests read, and the Markdown reader scan with its named-elsewhere fallback.

### Test Scenarios

GIVEN a change to `examples/x.rs` WHEN `--plan` runs THEN it prints `examples/x.rs -> lint` and `selected: lint`.
GIVEN a change to `tests/lit/a.output` and a stub `lint` recipe that exits 1 WHEN harness-quick runs THEN the first line is `harness-quick: refused: lint` and the exit code is 1.
GIVEN a change to `website/docs/about.md` WHEN `--plan` runs THEN it prints `website/docs/about.md -> website_tests`.
GIVEN a change to `.gitignore` and a file under `src/website_tests/` that names `.gitignore` WHEN `--plan` runs THEN it prints `.gitignore -> website_tests`.
GIVEN a change to `LICENSE` that no file under `src/website_tests/` names WHEN `--plan` runs THEN it prints `LICENSE -> full`.
GIVEN a change to `docs/a.md` that no `.rs` file and no other tracked file names WHEN harness-quick runs THEN it prints `nothing selected` and exits 0.
GIVEN a change to `docs/a.md` and a tracked `CLAUDE.md` naming `docs/a.md` WHEN `--plan` runs THEN it prints `docs/a.md -> full`.
GIVEN a change to `docs/a.md` named only by a file under `specs/` WHEN `--plan` runs THEN it prints `docs/a.md -> none`.
GIVEN a deleted `docs/a.md` named by a tracked `CLAUDE.md` WHEN `--plan` runs THEN it prints `docs/a.md -> full`.
GIVEN a change to the root `README.md`, a `src/x.rs` naming only `NOTES.md`, and no other file naming `README.md` WHEN `--plan` runs THEN it prints `README.md -> none`.
GIVEN a change to `examples/README.md` WHEN `--plan` runs THEN it prints `examples/README.md -> lint`.
GIVEN a change to `docs/a.md` whose only mention is inside `docs/a.md` itself WHEN `--plan` runs THEN it prints `docs/a.md -> none`.
GIVEN a change to `docs/a.md` and a `.rs` file under `src/` naming `docs` WHEN `--plan` runs THEN it prints `docs/a.md -> full`.
GIVEN changes to `examples/x.rs` and `website/README.md` WHEN harness-quick runs with stub recipes THEN lint runs before the website_tests check and each runs once.

## Decision log

- Script `scripts/harness-quick.sh` behind a one-line recipe over an inline recipe body: matches pdt and site-radiant and keeps the pinned justfile simple (agent default, confirmed by operator, 2026-12-08)
- `fuzz/` selects no target over the full contract: the contract never builds the fuzz crate (agent default, confirmed by operator, 2026-12-08)
- Doc tests run on every `src/` change, through the full contract, over skipping them when no doc comment changed: a code change can break an unchanged doc example (agent default, confirmed by operator, 2026-12-08)
- The Markdown reader scan is recomputed per run over a cache: a grep over a small tree (agent default, confirmed by operator, 2026-12-08)
- Any `website/` path selects all of `website_tests` over a per-module filter: the tests build paths with joins a literal scan can miss, and the walker covers all of `website/` (agent default, confirmed by operator, 2026-12-08)
- A Markdown reader hit selects the full contract over a module filter: no test outside `website_tests` reads Markdown today, so the case is rare and the module mapping is not worth its code (agent default, confirmed by operator, 2026-12-08)
- Files under `specs/` and `.adlc/` do not count as naming a Markdown path over counting them: specs name many paths and would turn every docs change into the full contract (agent default, confirmed by operator, 2026-12-08)
- `tests/lit/**` and `examples/**` select `just lint` over nothing: clippy covers examples, and the lint is the narrowest contract check (agent default, confirmed by operator, 2026-12-08)
- Tests run the script in a throwaway git repository with stub `adlc-verify` and `lint` recipes over invoking cargo: keeps the tests fast and network-free (agent default, confirmed by operator, 2026-12-08)
- Dry run, script cwd: changes to the repository root first over running from the caller's cwd (agent default, confirmed by operator, 2026-12-08)
- Dry run, git edges: any non-zero git exit is exit 2, `<base>` compared directly over a merge-base diff (agent default, confirmed by operator, 2026-12-08)
- Dry run, path quoting: `core.quotepath=off` and `LC_ALL=C` sort over raw quoted paths (agent default, confirmed by operator, 2026-12-08)
- Dry run, globals: root-relative exact paths only over basename matches, so `fuzz/Cargo.toml` selects none (agent default, confirmed by operator, 2026-12-08)
- Dry run, overlaps: first matching rule in order 3-10 wins, so `examples/README.md` selects lint (agent default, confirmed by operator, 2026-12-08)
- Dry run, literal match: fixed-string substring over a word-boundary match, loose matches accepted as conservative (agent default, confirmed by operator, 2026-12-08)
- Dry run, deleted Markdown: namers scanned in the working tree, the file itself excluded, binary files skipped (agent default, confirmed by operator, 2026-12-08)
- Dry run, root Markdown: skips the parent-directory test over matching `.` everywhere (agent default, confirmed by operator, 2026-12-08)
- Dry run, empty delta and `--plan` format: `nothing selected` exit 0, `selected: none`, targets space-separated in run order (agent default, confirmed by operator, 2026-12-08)
- Dry run, refusal: label `website_tests` for the filtered run, stderr merged into stdout, any non-zero check exit is exit 1 (agent default, confirmed by operator, 2026-12-08)
- Dry run, arguments: only `--plan <base>` over accepting either order (agent default, confirmed by operator, 2026-12-08)
- Dry run, tools: no GNU-only flags, `just` only to run checks (agent default, confirmed by operator, 2026-12-08)
- BLOCKER specs/features/quick-mhost/spec.md:84 "Requirement 12 requires the line `harness-quick: nothing selected` for every delta that selects no target, the empty delta included. The Phase 1 scenario at specs/features/quick-mhost/spec.md:125 allows `--plan` on that same delta to print only `selected: none`, so no script can satisfy both.": fixed by limiting requirement 12 to runs without `--plan` (agent default, confirmed by operator, 2026-12-08)
- Reading, citations: walker cited as `repo.rs:121-143`, workflow reads narrowed to website.yml, ci.yml, release.yml (agent default, confirmed by operator, 2026-12-08)
- Non-goal lines name no defect (agent default, confirmed by operator, 2026-12-08)
- Reader amendment, recipe quoting: `{{quote(base)}}` over the bare `{{base}}`, so a base with a space or `$(...)` is one literal argument; requirement 17, built in Phase 2 with c01 and c27 updated (agent default, pending confirmation)
- Reader amendment, CI without `just`: the harness-quick tests compile only where `build.rs` finds `just` over installing `just` in CI, which the non-goals keep unchanged; requirement 18, built in Phase 2 (agent default, pending confirmation)
- Approved through grant quick-mhost/grant-2: "approve and confirm all" (operator via speed, 2026-12-08) to "approve specs/features/quick-mhost/spec.md as Ready for Implementation, or revise it"

## Open decisions

None.

## Out of scope

- Harness's `--quick` gating and receipt extension: the harness tool, `harness help verify`.
- The full contract itself: `justfile` recipe `adlc-verify`.
