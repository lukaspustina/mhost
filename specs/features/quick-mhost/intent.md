# Intent: quick-mhost

Required, and approved before the spec: it agrees the problem, the outcome and the scope first.

## Problem

mhost has no `harness-quick` recipe, so `harness verify --quick`, every Confirm RED and every
Markdown landing fall back to the full contract `just adlc-verify` (clippy over all targets,
fmt-check, all offline lib tests, all doc tests, `--all-features`). A code block runs that full
contract about five times, and a block that only touches specs, docs or lit fixtures pays the same
cost as one that changes the resolver. The operator (sole author) waits on it every block.

## Outcome

`just harness-quick <base>` exists in the root justfile and honours harness's contract for it:
it checks the delta from `<base>` to the working tree, runs only the targets that cover it, exits
0 green, 1 with a first line `harness-quick: refused: <check>`, 2 when it cannot decide. Check:
`harness verify --quick` on a block that changes only Markdown or block files finishes without
running the full contract (its log shows `harness-quick exit 0`, not `full contract:`), and a
delta with a failing check is refused, never passed green.

## Scope

- Delta from base to working tree
  committed, uncommitted tracked (deletions, both sides of a rename) and untracked files from
  `git ls-files --others --exclude-standard`.
- Global inputs run everything
  justfile, Cargo.toml, Cargo.lock, build.rs, rust-toolchain.toml, .rustfmt.toml, deny.toml,
  adlc.toml/harness.toml, .cargo/, scripts/, .github/workflows/ run the full contract's targets.
- Rust source runs the contract's checks
  a change under src/ runs fmt-check, clippy, the offline lib tests and the doc tests: all unit
  tests live in the one lib test binary, so there is no narrower target.
- Not-test targets get lint only
  tests/cli_output_tests.rs, tests/lit/**, examples/ run fmt-check and clippy; lit tests need the
  network and are outside the contract (adlc.toml `[exceptions] not-tests`).
- Files tests read run those tests
  website/** (docs Markdown included), .gitignore and other paths the `src/website_tests` read
  run the lib tests filtered to `website_tests`; a Markdown file runs the tests whose source names
  its path or parent directory, plus tree-walking tests.
- Markdown named elsewhere runs all
  a changed or deleted Markdown file whose path another tracked file names (CLAUDE.md, an index)
  runs the whole suite.
- Block files run nothing extra
  specs/ and .adlc/ records run only harness's own checks.
- Unknown paths run the full contract
  never nothing.
- A plan mode and the refusal lines
  `--plan` prints the selection without running it; failures carry the harness line format.

## Non-goals

- No change to the gate recipes
  `adlc-verify`, `lint`, `test-offline`, `test-doc` stay byte-identical: `src/website_tests/repo.rs`
  pins them.
- No module-level narrowing of src/
  no closure over Rust module dependants inside the lib; a src/ change runs all offline lib tests.
- No network tests in the quick run
  lit and the seven skipped network tests stay out, as in the contract.
- No change to harness itself
  harness's global-input list and `--quick` conditions are used as they are.
- No CI change
  `.github/workflows/` stay unchanged (pinned by `website_tests/workflows.rs`).

## Decisions taken

- A Markdown file selects tests by a reader scan of test sources for its path or parent directory, plus tree-walking tests (operator, 2026-12-08).
- A changed or deleted Markdown file whose path another tracked file names falls back to the whole suite, against a false green (operator, 2026-12-08).
- Build a `harness-quick <base>` recipe in the root justfile (operator, 2026-12-07).
- The recipe delegates to a script `scripts/harness-quick.sh`, as in pdt and site-radiant, so the justfile line stays one line (agent, to confirm).
- fuzz/ (a separate crate, own workspace and lockfile) runs nothing: the contract does not build it (agent, to confirm).

## Open questions

- Should a src/ change drop the doc tests when no doc comment changed? Recommendation: no, keep them; a code change can break a doc example without touching it.
- Should the script cache the website_tests filter selection or recompute per run? Recommendation: recompute; the scan is a grep over a dozen files.

## Affected users and systems

The operator and every agent session running `harness verify --quick`, Confirm RED and Markdown
landings in mhost. Touches the root justfile (new recipe only) and a new script under scripts/; no
library, CLI or TUI behaviour changes, no published crate content (scripts/ is outside
Cargo.toml `include`).

## Constraints

- The existing gate recipe lines stay unchanged; `src/website_tests/repo.rs` asserts them.
- POSIX sh/bash and git only, no new dependency (CLAUDE.md: no heavy dependencies).
- Deterministic: the same delta selects the same targets; English output.
- Exit codes and the first refusal line follow `harness help verify`.

## Task

Operator decision 2026-12-07: development in every repository must waste less time. This repository has no harness-quick recipe, so every code block runs the full contract about five times (Confirm RED in each phase, the pre-ok verify in review), and harness verify --quick, Confirm RED and Markdown landings fall back to the full contract. Build a recipe harness-quick <base> in the root justfile.

What the recipe must do (harness's contract for it, see harness help verify and GETTING-STARTED.md on harness-quick): check the delta from <base> to the working tree (committed, uncommitted tracked including deletions and both sides of a rename, and untracked files from git ls-files --others --exclude-standard); map each changed path to the narrowest test and lint targets that cover it; run every target when a global input changed (justfile, lockfiles, toolchain pins, CI workflows, harness.toml or adlc.toml, shared config or fixtures the tests read); exit 0 when green, 1 with a first line starting 'harness-quick: refused:' when a check fails, 2 when it cannot decide. A changed Markdown file selects the tests whose source names the changed path or its parent directory (a reader scan, operator decision 2026-12-08, as in pdt and site-radiant), plus any test that walks the whole tree; a changed or deleted Markdown file whose path another tracked file names (CLAUDE.md, AGENTS.md, an index) falls back to the whole suite, since a test may read the path from that file (auspex review F1, a false green); block files (specs, records) run only harness's own checks. A path the map does not know runs the full contract's targets, never nothing. Reference implementation: adlc's justfile recipe harness-quick and internal/quick (the global-input list, the closure over dependants).

Source and figures: ~/.local/state/adlc-speed/m_1206/LOCAL-SCOPE.md (section 9) and repos_all.md beside it; the landed recipes of adlc, pdt (scripts/harness-quick.sh) and site-radiant (scripts/harness-quick.sh) are working models for a Go, a mixed Makefile and a Rust repository.

Write the intent yourself in the template shape (Scope and Non-goals items open with a headline of at most 40 columns) and halt for intent approval; the coordinator shows it to the operator. Never open an AskUserQuestion dialog. Other sessions may work in this repository: resolve rebase conflicts yourself, keeping both sides. Halt and report to speed at every gate.
