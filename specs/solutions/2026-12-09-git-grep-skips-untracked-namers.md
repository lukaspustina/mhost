---
class: check-passes-without-observing
repeat-of: specs/solutions/2026-10-20-crate-include-matches-at-any-depth.md
rule: specs/rules/check-passes-without-observing.md
---
# The harness-quick reader scans passed "not named" without looking at untracked files

**What failed.** `scripts/harness-quick.sh` decided whether a changed path is read by a test with
`git grep -q -I -F`, which searches tracked files only. Requirements 8 and 9 of
`specs/features/quick-mhost/spec.md` say "a file under `src/website_tests/`" and "any `.rs` file under
`src/` or `tests/`". A modified `.github/ISSUE_TEMPLATE/bug_report.md` named only by an untracked
`tests/lit/x.rs` printed `bug_report.md -> none`, `selected: lint` instead of `full` (review F1); a path
named only by an untracked `src/website_tests/extra.rs` printed `full` instead of `website_tests` (F2).
Fifty-one fixture tests were green because every fixture committed its namer files first.
**What worked.** `named --untracked` passes `--untracked` to `git grep` for the `src/`/`tests/` `.rs`
clauses and the `src/website_tests` scan (ed7067f, 3e999c0); the "other tracked file" clause of R9 stays
tracked-only, as the spec says.
**How to notice next time.** A scan over the working tree uses `git grep` or `git ls-files` without
`--untracked`/`--others`, and its fixtures commit every file before the run.
