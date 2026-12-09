Governs every guard, scan or test that decides "nothing here is affected": what it must observe before it may pass.

- A guard observes the same file set its consumer reads — the packaged crate, untracked working-tree files, the built test binary — never a narrower proxy such as tracked files only; unenforced — no check: the consumer's set differs per guard, so no single pattern catches the narrowing.

Instances:
- specs/solutions/2026-10-20-crate-include-matches-at-any-depth.md
- specs/solutions/2026-12-09-git-grep-skips-untracked-namers.md
