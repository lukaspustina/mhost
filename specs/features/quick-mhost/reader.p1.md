### Reader

COUNTS blockers=1 amendments=0 deferred=0 nits=0
LENSES Engineering, Security

BLOCKER | scripts/harness-quick.sh:35 | Turning the NUL-separated delta into newline-separated lines breaks a path that contains a newline into several lines, and each line is classified as if it were a separate path, so a path that rule 10 sends to the full contract can come out as nothing selected and exit 0 | in a throwaway repo, an untracked file at `$'\nspecs'/evil.rs` (a top-level directory whose name is a newline followed by `specs`) splits into an empty line, which is skipped, and `specs/evil.rs`; `--plan HEAD` prints `specs/evil.rs -> none` / `selected: none`, and both `scripts/harness-quick.sh HEAD` and `just harness-quick HEAD` print `harness-quick: nothing selected` and exit 0. The stub `adlc-verify` never runs, although spec.md:82 requires such a path to select full | fix: before the `tr`, check whether any NUL-separated entry of `$tmp/tracked` or `$tmp/untracked` contains a newline (for example, read them with `while IFS= read -r -d '' p` and match `*$'\n'*`). If one does, select `full`, or exit 2 through `could_not`, instead of splitting the path.

```quote scripts/harness-quick.sh:35
cat "$tmp/tracked" "$tmp/untracked" | tr '\0' '\n' | LC_ALL=C sort -u > "$tmp/delta"
```

```quote scripts/harness-quick.sh:54
while IFS= read -r path || [ -n "$path" ]; do
```

```quote specs/features/quick-mhost/spec.md:82
10. Any other delta path selects the full contract, never nothing.
```

Traced and found sound:
- Argument parsing: `--plan <base>`, `<base> --plan`, `--plan` alone and no argument all exit 2.
- `<base>` resolution through `rev-parse --verify --end-of-options`.
- Running from the repository root through `cd "$top"`, including from a subdirectory. The untracked listing is then root-relative.
- The tracked and untracked delta, including deletions and both sides of a rename (`--no-renames`).
- Anchored root-relative global patterns: `fuzz/Cargo.toml` selects none.
- The precedence of `src/`, `specs/`, `.adlc/` and `fuzz/`, with the default arm selecting full.
- The empty delta: `--plan` prints only `selected: none`.
- Output buffering, with the refusal line first and the merged check output after it on exit 1.
- A missing `just` exits 2.
- The `mktemp` and trap cleanup.
- The justfile recipe: an addition only, the pinned lines unchanged. The script has its executable bit set.
- The `src/lib.rs` wiring under `cfg(all(test, mhost_repo))`.
