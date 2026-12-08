### Reader

COUNTS blockers=0 amendments=2 deferred=0 nits=0
LENSES Engineering, Security, Testing

AMENDMENT | justfile:148 | The recipe interpolates `{{base}}` unquoted into the shell line, so a base holding a space is split into two arguments and exits 2, and a base holding `$(...)` is executed by the shell; requirement 1 mandates this literal line and is silent on quoting | `just harness-quick 'HEAD^{/x y}'` (a revision git resolves) printed `harness-quick: could not check: usage: ...` and exited 2; `just harness-quick '$(touch${IFS}PWNED2)HEAD'` created `PWNED2` in a throwaway repo before running the check (fix in the spec: `scripts/harness-quick.sh {{quote(base)}}` or `set positional-arguments`) | affected_phase: 1 | repaired_in_phase: no

AMENDMENT | src/lib.rs:90 | The new test module is compiled into every repository-checkout `cargo test --lib`, and its fixtures run `just` (directly, and through the script's full-contract path, which exits 2 when `just` is missing), so the GitHub CI test jobs, which run `cargo test --lib` without installing `just`, turn red; the spec forbids touching `.github/workflows/` and says nothing about runners without `just` | `.github/workflows/ci.yml:53` on `ubuntu-latest`/`macos-latest` (no `just` step): `Fixture::just` panics on `.expect("run just")` and script runs selecting `full` print `harness-quick: could not check: just is missing`, failing e.g. c04's `assert_eq!(run.code, Some(0))` | affected_phase: 1 | repaired_in_phase: no

Traced and found sound: argument parsing (`--plan <base>` only, `<base> --plan` and no argument exit 2), `rev-parse --verify --end-of-options` rejecting option-like bases (`--`, `--output=x` exit 2), the delta (`--no-renames`, `-z`, untracked, LC_ALL=C sort -u, newline paths refused with exit 2), cd to the toplevel from a subdirectory, rule order 3, 4, 5, 7, 10 with root-relative globals (`fuzz/Cargo.toml -> none`), `--plan` output and `selected: none` on an empty delta, the buffered refusal (first stdout line, stderr merged, exit 1 through `just` as well), exit 2 propagated through the recipe, temp dir cleanup on every exit, and an unchanged existing justfile (additions only).

```quote justfile:148
    scripts/harness-quick.sh {{base}}
```

```quote src/lib.rs:90
#[cfg(all(test, mhost_repo))]
```

```quote .github/workflows/ci.yml:53
      - run: cargo test --lib
```

```quote src/harness_quick_tests/support.rs:145
        let out = isolated(Command::new("just"))
```

```quote scripts/harness-quick.sh:99
  command -v just > /dev/null 2>&1 || could_not "just is missing"
```

```quote specs/features/quick-mhost/spec.md:56
   {{base}}`; every existing justfile line stays unchanged. The script changes to
```
