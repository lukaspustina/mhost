#!/usr/bin/env bash
# Runs the checks a change needs instead of the whole contract: maps the delta from <base> to the working tree
# to a selection. A global input, a source path or an unknown path selects the full contract (just adlc-verify);
# specs, .adlc and fuzz paths select nothing. CLI output tests, lit tests and examples select just lint; website
# paths and paths a website test names, tracked or untracked, select cargo test website_tests; a Markdown file selects
# the full contract when a Rust file under src or tests, tracked or untracked, names it or its parent directory, or any
# other tracked file names it, else none.
# Usage: scripts/harness-quick.sh [--plan] <base>
# --plan prints one "<path> -> <target>" line per delta path, then "selected: <selection>", and runs no check.
# Exit codes: 0 green, 1 refused (first stdout line "harness-quick: refused: <check>", the check's output follows),
# 2 could not check (first stdout line "harness-quick: could not check: <what>").
set -eu
unset CDPATH

could_not() {
  echo "harness-quick: could not check: $1"
  exit 2
}

plan=0
case $# in
  1) base=$1 ;;
  2) if [ "$1" = --plan ]; then plan=1 base=$2; else could_not "usage: harness-quick.sh [--plan] <base>"; fi ;;
  *) could_not "usage: harness-quick.sh [--plan] <base>" ;;
esac

top=$(git rev-parse --show-toplevel) || could_not "git rev-parse --show-toplevel failed"
cd "$top" || could_not "cannot enter $top"
git rev-parse --verify --quiet --end-of-options "$base^{commit}" > /dev/null || could_not "base $base does not resolve"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/harness-quick.XXXXXX") || could_not "mktemp failed"
case $tmp in /*) ;; *) tmp=$PWD/$tmp ;; esac
trap 'rm -rf "$tmp"' EXIT

# Delta: tracked changes against the base plus untracked, not ignored files; a rename counts old and new path.
git -c core.quotepath=off diff --no-renames --name-only -z --end-of-options "$base" -- > "$tmp/tracked" || could_not "git diff failed"
git -c core.quotepath=off ls-files --others --exclude-standard -z > "$tmp/untracked" || could_not "git ls-files failed"
# A path holding a newline would split into several lines below and could hide a path from its rule.
[ -z "$(cat "$tmp/tracked" "$tmp/untracked" | tr -cd '\n' | tr '\n' x)" ] || could_not "a delta path holds a newline"
cat "$tmp/tracked" "$tmp/untracked" | tr '\0' '\n' | LC_ALL=C sort -u > "$tmp/delta"

# Succeeds when a tracked file matching a pathspec holds the fixed string, or with a leading --untracked when a
# tracked or an untracked, not ignored file does; fails with status 1 when none does and ends the calling subshell
# with status 2 on a git error. Prints nothing.
named() {
  scope=
  if [ "$1" = --untracked ]; then scope=--untracked; shift; fi
  pattern=$1
  shift
  rc=0
  git grep -q -I -F ${scope:+"$scope"} -e "$pattern" -- "$@" || rc=$?
  case $rc in
    0) return 0 ;;
    1) return 1 ;;
    *) exit 2 ;;
  esac
}

# Prints the target of a Markdown file: full when a tracked or untracked Rust file under src or tests names it or its
# parent directory, or any other tracked file outside specs and .adlc names it; none otherwise. Only the Rust files
# see untracked content. A root file skips the parent test.
markdown_target() {
  p=$1
  if named --untracked "$p" 'src/*.rs' 'tests/*.rs'; then echo full; return 0; fi
  if [ "${p#*/}" != "$p" ] && named --untracked "${p%/*}" 'src/*.rs' 'tests/*.rs'; then echo full; return 0; fi
  if named "$p" . ':(exclude)specs' ':(exclude).adlc' ":(exclude,literal)$p"; then echo full; return 0; fi
  echo none
}

# Prints the target of one path: the first matching rule wins. Global inputs and src select full; specs, .adlc and
# fuzz select none; CLI output tests, lit tests and examples select lint; website selects website_tests; a Markdown
# file goes through markdown_target; any other path selects website_tests when a file under src/website_tests names
# it, tracked or untracked, and full otherwise.
classify() {
  case $1 in
    justfile | Cargo.toml | Cargo.lock | build.rs | rust-toolchain.toml | .rustfmt.toml | deny.toml | adlc.toml | harness.toml \
      | .cargo/* | scripts/* | hooks/* | .github/workflows/* | .gitea/workflows/*) echo full ;;
    src/*) echo full ;;
    specs/* | .adlc/*) echo none ;;
    tests/cli_output_tests.rs | tests/lit/* | examples/*) echo lint ;;
    fuzz/*) echo none ;;
    website/*) echo website_tests ;;
    *.md) markdown_target "$1" ;;
    *) if named --untracked "$1" src/website_tests; then echo website_tests; else echo full; fi ;;
  esac
}

full=0 lint=0 website=0
: > "$tmp/plan"
while IFS= read -r path || [ -n "$path" ]; do
  [ -n "$path" ] || continue
  target=$(classify "$path") || could_not "git grep failed for $path"
  printf '%s -> %s\n' "$path" "$target" >> "$tmp/plan"
  case $target in
    full) full=1 ;;
    lint) lint=1 ;;
    website_tests) website=1 ;;
  esac
done < "$tmp/delta"

selected=
if [ "$full" -eq 1 ]; then
  selected=full
else
  if [ "$lint" -eq 1 ]; then selected=lint; fi
  if [ "$website" -eq 1 ]; then selected="${selected:+$selected }website_tests"; fi
fi
[ -n "$selected" ] || selected=none

if [ "$plan" -eq 1 ]; then
  cat "$tmp/plan"
  echo "selected: $selected"
  exit 0
fi

if [ "$selected" = none ]; then
  echo "harness-quick: nothing selected"
  exit 0
fi

# Output of passed checks waits in $tmp/log until the run is green, so a refusal line is always the first line.
: > "$tmp/log"

# Runs a command with its output captured; a failure prints the refusal line first, then the output.
check() {
  label=$1
  shift
  if "$@" > "$tmp/out" 2>&1; then
    cat "$tmp/out" >> "$tmp/log"
  else
    echo "harness-quick: refused: $label"
    cat "$tmp/out"
    exit 1
  fi
}

if [ "$selected" = full ]; then
  command -v just > /dev/null 2>&1 || could_not "just is missing"
  check adlc-verify just adlc-verify
  cat "$tmp/log"
  exit 0
fi

if [ "$lint" -eq 1 ]; then
  command -v just > /dev/null 2>&1 || could_not "just is missing"
  check lint just lint
fi
if [ "$website" -eq 1 ]; then
  command -v cargo > /dev/null 2>&1 || could_not "cargo is missing"
  check website_tests cargo test --lib --all-features website_tests
fi
cat "$tmp/log"
exit 0
