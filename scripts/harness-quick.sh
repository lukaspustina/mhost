#!/usr/bin/env bash
# Runs the checks a change needs instead of the whole contract: maps the delta from <base> to the working tree
# to a selection. A global input, a source path or an unknown path selects the full contract (just adlc-verify);
# specs, .adlc and fuzz paths select nothing.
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

# Prints the target of one path: the first matching rule wins. Phase 2 adds lint and website_tests and a step
# after the case for the rules that read file content; the rule 10 arm stays last.
classify() {
  case $1 in
    justfile | Cargo.toml | Cargo.lock | build.rs | rust-toolchain.toml | .rustfmt.toml | deny.toml | adlc.toml | harness.toml \
      | .cargo/* | scripts/* | hooks/* | .github/workflows/* | .gitea/workflows/*) echo full ;;
    src/*) echo full ;;
    specs/* | .adlc/*) echo none ;;
    # Phase 2, rule 6: tests/cli_output_tests.rs | tests/lit/* | examples/* -> lint
    fuzz/*) echo none ;;
    # Phase 2, rules 8 and 9: website_tests and the Markdown reader scan
    *) echo full ;;
  esac
}

full=0
: > "$tmp/plan"
while IFS= read -r path || [ -n "$path" ]; do
  [ -n "$path" ] || continue
  target=$(classify "$path")
  printf '%s -> %s\n' "$path" "$target" >> "$tmp/plan"
  case $target in
    full) full=1 ;;
  esac
done < "$tmp/delta"

selected=
if [ "$full" -eq 1 ]; then
  selected=full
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
