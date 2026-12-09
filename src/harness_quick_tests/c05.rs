//! C5: a delta path under `specs/` or `.adlc/` selects no target, whatever its extension.

use super::support::Fixture;

const PATHS: [&str; 4] = [
    "specs/x/spec.md",
    "specs/x/data.json",
    ".adlc/measurements/step.jsonl",
    ".adlc/notes/state.md",
];

#[test]
fn plan_marks_specs_and_adlc_paths_as_none() {
    let fixture = Fixture::passing();
    for path in PATHS {
        fixture.write(path, "x\n");
    }

    let run = fixture.script(&["--plan", "HEAD"]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let mut lines: Vec<&str> = run.stdout.lines().collect();
    lines.sort_unstable();
    let mut expected: Vec<String> = PATHS.iter().map(|p| format!("{p} -> none")).collect();
    expected.push("selected: none".to_string());
    expected.sort_unstable();
    assert_eq!(lines, expected, "stdout: {}", run.stdout);
}

#[test]
fn run_with_only_specs_and_adlc_changes_selects_nothing() {
    let fixture = Fixture::passing();
    for path in PATHS {
        fixture.write(path, "x\n");
    }

    let run = fixture.script(&["HEAD"]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert_eq!(run.stdout, "harness-quick: nothing selected\n");
    assert!(!fixture.exists("stub-ran"), "the stub adlc-verify must not run");
}
