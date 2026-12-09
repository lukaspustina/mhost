//! C10: a failing check is refused with its merged output on stdout and exit 1; passing checks exit 0.

use super::support::Fixture;

#[test]
fn failing_check_is_refused_with_merged_output_and_passing_checks_exit_zero() {
    let failing = Fixture::new(&["@echo to-out", "@echo to-err >&2", "@exit 3"]);
    failing.write("src/lib.rs", "// changed\n");
    let run = failing.script(&["main"]);
    assert_eq!(
        run.first_line(),
        "harness-quick: refused: adlc-verify",
        "stdout: {}",
        run.stdout
    );
    let rest: Vec<&str> = run.stdout.lines().skip(1).collect();
    assert!(
        rest.contains(&"to-out"),
        "stdout lacks the check's stdout: {}",
        run.stdout
    );
    assert!(
        rest.contains(&"to-err"),
        "stdout lacks the check's stderr: {}",
        run.stdout
    );
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);

    let passing = Fixture::new(&["@echo some-output", "@touch stub-ran"]);
    passing.write("src/lib.rs", "// changed\n");
    let run = passing.script(&["main"]);
    assert_eq!(run.code, Some(0), "stdout: {} stderr: {}", run.stdout, run.stderr);
    assert!(passing.exists("stub-ran"), "the passing check did not run");
}
