//! C15: a change under `.adlc/measurements/` plus an untracked `fuzz/x.rs` selects nothing.

use super::support::Fixture;

#[test]
fn measurements_change_and_untracked_fuzz_file_select_nothing() {
    let fixture = Fixture::passing();
    fixture.write(".adlc/measurements/step.jsonl", "{}\n");
    fixture.commit_all("add measurements");
    let base = fixture.head();

    fixture.write(".adlc/measurements/step.jsonl", "{}\n{}\n");
    fixture.write("fuzz/x.rs", "fn main() {}\n");

    let run = fixture.script(&[&base]);

    assert_eq!(run.code, Some(0), "stdout: {} stderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("nothing selected") || run.stderr.contains("nothing selected"),
        "stdout: {} stderr: {}",
        run.stdout,
        run.stderr
    );
    assert!(!fixture.exists("stub-ran"), "no gate recipe may run");
}
