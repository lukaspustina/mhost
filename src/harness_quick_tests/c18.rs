//! C18: an untracked file is part of the delta and falls to the full run.

use super::support::Fixture;

#[test]
fn plan_lists_untracked_file_as_full() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("NOTES.txt", "scratch\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "NOTES.txt -> full"),
        "stdout was: {}",
        run.stdout
    );
}
