//! C26: GIVEN no argument WHEN the script runs THEN it exits 2 with `harness-quick: could not check:`.

use super::support::Fixture;

#[test]
fn no_argument_exits_2_with_could_not_check() {
    let fixture = Fixture::passing();
    let run = fixture.script(&[]);
    assert_eq!(run.code, Some(2), "stdout: {}, stderr: {}", run.stdout, run.stderr);
    assert!(
        run.first_line().starts_with("harness-quick: could not check:"),
        "first stdout line was {:?}, stderr: {}",
        run.first_line(),
        run.stderr
    );
}
