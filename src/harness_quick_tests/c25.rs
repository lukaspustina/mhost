//! C25: `<base> --plan` makes the script exit 2, even with a `src/` change present, and the checks do not run.

use super::support::Fixture;

#[test]
fn plan_as_second_argument_exits_2_without_running_checks() {
    let fixture = Fixture::passing();
    fixture.write("src/changed.rs", "pub fn changed() {}\n");

    let run = fixture.script(&["HEAD", "--plan"]);

    assert_eq!(
        run.code,
        Some(2),
        "`HEAD --plan` must exit 2, stdout: {}, stderr: {}",
        run.stdout,
        run.stderr
    );
    assert!(
        !fixture.exists("stub-ran"),
        "the stub adlc-verify must not run for `HEAD --plan`"
    );
}
