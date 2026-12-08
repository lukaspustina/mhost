//! C21: an unresolvable `<base>` makes harness-quick print `harness-quick: could not check: ...` and exit 2.

use super::support::Fixture;

#[test]
fn unresolvable_base_reports_could_not_check_and_exits_2() {
    let fixture = Fixture::passing();

    let run = fixture.script(&["nosuchref"]);

    let prefix = "harness-quick: could not check: ";
    assert_eq!(run.code, Some(2), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.first_line().starts_with(prefix),
        "first line: {:?}\nstderr: {}",
        run.first_line(),
        run.stderr
    );
    assert!(
        !run.first_line()[prefix.len().min(run.first_line().len())..]
            .trim()
            .is_empty(),
        "no reason after the prefix: {:?}",
        run.first_line()
    );
}
