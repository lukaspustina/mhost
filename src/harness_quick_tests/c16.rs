//! C16: a change to `Cargo.lock` runs `adlc-verify`, and the script exits with its status.

use super::support::Fixture;

#[test]
fn cargo_lock_change_runs_adlc_verify_and_exits_zero() {
    let fixture = Fixture::passing();
    fixture.write("Cargo.lock", "# lock v1\n");
    fixture.commit_all("add lockfile");
    fixture.write("Cargo.lock", "# lock v2\n");

    let run = fixture.script(&["HEAD"]);

    assert!(
        fixture.exists("stub-ran"),
        "adlc-verify stub did not run: {}",
        run.stderr
    );
    assert_eq!(run.code, Some(0), "stdout: {} stderr: {}", run.stdout, run.stderr);
}
