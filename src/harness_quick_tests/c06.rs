//! C6 (requirement 7): a delta path under `fuzz/` selects no target.

use super::support::Fixture;

#[test]
fn fuzz_path_selects_no_target() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("fuzz/fuzz_targets/parse.rs", "fn main() {}\n");
    fixture.commit_all("add fuzz target");

    let plan = fixture.script(&["--plan", &base]);
    assert_eq!(plan.code, Some(0), "stdout: {}\nstderr: {}", plan.stdout, plan.stderr);
    assert_eq!(plan.stdout, "fuzz/fuzz_targets/parse.rs -> none\nselected: none\n");

    let run = fixture.script(&[&base]);
    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(run.stdout, "harness-quick: nothing selected\n");
    assert!(
        !fixture.exists("stub-ran"),
        "adlc-verify stub ran for a fuzz-only delta"
    );
}
