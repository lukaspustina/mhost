//! C20: a deleted tracked `build.rs` is listed by `--plan` as selecting the full contract.

use super::support::Fixture;

#[test]
fn plan_lists_deleted_tracked_build_rs_as_full() {
    let fixture = Fixture::passing();
    fixture.write("build.rs", "fn main() {}\n");
    fixture.commit_all("add build.rs");
    let base = fixture.head();
    fixture.remove("build.rs");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(run.stdout, "build.rs -> full\nselected: full\n");
}
