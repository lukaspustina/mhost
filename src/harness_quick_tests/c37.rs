//! C10: a changed `LICENSE` that no file under `src/website_tests/` names plans as full.

use super::support::Fixture;

#[test]
fn plan_maps_unnamed_license_to_full() {
    let fixture = Fixture::passing();
    fixture.write("LICENSE", "license v1\n");
    fixture.write("src/website_tests/x.rs", "// checks README.md only\n");
    fixture.commit_all("add license and a website test naming another file");
    let base = fixture.head();
    fixture.write("LICENSE", "license v2\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "LICENSE -> full"),
        "stdout was: {}",
        run.stdout
    );
}
