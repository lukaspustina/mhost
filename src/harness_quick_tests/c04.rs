//! C4: a delta path under `src/` selects the full contract.

use super::support::Fixture;

#[test]
fn src_path_selects_full_contract() {
    let fixture = Fixture::passing();
    fixture.write("src/resolver/x.rs", "pub fn x() {}\n");
    fixture.commit_all("add src file");

    let plan = fixture.script(&["--plan", "HEAD~1"]);
    assert_eq!(plan.code, Some(0), "stderr: {}", plan.stderr);
    assert_eq!(
        plan.stdout.lines().collect::<Vec<_>>(),
        vec!["src/resolver/x.rs -> full", "selected: full"]
    );
    assert!(!fixture.exists("stub-ran"), "--plan must run no check");

    let run = fixture.just("HEAD~1");
    assert_eq!(run.code, Some(0), "stdout: {} stderr: {}", run.stdout, run.stderr);
    assert!(fixture.exists("stub-ran"), "the stub adlc-verify did not run");
}
