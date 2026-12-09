//! C8: when the full contract is selected it runs alone, once.

use super::support::Fixture;

const JUSTFILE: &str = "\
harness-quick base:
    scripts/harness-quick.sh {{base}}

adlc-verify:
    @echo adlc-verify >> .git/ran.log

lint:
    @echo lint >> .git/ran.log

test-offline:
    @echo test-offline >> .git/ran.log

test:
    @echo test >> .git/ran.log
";

#[test]
fn full_selected_by_several_paths_runs_adlc_verify_alone_and_once() {
    let fixture = Fixture::passing();
    fixture.write("justfile", JUSTFILE);
    fixture.commit_all("recording stubs");
    fixture.write("src/a.rs", "pub fn a() {}\n");
    fixture.write("src/b.rs", "pub fn b() {}\n");
    fixture.write("build.rs", "fn main() {}\n");

    let plan = fixture.script(&["--plan", "HEAD"]);
    assert_eq!(plan.code, Some(0), "plan stderr: {}", plan.stderr);
    let lines: Vec<&str> = plan.stdout.lines().collect();
    assert_eq!(
        lines.last().copied(),
        Some("selected: full"),
        "plan stdout: {}",
        plan.stdout
    );
    assert!(!fixture.exists(".git/ran.log"), "--plan must run no check");

    let run = fixture.just("HEAD");
    assert_eq!(run.code, Some(0), "run stderr: {}", run.stderr);
    let log = std::fs::read_to_string(fixture.root.join(".git/ran.log")).expect("a check must have run");
    assert_eq!(log, "adlc-verify\n");
}
