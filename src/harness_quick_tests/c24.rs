//! C24: harness-quick run from a subdirectory runs `adlc-verify` from the repository root, refuses with
//! `harness-quick: refused: adlc-verify` when it fails, and exits 1.

use super::support::Fixture;
use std::fs;

#[test]
fn subdirectory_run_verifies_from_root_and_refuses_on_failure() {
    let fixture = Fixture::new(&["@pwd > ran-from", "@exit 2"]);
    fixture.write("src/lib.rs", "pub fn changed() {}\n");
    fixture.commit_all("change src/lib.rs");

    let run = fixture.script_in("src/deep", &["HEAD~1"]);

    assert_eq!(run.code, Some(1), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(
        run.first_line(),
        "harness-quick: refused: adlc-verify",
        "stderr: {}",
        run.stderr
    );
    assert!(
        fixture.exists("ran-from"),
        "the stub did not run from the fixture root; stderr: {}",
        run.stderr
    );
    let ran_from = fs::read_to_string(fixture.root.join("ran-from")).expect("read ran-from");
    let expected = fs::canonicalize(&fixture.root).expect("canonicalize root");
    let actual = fs::canonicalize(ran_from.trim()).expect("canonicalize recorded pwd");
    assert_eq!(actual, expected);
}
