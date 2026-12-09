//! C12: `--plan <base>` lists each delta path with its target and the selection, runs no check;
//! any other argument shape exits 2.

use super::support::Fixture;

#[test]
fn plan_prints_paths_and_selection_without_running_checks() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("src/a.rs", "// a\n");
    fixture.write("specs/a.md", "# a\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.stdout, "specs/a.md -> none\nsrc/a.rs -> full\nselected: full\n");
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(!fixture.exists("stub-ran"), "--plan must not run the stub adlc-verify");
}

#[test]
fn plan_with_other_argument_shapes_exits_2() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    let cases: [&[&str]; 2] = [&["--plan", &base, "extra"], &["--bogus", &base]];

    for args in cases {
        let run = fixture.script(args);
        assert_eq!(run.code, Some(2), "args {args:?}, stdout: {}", run.stdout);
        assert!(
            run.first_line().starts_with("harness-quick: could not check:"),
            "args {args:?}, stdout: {}",
            run.stdout
        );
        assert!(!fixture.exists("stub-ran"), "args {args:?} must not run the stub");
    }
}
