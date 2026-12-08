//! C15: a root Markdown file skips the parent-directory test, so a `.rs` naming only `NOTES.md` does not make `README.md` selected.

use super::support::Fixture;

#[test]
fn plan_root_readme_ignores_rs_naming_only_notes() {
    let fixture = Fixture::passing();
    fixture.write("README.md", "readme\n");
    fixture.write("src/x.rs", "// see NOTES.md\n");
    fixture.commit_all("add readme and x.rs");
    let base = fixture.head();
    fixture.write("README.md", "readme changed\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "README.md -> none"),
        "stdout was: {}",
        run.stdout
    );
}
