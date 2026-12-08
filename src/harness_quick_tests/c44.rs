//! C17: a doc whose only mention is inside itself selects no contract and plans as `none`.

use super::support::Fixture;

#[test]
fn plan_marks_self_mentioned_doc_as_none() {
    let fixture = Fixture::passing();
    fixture.write("docs/a.md", "# A\nSee docs/a.md for details.\n");
    fixture.commit_all("add doc");
    let base = fixture.head();
    fixture.write("docs/a.md", "# A\nSee docs/a.md for more details.\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "docs/a.md -> none"),
        "stdout was: {}",
        run.stdout
    );
}
