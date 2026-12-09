//! C12: a doc file named by a tracked CLAUDE.md falls to the full run in the plan.

use super::support::Fixture;

#[test]
fn plan_maps_doc_named_by_claude_md_to_full() {
    let fixture = Fixture::passing();
    fixture.write("CLAUDE.md", "Rules live in docs/a.md.\n");
    fixture.write("docs/a.md", "one\n");
    fixture.commit_all("add docs and CLAUDE.md");
    let base = fixture.head();
    fixture.write("docs/a.md", "two\n");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "docs/a.md -> full"),
        "stdout was: {}",
        run.stdout
    );
}
