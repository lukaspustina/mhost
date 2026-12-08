//! C14: a deleted `docs/a.md` named by a tracked `CLAUDE.md` is listed by `--plan` as `docs/a.md -> full`.

use super::support::Fixture;

#[test]
fn plan_lists_deleted_doc_named_by_tracked_claude_md_as_full() {
    let fixture = Fixture::passing();
    fixture.write("docs/a.md", "# A\n");
    fixture.write("CLAUDE.md", "See `docs/a.md` for the design.\n");
    fixture.commit_all("add docs/a.md and CLAUDE.md");
    let base = fixture.head();
    fixture.remove("docs/a.md");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "docs/a.md -> full"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
