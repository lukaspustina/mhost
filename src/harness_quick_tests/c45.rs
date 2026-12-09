//! C18: a doc changed while a source file names `docs` falls to the full run.

use super::support::Fixture;

#[test]
fn plan_lists_doc_named_by_source_as_full() {
    let fixture = Fixture::passing();
    fixture.write("docs/a.md", "one\n");
    fixture.write("src/reader.rs", "const DIR: &str = \"docs\";\n");
    fixture.commit_all("add doc and the source that names it");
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
