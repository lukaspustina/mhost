//! C47: a Markdown file named by an untracked Rust file under `src` or `tests` falls to the full run.

use super::support::Fixture;

fn plan_for(untracked: &str, content: &str) -> String {
    let fixture = Fixture::passing();
    fixture.write("docs/a.md", "one\n");
    fixture.commit_all("add doc");
    let base = fixture.head();
    fixture.write("docs/a.md", "two\n");
    fixture.write(untracked, content);

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    run.stdout
}

fn assert_full(stdout: &str) {
    assert!(stdout.lines().any(|l| l == "docs/a.md -> full"), "stdout was: {stdout}");
    assert!(stdout.lines().any(|l| l == "selected: full"), "stdout was: {stdout}");
}

#[test]
fn plan_lists_doc_named_by_untracked_test_file_as_full() {
    assert_full(&plan_for("tests/lit/x.rs", "// docs/a.md\n"));
}

#[test]
fn plan_lists_doc_whose_directory_is_named_by_untracked_test_file_as_full() {
    assert_full(&plan_for("tests/lit/x.rs", "// docs\n"));
}

#[test]
fn plan_lists_doc_named_by_untracked_source_file_as_full() {
    assert_full(&plan_for("src/x.rs", "// docs/a.md\n"));
}

#[test]
fn plan_lists_doc_whose_directory_is_named_by_untracked_source_file_as_full() {
    assert_full(&plan_for("src/x.rs", "// docs\n"));
}

#[test]
fn plan_keeps_doc_named_only_by_untracked_other_file_as_none() {
    let stdout = plan_for("notes.txt", "docs/a.md\n");
    assert!(stdout.lines().any(|l| l == "docs/a.md -> none"), "stdout was: {stdout}");
}
