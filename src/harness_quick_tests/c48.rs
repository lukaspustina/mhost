//! C48: a non-Markdown path named by an untracked file under `src/website_tests` selects website_tests.

use super::support::Fixture;

fn plan_for(untracked: &str, content: &str, delete: bool) -> String {
    let fixture = Fixture::passing();
    fixture.write(".gitignore", "target\n");
    fixture.commit_all("add ignore file");
    let base = fixture.head();
    if delete {
        fixture.remove(".gitignore");
    } else {
        fixture.write(".gitignore", "target\n*.log\n");
    }
    fixture.write(untracked, content);

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    run.stdout
}

#[test]
fn plan_lists_path_named_by_untracked_website_test_as_website_tests() {
    let stdout = plan_for("src/website_tests/extra.rs", "// .gitignore\n", false);
    assert!(
        stdout.lines().any(|l| l == ".gitignore -> website_tests"),
        "stdout was: {stdout}"
    );
}

#[test]
fn plan_lists_deleted_path_named_by_untracked_website_test_as_website_tests() {
    let stdout = plan_for("src/website_tests/extra.rs", "// .gitignore\n", true);
    assert!(
        stdout.lines().any(|l| l == ".gitignore -> website_tests"),
        "stdout was: {stdout}"
    );
}

#[test]
fn plan_lists_path_named_by_untracked_website_test_data_file_as_website_tests() {
    let stdout = plan_for("src/website_tests/data.txt", ".gitignore\n", false);
    assert!(
        stdout.lines().any(|l| l == ".gitignore -> website_tests"),
        "stdout was: {stdout}"
    );
}
