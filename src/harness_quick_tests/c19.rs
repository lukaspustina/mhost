//! C19: a rename is listed under both its old and its new path, each classified on its own.

use super::support::Fixture;

#[test]
fn plan_lists_both_paths_of_a_rename() {
    let fixture = Fixture::passing();
    let content = "line one\nline two\nline three\nline four\n";
    fixture.write("specs/a.md", content);
    fixture.commit_all("add specs/a.md");
    let base = fixture.head();

    std::fs::create_dir_all(fixture.root.join("src")).expect("create src dir");
    fixture.git(&["mv", "specs/a.md", "src/a.rs"]);
    fixture.commit_all("rename specs/a.md to src/a.rs");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert!(lines.contains(&"specs/a.md -> none"), "stdout: {}", run.stdout);
    assert!(lines.contains(&"src/a.rs -> full"), "stdout: {}", run.stdout);
}
