//! C9: a change to `.gitignore` with a file under `src/website_tests/` naming it makes `--plan`
//! print `.gitignore -> website_tests`.

use super::support::Fixture;

#[test]
fn plan_maps_gitignore_to_website_tests() {
    let fixture = Fixture::passing();
    fixture.write("src/website_tests/x.rs", "// checks .gitignore\n");
    fixture.commit_all("add website test naming .gitignore");
    let base = fixture.head();
    fixture.write(".gitignore", "target/\n");
    fixture.commit_all("touch gitignore");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == ".gitignore -> website_tests"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
