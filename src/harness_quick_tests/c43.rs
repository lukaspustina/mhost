//! C16: a change to `examples/README.md` makes `--plan` print `examples/README.md -> lint`.

use super::support::Fixture;

#[test]
fn plan_maps_examples_readme_to_lint() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("examples/README.md", "# Examples\n");
    fixture.commit_all("touch examples readme");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "examples/README.md -> lint"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
