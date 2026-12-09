//! C6: a change to `examples/x.rs` makes `--plan` print `examples/x.rs -> lint` and `selected: lint`.

use super::support::Fixture;

#[test]
fn plan_maps_examples_file_to_lint() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("examples/x.rs", "fn main() {}\n");
    fixture.commit_all("add example");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    for expected in ["examples/x.rs -> lint", "selected: lint"] {
        assert!(
            run.stdout.lines().any(|l| l == expected),
            "missing line {expected:?}\nstdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
    }
}
