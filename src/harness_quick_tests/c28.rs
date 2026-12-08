//! C1: a delta path that is `tests/cli_output_tests.rs`, under `tests/lit/` or under `examples/` selects `just lint`.

use super::support::Fixture;

const JUSTFILE: &str = "harness-quick base:\n    scripts/harness-quick.sh {{base}}\n\nadlc-verify:\n    @touch stub-ran\n\nlint:\n    @touch lint-ran\n";

#[test]
fn plan_selects_lint_for_cli_output_lit_and_examples_paths() {
    let paths = ["tests/cli_output_tests.rs", "tests/lit/x.output", "examples/demo.rs"];
    for path in paths {
        let fixture = Fixture::passing();
        fixture.write("justfile", JUSTFILE);
        fixture.commit_all("add lint recipe");
        let base = fixture.head();
        fixture.write(path, "content\n");
        fixture.commit_all("touch path");

        let run = fixture.script(&["--plan", &base]);

        assert_eq!(
            run.code,
            Some(0),
            "{path}: stdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
        let mapped = format!("{path} -> lint");
        assert!(
            run.stdout.lines().any(|l| l == mapped),
            "{path}: stdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
        assert!(
            run.stdout.lines().any(|l| l == "selected: lint"),
            "{path}: stdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
    }
}
