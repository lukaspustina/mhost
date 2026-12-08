//! C7: a change to `tests/lit/a.output` with a failing `lint` recipe is refused as `lint`, exit 1.

use super::support::Fixture;

#[test]
fn failing_lint_is_refused_for_a_lit_output_change() {
    let fixture = Fixture::passing();
    fixture.write(
        "justfile",
        "harness-quick base:\n    scripts/harness-quick.sh {{base}}\n\nadlc-verify:\n    @touch stub-ran\n\nlint:\n    @exit 1\n",
    );
    fixture.write("tests/lit/a.output", "before\n");
    fixture.commit_all("add lit output and stub recipes");
    let base = fixture.head();
    fixture.write("tests/lit/a.output", "after\n");
    fixture.commit_all("change lit output");

    let run = fixture.script(&[&base]);

    assert_eq!(
        run.first_line(),
        "harness-quick: refused: lint",
        "stdout: {}",
        run.stdout
    );
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
}
