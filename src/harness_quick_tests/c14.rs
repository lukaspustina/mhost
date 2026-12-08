//! C14: a change confined to `specs/` selects nothing.

use super::support::Fixture;

#[test]
fn spec_only_change_selects_nothing() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("specs/x/spec.md", "# Spec\n");
    fixture.commit_all("add spec");

    let run = fixture.just(&base);

    assert_eq!(
        run.stdout.trim(),
        "harness-quick: nothing selected",
        "stderr: {}",
        run.stderr
    );
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
}
