//! C11: a change to `docs/a.md` that no `.rs` file and no other tracked file names selects nothing.

use super::support::Fixture;

#[test]
fn unreferenced_doc_change_selects_nothing() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("docs/a.md", "# A\n");
    fixture.commit_all("add unreferenced doc");

    let run = fixture.just(&base);

    assert_eq!(
        run.stdout.trim(),
        "harness-quick: nothing selected",
        "stderr: {}",
        run.stderr
    );
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(!fixture.exists("stub-ran"), "the stub adlc-verify must not run");
}
