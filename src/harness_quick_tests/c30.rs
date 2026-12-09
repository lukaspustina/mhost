//! C3: a Markdown path outside `website/`, `specs/` and `.adlc/` selects the full contract only when
//! its path or parent directory is named in a `.rs` file or its path in another tracked text file.

use super::support::Fixture;

#[test]
fn plan_selects_markdown_only_when_it_is_referenced() {
    let fixture = Fixture::passing();
    // References live in the base commit so they are not part of the delta.
    fixture.write("tests/refs.rs", "const P: &str = \"zz-path/named.md\";\n");
    fixture.write("src/lib.rs", "const D: &str = \"zz-dir/sub\";\n");
    fixture.write("refs.txt", "see zz-text/listed.md for details\n");
    fixture.commit_all("add references");
    let base = fixture.head();

    fixture.write("zz-path/named.md", "# a\n");
    fixture.write("zz-dir/sub/child.md", "# b\n");
    fixture.write("zz-text/listed.md", "# c\n");
    fixture.write("zz-none/unnamed.md", "# d\n");
    fixture.write("NOTES.md", "# e\n");
    fixture.commit_all("add markdown");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    for expected in [
        "zz-path/named.md -> full",
        "zz-dir/sub/child.md -> full",
        "zz-text/listed.md -> full",
        "zz-none/unnamed.md -> none",
        "NOTES.md -> none",
    ] {
        assert!(
            run.stdout.lines().any(|l| l == expected),
            "missing {expected:?}\nstdout: {}\nstderr: {}",
            run.stdout,
            run.stderr
        );
    }
}
