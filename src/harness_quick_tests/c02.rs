//! C2: the delta is the sorted, de-duplicated union of `git diff --no-renames --name-only <base>`
//! and the untracked, non-ignored files, with raw (unquoted) paths, compared to `<base>` directly.

use super::support::Fixture;

#[test]
fn delta_is_sorted_deduplicated_union_compared_directly() {
    let fixture = Fixture::passing();
    for path in ["src/a.rs", "src/c.rs", "src/d.rs", "src/r1.rs", "src/s.rs"] {
        fixture.write(path, "// base\n");
    }
    fixture.write(".gitignore", "ignored.rs\n");
    fixture.commit_all("base files");

    // `side` is not an ancestor of HEAD: only a direct comparison sees its change to src/s.rs.
    fixture.git(&["checkout", "-q", "-b", "side"]);
    fixture.write("src/s.rs", "// side\n");
    fixture.commit_all("side change");
    fixture.git(&["checkout", "-q", "main"]);

    // Committed: a modification and a rename (both sides must be listed).
    fixture.write("src/c.rs", "// committed\n");
    fixture.git(&["mv", "src/r1.rs", "src/r2.rs"]);
    fixture.commit_all("committed changes");

    // Uncommitted: a second edit of a committed path (listed once), another edit and a deletion.
    fixture.write("src/c.rs", "// committed and edited again\n");
    fixture.write("src/a.rs", "// edited\n");
    fixture.remove("src/d.rs");

    // Untracked: ASCII (upper case sorts before lower case in C order), non-ASCII, and an ignored file.
    fixture.write("src/u.rs", "// new\n");
    fixture.write("src/B.rs", "// new\n");
    fixture.write("src/é.rs", "// new\n");
    fixture.write("ignored.rs", "// ignored\n");

    let run = fixture.script(&["--plan", "side"]);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);

    let listed: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|line| line.split_once(" -> ").map(|(path, _)| path))
        .collect();
    assert_eq!(
        listed,
        [
            "src/B.rs",
            "src/a.rs",
            "src/c.rs",
            "src/d.rs",
            "src/r1.rs",
            "src/r2.rs",
            "src/s.rs",
            "src/u.rs",
            "src/é.rs",
        ],
        "stdout: {}",
        run.stdout
    );
}
