//! Requirement 3: a root-relative global path selects the full contract; the same names nested
//! deeper do not.

use super::support::Fixture;

const GLOBALS: &[&str] = &[
    "justfile",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "rust-toolchain.toml",
    ".rustfmt.toml",
    "deny.toml",
    "adlc.toml",
    "harness.toml",
    ".cargo/config.toml",
    ".cargo/deep/x.toml",
    "scripts/other.sh",
    "scripts/deep/x.sh",
    "hooks/pre-commit",
    "hooks/deep/x.sh",
    ".github/workflows/ci.yml",
    ".gitea/workflows/ci.yml",
];

const NESTED: &[&str] = &[
    "fuzz/Cargo.toml",
    "fuzz/Cargo.lock",
    "fuzz/build.rs",
    "specs/Cargo.toml",
    "specs/deny.toml",
    "specs/harness.toml",
    "specs/.cargo/config.toml",
    "specs/scripts/x.sh",
    "specs/hooks/x.sh",
    "specs/.github/workflows/ci.yml",
    "specs/.gitea/workflows/ci.yml",
];

#[test]
fn global_paths_select_full_and_nested_copies_select_none() {
    let fixture = Fixture::passing();
    let globals = GLOBALS;
    // `justfile` already exists in the fixture: modify it instead of adding it.
    for path in globals {
        if *path == "justfile" {
            let old = std::fs::read_to_string(fixture.root.join("justfile")).expect("read justfile");
            fixture.write("justfile", &format!("{old}\n# touched\n"));
        } else {
            fixture.write(path, "x\n");
        }
    }
    let run = fixture.script(&["--plan", "HEAD"]);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let lines: Vec<&str> = run.stdout.lines().collect();
    for path in globals {
        let want = format!("{path} -> full");
        assert!(lines.contains(&want.as_str()), "missing `{want}` in:\n{}", run.stdout);
    }
    assert!(
        lines.contains(&"selected: full"),
        "missing `selected: full` in:\n{}",
        run.stdout
    );

    let fixture = Fixture::passing();
    for path in NESTED {
        fixture.write(path, "x\n");
    }
    let run = fixture.script(&["--plan", "HEAD"]);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let lines: Vec<&str> = run.stdout.lines().collect();
    for path in NESTED {
        let want = format!("{path} -> none");
        assert!(lines.contains(&want.as_str()), "missing `{want}` in:\n{}", run.stdout);
    }
    assert!(
        lines.contains(&"selected: none"),
        "missing `selected: none` in:\n{}",
        run.stdout
    );
}
