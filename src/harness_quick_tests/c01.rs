//! C1: the root justfile has the recipe `harness-quick base:` running `scripts/harness-quick.sh {{base}}`,
//! and the script runs its checks from the repository root whatever the cwd.

use super::support::Fixture;
use std::fs;
use std::path::Path;

#[test]
fn recipe_exists_and_script_runs_checks_from_repository_root() {
    // Half 1: the real root justfile.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("justfile");
    let justfile = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let mut lines = justfile.lines();
    assert!(
        lines.any(|l| l == "harness-quick base:"),
        "justfile lacks the line `harness-quick base:`"
    );
    let body: Vec<&str> = lines.take_while(|l| l.starts_with("    ")).collect();
    assert!(
        body.contains(&"    scripts/harness-quick.sh {{quote(base)}}"),
        "recipe harness-quick must run `scripts/harness-quick.sh {{{{quote(base)}}}}`, body: {body:?}"
    );

    // Half 2: from a subdirectory the stub still sees the repository root as the invocation directory.
    let fixture = Fixture::new(&["@echo {{invocation_directory()}} > invoked-from"]);
    // A tracked, modified src/ file makes the delta non-empty, so the full contract is selected.
    fixture.write("src/lib.rs", "// one\n");
    fixture.commit_all("add src");
    fixture.write("src/lib.rs", "// two\n");
    let run = fixture.script_in("deep/sub", &["HEAD"]);
    assert_eq!(run.code, Some(0), "script failed, stderr: {}", run.stderr);
    assert!(
        fixture.exists("invoked-from"),
        "stub adlc-verify did not run at the root, stderr: {}",
        run.stderr
    );
    let recorded = fs::read_to_string(fixture.root.join("invoked-from")).expect("read invoked-from");
    assert_eq!(
        fs::canonicalize(recorded.trim()).expect("canonicalize recorded dir"),
        fs::canonicalize(&fixture.root).expect("canonicalize fixture root"),
        "checks must run from the repository root"
    );
}
