//! C4: the recipe passes `base` quoted, `scripts/harness-quick.sh {{quote(base)}}`: a `<base>` holding a
//! space or shell metacharacters reaches the script as one argument and is never evaluated by the shell.

use super::support::Fixture;
use std::fs;
use std::path::Path;

#[test]
fn base_with_space_and_metacharacters_reaches_script_as_one_unevaluated_argument() {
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
        "recipe must run `scripts/harness-quick.sh {{{{quote(base)}}}}`, body: {body:?}"
    );

    // Behaviour: the real recipe lines in a fixture, run with a hostile base.
    let fixture = Fixture::passing();
    let recipe: String = body.iter().map(|l| format!("{l}\n")).collect();
    fixture.write(
        "justfile",
        &format!("harness-quick base:\n{recipe}\nadlc-verify:\n    @touch stub-ran\n"),
    );
    fixture.commit_all("use the real recipe");

    let run = fixture.just("no such base $(touch pwned)");

    assert!(!fixture.exists("pwned"), "the shell evaluated the base: pwned exists");
    assert_eq!(run.code, Some(2), "stdout: {} stderr: {}", run.stdout, run.stderr);
    assert!(
        run.first_line().starts_with("harness-quick: could not check:"),
        "first stdout line: {:?}",
        run.first_line()
    );
    assert!(
        run.first_line().contains("no such base $(touch pwned)"),
        "the base must arrive as one argument, first stdout line: {:?}",
        run.first_line()
    );
}
