//! Requirement 10: any other delta path selects the full contract, never nothing.

use super::support::Fixture;

const UNCLASSIFIED: [&str; 3] = ["NOTES.txt", "benches/b.rs", "contrib/x.sh"];

#[test]
fn unclassified_paths_select_the_full_contract() {
    for path in UNCLASSIFIED {
        let fixture = Fixture::passing();
        fixture.write(path, "x\n");

        let run = fixture.script(&["--plan", "HEAD"]);

        assert_eq!(run.code, Some(0), "{path}: stderr: {}", run.stderr);
        let lines: Vec<&str> = run.stdout.lines().collect();
        assert_eq!(lines, [format!("{path} -> full").as_str(), "selected: full"], "{path}");
    }
}

#[test]
fn unclassified_path_beside_a_no_target_path_still_selects_full() {
    let fixture = Fixture::passing();
    fixture.write("specs/a.json", "{}\n");
    fixture.write("NOTES.txt", "x\n");

    let run = fixture.script(&["--plan", "HEAD"]);

    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "stdout: {}", run.stdout);
    assert!(lines.contains(&"specs/a.json -> none"), "stdout: {}", run.stdout);
    assert!(lines.contains(&"NOTES.txt -> full"), "stdout: {}", run.stdout);
    assert_eq!(lines[2], "selected: full", "stdout: {}", run.stdout);
}
