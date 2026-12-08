//! C19: with changes to `examples/x.rs` and `website/README.md`, lint runs before the website_tests check and each runs once.

use super::support::Fixture;
use std::process::Command;

#[test]
fn lint_runs_once_before_website_tests_once() {
    let fixture = Fixture::passing();
    let justfile = "harness-quick base:\n    scripts/harness-quick.sh {{base}}\n\n\
                    adlc-verify:\n    @echo adlc-verify >> \"$HQ_LOG\"\n\n\
                    lint:\n    @echo lint >> \"$HQ_LOG\"\n";
    fixture.write("justfile", justfile);
    fixture.write("bin/cargo", "#!/bin/sh\necho \"cargo $*\" >> \"$HQ_LOG\"\n");
    {
        use std::os::unix::fs::PermissionsExt;
        let path = fixture.root.join("bin/cargo");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod cargo");
    }
    fixture.commit_all("stub recipes");
    let base = fixture.head();

    fixture.write("examples/x.rs", "fn main() {}\n");
    fixture.write("website/README.md", "# Website\n");

    let log = fixture.root.join("hq.log");
    let path = format!(
        "{}:{}",
        fixture.root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(fixture.root.join("scripts/harness-quick.sh"))
        .arg(&base)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("PATH", path)
        .env("HQ_LOG", &log)
        .current_dir(&fixture.root)
        .output()
        .expect("run scripts/harness-quick.sh");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 2, "log: {logged:?}");
    assert_eq!(lines[0], "lint", "log: {logged:?}");
    assert!(
        lines[1].starts_with("cargo ") && lines[1].contains("website_tests"),
        "log: {logged:?}"
    );
}
