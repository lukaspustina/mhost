//! C11: a missing argument, an unresolvable `<base>` or a failing git command prints
//! `harness-quick: could not check: <what>` and exits 2 without running any check.

use super::support::{Fixture, Run};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const PREFIX: &str = "harness-quick: could not check: ";

type Case = fn(&Fixture) -> Run;

/// Runs the script with a `git` first on PATH that fails every command with exit 128.
fn script_with_broken_git(fixture: &Fixture, base: &str) -> Run {
    fixture.write(
        ".fakebin/git",
        "#!/bin/sh\necho 'fatal: simulated git failure' >&2\nexit 128\n",
    );
    let fake = fixture.root.join(".fakebin/git");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod fake git");
    let path = format!(
        "{}:{}",
        fixture.root.join(".fakebin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(fixture.root.join("scripts/harness-quick.sh"))
        .arg(base)
        .env("PATH", path)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .current_dir(&fixture.root)
        .output()
        .expect("run scripts/harness-quick.sh");
    Run {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
    }
}

#[test]
fn unusable_input_or_git_prints_could_not_check_and_exits_2_without_checks() {
    let cases: [(&str, Case); 3] = [
        ("missing argument", |f| f.script(&[])),
        ("unresolvable base", |f| f.script(&["no-such-ref-for-harness-quick"])),
        ("failing git command", |f| script_with_broken_git(f, "HEAD~1")),
    ];

    for (name, run) in cases {
        let fixture = Fixture::passing();
        // A committed src/ change, so that a check would otherwise run against HEAD~1.
        fixture.write("src/changed_module.rs", "pub fn changed() {}\n");
        fixture.commit_all("change src");

        let result = run(&fixture);

        assert!(
            result.first_line().starts_with(PREFIX),
            "{name}: first stdout line was {:?}, stderr {:?}",
            result.first_line(),
            result.stderr
        );
        assert!(
            result.first_line().len() > PREFIX.len(),
            "{name}: no reason after the prefix: {:?}",
            result.first_line()
        );
        assert_eq!(
            result.code,
            Some(2),
            "{name}: stdout {:?}, stderr {:?}",
            result.stdout,
            result.stderr
        );
        assert!(!fixture.exists("stub-ran"), "{name}: a check ran");
    }
}
