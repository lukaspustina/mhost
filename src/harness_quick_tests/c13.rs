//! C13: the script is portable bash, plans deterministically and never runs `just`.

use super::support::Fixture;
use std::fs;
use std::path::Path;
use std::process::Command;

const GNU_ONLY: [&str; 5] = ["grep -P", "sed -r", "readlink -f", "--null-data", "xargs -r"];

#[test]
fn script_has_bash_shebang_and_no_gnu_only_flags() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/harness-quick.sh");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));

    let first = text.lines().next().unwrap_or("");
    assert!(
        first.starts_with("#!") && first.contains("bash"),
        "first line is not a bash shebang: {first:?}"
    );
    for flag in GNU_ONLY {
        assert!(!text.contains(flag), "script uses GNU-only `{flag}`");
    }
}

#[test]
fn plan_is_identical_across_runs_and_never_invokes_just() {
    let fixture = Fixture::passing();
    fixture.write("src/a.rs", "fn a() {}\n");
    fixture.write("specs/b.md", "b\n");
    fixture.commit_all("delta");
    fixture.write("NOTES.txt", "untracked\n");

    // A fake `just` first on PATH, outside the fixture repo so it does not enter the delta.
    let bin = fixture.root.with_extension("bin");
    let _ = fs::remove_dir_all(&bin);
    fs::create_dir_all(&bin).expect("create fake bin dir");
    let marker = bin.join("just-ran");
    let fake = bin.join("just");
    fs::write(&fake, format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display())).expect("write fake just");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod fake just");
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());

    let run = || {
        Command::new(fixture.root.join("scripts/harness-quick.sh"))
            .args(["--plan", "HEAD~1"])
            .env("PATH", &path)
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&fixture.root)
            .output()
            .expect("run scripts/harness-quick.sh")
    };
    let (first, second) = (run(), run());
    let invoked = marker.exists();
    let _ = fs::remove_dir_all(&bin);

    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(!first.stdout.is_empty(), "--plan printed nothing");
    assert_eq!(first.stdout, second.stdout, "--plan output differs between runs");
    assert!(!invoked, "--plan invoked `just`");
}
