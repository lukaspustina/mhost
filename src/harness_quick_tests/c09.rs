//! C9: without `--plan`, a delta that selects no target, the empty delta included, prints
//! `harness-quick: nothing selected`, exits 0 and runs neither cargo nor the stub `adlc-verify`.

use super::support::Fixture;
use std::fs;
use std::process::Command;

#[test]
fn empty_and_no_target_deltas_print_nothing_selected_without_running_cargo() {
    // (case, relative path to add on top of the committed base, or None for the empty delta)
    let cases: [(&str, Option<&str>); 2] = [("empty delta", None), ("no-target delta", Some("specs/x/spec.md"))];

    for (case, change) in cases {
        let fixture = Fixture::passing();
        if let Some(path) = change {
            fixture.write(path, "# x\n");
        }

        // A fake cargo that leaves a marker, first on PATH, outside the repository so it is no delta.
        let bin = fixture.root.with_extension("bin");
        let _ = fs::remove_dir_all(&bin);
        fs::create_dir_all(&bin).expect("create fake bin dir");
        let marker = bin.join("cargo-ran");
        let cargo = bin.join("cargo");
        fs::write(&cargo, format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display())).expect("write fake cargo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).expect("chmod fake cargo");
        }
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());

        let out = Command::new(fixture.root.join("scripts/harness-quick.sh"))
            .arg("HEAD")
            .env("PATH", path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .current_dir(&fixture.root)
            .output()
            .expect("run scripts/harness-quick.sh");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let cargo_ran = marker.exists();
        let stub_ran = fixture.exists("stub-ran");
        let _ = fs::remove_dir_all(&bin);

        assert_eq!(out.status.code(), Some(0), "{case}: exit code; stderr: {stderr}");
        assert_eq!(stdout, "harness-quick: nothing selected\n", "{case}: stdout");
        assert!(!stub_ran, "{case}: the stub adlc-verify must not run");
        assert!(!cargo_ran, "{case}: cargo must not run");
    }
}
