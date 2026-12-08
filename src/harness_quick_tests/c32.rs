//! C5: `src/harness_quick_tests` compiles only when `build.rs` finds `just` on `PATH` (a cfg beside
//! `mhost_repo`, rerun when `PATH` changes).

use std::fs;
use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[test]
fn harness_quick_tests_are_gated_on_just_being_on_path() {
    let build = read("build.rs");

    // A check-cfg declaration other than mhost_repo names the new cfg.
    let cfg = build
        .lines()
        .filter_map(|l| {
            let rest = l.split("cargo::rustc-check-cfg=cfg(").nth(1)?;
            Some(rest.split(')').next()?.trim().to_string())
        })
        .find(|name| name != "mhost_repo")
        .expect("build.rs declares no cfg besides mhost_repo via `cargo::rustc-check-cfg=cfg(...)`");

    let emit = format!("cargo::rustc-cfg={cfg}");
    let emit_at = build
        .find(&emit)
        .unwrap_or_else(|| panic!("build.rs never emits `{emit}`"));
    assert!(
        build[..emit_at].contains("PATH"),
        "build.rs must look at PATH before emitting `{emit}`"
    );
    assert!(
        build[..emit_at].contains("just"),
        "build.rs must look for `just` before emitting `{emit}`"
    );
    assert!(
        build.contains("cargo::rerun-if-env-changed=PATH"),
        "build.rs must print `cargo::rerun-if-env-changed=PATH`"
    );

    let lib = read("src/lib.rs");
    let mut lines = lib.lines();
    lines
        .find(|l| l.trim() == "mod harness_quick_tests;")
        .map(|_| ())
        .expect("src/lib.rs does not declare `mod harness_quick_tests;`");
    let idx = lib
        .lines()
        .position(|l| l.trim() == "mod harness_quick_tests;")
        .unwrap();
    let attr = lib.lines().nth(idx - 1).unwrap();
    assert!(attr.contains("mhost_repo"), "gate must keep mhost_repo, got: {attr}");
    assert!(attr.contains(&cfg), "gate must include `{cfg}`, got: {attr}");
}
