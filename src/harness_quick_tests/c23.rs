//! C23: a change to `fuzz/Cargo.toml` makes `--plan` print `fuzz/Cargo.toml -> none`.

use super::support::Fixture;

#[test]
fn plan_maps_fuzz_cargo_toml_to_none() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("fuzz/Cargo.toml", "[package]\nname = \"fuzz\"\n");
    fixture.commit_all("touch fuzz manifest");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "fuzz/Cargo.toml -> none"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
