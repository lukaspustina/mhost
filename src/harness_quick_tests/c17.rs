//! C17: a failing `adlc-verify` makes harness-quick refuse, with the stub's output following.

use super::support::Fixture;

#[test]
fn failing_adlc_verify_is_refused_with_its_output() {
    let fixture = Fixture::new(&["@echo boom", "@exit 1"]);
    let base = fixture.head();
    fixture.write("src/lib.rs", "// changed\n");
    fixture.commit_all("change lib");

    let run = fixture.script(&[&base]);

    assert_eq!(
        run.first_line(),
        "harness-quick: refused: adlc-verify",
        "stdout: {}",
        run.stdout
    );
    let rest: Vec<&str> = run.stdout.lines().skip(1).collect();
    assert!(rest.contains(&"boom"), "stdout: {}", run.stdout);
    assert_eq!(run.code, Some(1), "stderr: {}", run.stderr);
}
