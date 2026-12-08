//! C22: with no change since `<base>`, harness-quick prints `harness-quick: nothing selected` and exits 0;
//! `--plan` prints only `selected: none`.

use super::support::Fixture;

#[test]
fn empty_delta_prints_nothing_selected_and_exits_0() {
    let fixture = Fixture::passing();

    let run = fixture.script(&["main"]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(
        run.stdout.trim_end(),
        "harness-quick: nothing selected",
        "stderr: {}",
        run.stderr
    );
    assert!(!fixture.exists("stub-ran"), "adlc-verify ran on an empty delta");
}

#[test]
fn plan_on_empty_delta_prints_only_selected_none() {
    let fixture = Fixture::passing();

    let run = fixture.script(&["--plan", "main"]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert_eq!(run.stdout.trim_end(), "selected: none", "stderr: {}", run.stderr);
}
