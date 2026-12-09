//! C13: a change to `docs/a.md` named only by a file under `specs/` makes `--plan` print `docs/a.md -> none`.

use super::support::Fixture;

#[test]
fn plan_maps_doc_named_only_by_a_spec_to_none() {
    let fixture = Fixture::passing();
    fixture.write("specs/s.md", "The page docs/a.md describes the tool.\n");
    fixture.commit_all("add spec naming docs/a.md");
    let base = fixture.head();
    fixture.write("docs/a.md", "changed\n");
    fixture.commit_all("touch docs/a.md");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout.lines().any(|l| l == "docs/a.md -> none"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
