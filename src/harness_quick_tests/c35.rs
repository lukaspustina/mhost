//! C8: a change to `website/docs/about.md` makes `--plan` print `website/docs/about.md -> website_tests`.

use super::support::Fixture;

#[test]
fn plan_maps_website_doc_to_website_tests() {
    let fixture = Fixture::passing();
    let base = fixture.head();
    fixture.write("website/docs/about.md", "# About\n");
    fixture.commit_all("touch website doc");

    let run = fixture.script(&["--plan", &base]);

    assert_eq!(run.code, Some(0), "stdout: {}\nstderr: {}", run.stdout, run.stderr);
    assert!(
        run.stdout
            .lines()
            .any(|l| l == "website/docs/about.md -> website_tests"),
        "stdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}
