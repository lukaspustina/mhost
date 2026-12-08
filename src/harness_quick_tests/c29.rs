//! C2: a `website/` path, or a non-Markdown path named in `src/website_tests/`, selects `website_tests`.

use super::support::Fixture;

#[test]
fn plan_selects_website_tests_for_website_and_referenced_paths() {
    for path in ["website/x.js", "data.json"] {
        let fixture = Fixture::passing();
        fixture.write("src/website_tests/x.rs", "const F: &str = \"data.json\";\n");
        fixture.commit_all("website test fixture");
        let base = fixture.head();
        fixture.write(path, "changed\n");

        let run = fixture.script(&["--plan", &base]);

        assert_eq!(run.code, Some(0), "{path}: stderr: {}", run.stderr);
        let line = format!("{path} -> website_tests");
        assert!(
            run.stdout.lines().any(|l| l == line),
            "{path}: stdout was: {}",
            run.stdout
        );
        assert!(
            run.stdout.lines().any(|l| l == "selected: website_tests"),
            "{path}: stdout was: {}",
            run.stdout
        );
    }
}
