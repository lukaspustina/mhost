//! C27: the root justfile gains `harness-quick base:` and leaves the gate recipes untouched.

use std::fs;
use std::path::Path;

/// The recipe starting at the line `header`: that line plus its indented body lines.
fn recipe(justfile: &str, header: &str) -> Option<Vec<String>> {
    let mut lines = justfile.lines();
    lines.find(|l| *l == header)?;
    let mut block = vec![header.to_string()];
    for l in lines {
        if l.starts_with("    ") {
            block.push(l.to_string());
        } else {
            break;
        }
    }
    Some(block)
}

#[test]
fn justfile_has_harness_quick_recipe_and_gate_lines_are_unchanged() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("justfile");
    let justfile = fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));

    assert_eq!(
        recipe(&justfile, "lint: clippy fmt-check").expect("recipe lint not found"),
        vec!["lint: clippy fmt-check"]
    );
    assert_eq!(
        recipe(&justfile, "adlc-verify: lint test-offline test-doc").expect("recipe adlc-verify not found"),
        vec!["adlc-verify: lint test-offline test-doc"]
    );
    assert_eq!(
        recipe(&justfile, "test-doc:").expect("recipe test-doc not found"),
        vec!["test-doc:", "    {{cargo}} test --doc {{all_features}}"]
    );
    assert_eq!(
        recipe(&justfile, "test-offline:").expect("recipe test-offline not found"),
        vec![
            "test-offline:",
            "    {{cargo}} test --lib {{all_features}} -- \\",
            "        --skip services::whois::service::tests::geo_location \\",
            "        --skip services::whois::service::tests::network_info \\",
            "        --skip services::whois::service::tests::whois \\",
            "        --skip services::whois::tests::test_1_1_1_1 \\",
            "        --skip services::whois::tests::test_5x_1_1_1_1 \\",
            "        --skip nameserver::parser::test::dns_google \\",
            "        --skip nameserver::parser::test::tls_cloudflare_dns_com_tls_auth_name",
        ]
    );

    let quick = recipe(&justfile, "harness-quick base:").expect("justfile has no `harness-quick base:` recipe");
    assert!(
        quick[1..]
            .iter()
            .any(|l| l.trim() == "scripts/harness-quick.sh {{quote(base)}}"),
        "harness-quick must run `scripts/harness-quick.sh {{{{quote(base)}}}}`, body: {:?}",
        &quick[1..]
    );
}
