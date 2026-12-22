//! HTML report (spec 005 §4.3): self-contained, CSP, and every sample-derived
//! value escaped.

mod common;

use common::*;

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'";

/// Sample content and rule metadata carrying HTML/JS injection payloads.
fn hostile_setup(home: &std::path::Path) -> std::path::PathBuf {
    write_rule(
        home,
        "inject.yar",
        r#"rule inject_rule : xss {
    meta:
        description = "<img src=x onerror=alert(1)> \"quoted\" 'single' & <iframe> JavaScript:alert(3)"
        nethr_severity = "high"
    strings:
        $p = "<script>alert('pwn')</script>"
    condition:
        $p
}"#,
    );
    write_text(
        home,
        "payload.txt",
        "<script>alert('pwn')</script>\n\
         see http://evil.invalid/\"><svg/onload=alert(2)>\n\
         javascript:alert(3) \u{1b}[31m red\n",
    )
}

const ALLOWED_TAGS: &[&str] = &[
    "!doctype",
    "html",
    "head",
    "meta",
    "title",
    "style",
    "body",
    "main",
    "header",
    "section",
    "h1",
    "h2",
    "h3",
    "p",
    "ul",
    "li",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "pre",
    "code",
    "strong",
    "span",
    "blockquote",
];
const ALLOWED_ATTRIBUTES: &[&str] = &["lang", "charset", "http-equiv", "content", "name", "class"];

/// Every markup tag in the document must be on the allowlist, with only
/// allowlisted attributes. Escaped payloads never form a tag.
fn assert_tags_allowlisted(html: &str) {
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        let end = after.find('>').expect("unterminated tag");
        let tag = &after[..end];
        rest = &after[end + 1..];
        let tag = tag.strip_prefix('/').unwrap_or(tag);
        let name = tag
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            ALLOWED_TAGS.contains(&name.as_str()),
            "tag <{name}> not allowed"
        );
        if name == "!doctype" || name == "style" {
            continue;
        }
        for attribute in tag.split_whitespace().skip(1) {
            let attr_name = attribute.split('=').next().unwrap().to_ascii_lowercase();
            if attr_name.starts_with("'") || !attribute.contains('=') {
                continue; // continuation of a quoted CSP value
            }
            assert!(
                ALLOWED_ATTRIBUTES.contains(&attr_name.as_str()),
                "attribute {attr_name} on <{name}> not allowed"
            );
        }
    }
}

fn assert_safe_html(html: &str) {
    assert!(html.starts_with("<!DOCTYPE html>"), "doctype");
    assert!(
        html.contains(&format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">"
        )),
        "CSP meta missing"
    );
    assert!(html.contains("<meta name=\"referrer\" content=\"no-referrer\">"));
    assert_tags_allowlisted(html);
    let lower = html.to_ascii_lowercase();
    for forbidden in ["javascript:", "\u{1b}", "\u{7}"] {
        assert!(!lower.contains(forbidden), "found {forbidden:?} in HTML");
    }
    // Payloads are present, but only in escaped form.
    assert!(html.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("&quot;quoted&quot;"));
    assert!(html.contains("&amp; &lt;iframe&gt;"));
    assert!(html.contains("Absence of detection is not proof of safety."));
}

#[test]
fn scan_html_is_self_contained_and_escaped() {
    let temp = tempfile::tempdir().unwrap();
    let sample = hostile_setup(temp.path());
    let out = nethr(
        temp.path(),
        &["--format", "html", "scan", "--no-store", &path_str(&sample)],
    );
    // `suspicious` does not change the exit code under the default --fail-on.
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let html = stdout(&out);
    assert_safe_html(&html);
    assert!(html.contains("inject_rule"));
    assert!(html.contains("Verdict: suspicious"));
    // The extracted URL is plain text (the extractor stops at the quote), and
    // the javascript: scheme from the rule description is neutralized.
    assert!(html.contains("<code>http://evil.invalid/</code>"));
    assert!(html.contains("JavaScript&#58;alert(3)"));
    assert!(html.contains("Scan summary"));
}

#[test]
fn report_html_matches_the_stored_analysis_and_writes_atomically() {
    let temp = tempfile::tempdir().unwrap();
    let sample = hostile_setup(temp.path());
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", &path_str(&sample)],
    );
    let json = parse_stdout(&out);
    let id = json["data"]["analyses"][0]["analysis_id"]
        .as_str()
        .unwrap()
        .to_string();

    let target = temp.path().join("report.html");
    let target_s = path_str(&target);
    let out = nethr(
        temp.path(),
        &["--format", "html", "report", &id, "-o", &target_s],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let html = std::fs::read_to_string(&target).unwrap();
    assert_safe_html(&html);
    assert!(html.contains(&id));
    assert!(
        html.contains(
            json["data"]["analyses"][0]["sample"]["hashes"]["sha256"]
                .as_str()
                .unwrap()
        )
    );

    // Refuses to overwrite without --force (spec 005 §5).
    let out = nethr(
        temp.path(),
        &["--format", "html", "report", &id, "-o", &target_s],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("E_USAGE"));
}

#[test]
fn scan_html_lists_per_file_errors() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("in");
    write_text(&dir, "ok.txt", "plain");
    write_config(temp.path(), "[limits]\nmax_file_bytes = 8\n");
    write_text(&dir, "big.txt", "this file is larger than eight bytes");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "html",
            "scan",
            "--no-store",
            "-r",
            &path_str(&dir),
        ],
    );
    let html = stdout(&out);
    assert_safe_html_minimal(&html);
    assert!(html.contains("E_POLICY_MAX_FILE_BYTES"), "{html}");
}

fn assert_safe_html_minimal(html: &str) {
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains(CSP));
    assert!(!html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn html_is_rejected_where_not_supported() {
    let temp = tempfile::tempdir().unwrap();
    for args in [
        vec!["--format", "html", "history"],
        vec!["--format", "html", "engines", "status"],
    ] {
        let out = nethr(temp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains("E_USAGE"));
    }
}
