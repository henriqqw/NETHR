//! Self-contained HTML renderer (spec 005 §4.3).
//!
//! The document has no script, no external resource, and no link: every
//! sample-derived value is text, escaped by [`escape`]. The only attributes
//! emitted are fixed strings (`lang`, `charset`, `http-equiv`, `content`,
//! `name`, `class`).

use std::fmt::Write as _;

use crate::domain::{Analysis, Finding, ScanJsonItem, ScanResultData, VERDICT_STATEMENT};

/// Content-Security-Policy of every NETHR HTML document.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'";

const STYLE: &str = "body{font-family:system-ui,sans-serif;margin:2rem;max-width:72rem;color:#1b1b1b}\
table{border-collapse:collapse;margin:.5rem 0 1rem}\
th,td{border:1px solid #c8c8c8;padding:.25rem .5rem;text-align:left;vertical-align:top}\
pre{background:#f4f4f4;padding:.5rem;white-space:pre-wrap;word-break:break-all}\
blockquote{margin:.5rem 0;padding-left:.75rem;border-left:3px solid #c8c8c8}\
.verdict{font-size:1.2rem;font-weight:bold}\
.sev-critical,.sev-high{color:#a40000}.sev-medium{color:#8a5a00}";

/// Escapes text for HTML element content and attribute values. Control
/// characters other than newline and tab become spaces, and a `javascript:`
/// scheme never appears literally.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(ch),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    neutralize_javascript_scheme(&out)
}

fn neutralize_javascript_scheme(text: &str) -> String {
    const SCHEME: &str = "javascript:";
    let lower = text.to_ascii_lowercase();
    if !lower.contains(SCHEME) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 8);
    let mut last = 0;
    // ASCII lowercasing keeps byte offsets identical to `text`.
    for (index, _) in lower.match_indices(SCHEME) {
        let colon = index + SCHEME.len() - 1;
        out.push_str(&text[last..colon]);
        out.push_str("&#58;");
        last = colon + 1;
    }
    out.push_str(&text[last..]);
    out
}

fn document(title: &str, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 1024);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">"
    );
    out.push_str("<meta name=\"referrer\" content=\"no-referrer\">\n");
    let _ = writeln!(out, "<title>{}</title>", escape(title));
    let _ = writeln!(out, "<style>{STYLE}</style>\n</head>\n<body>\n<main>");
    out.push_str(body);
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

fn row(out: &mut String, cells: &[String]) {
    out.push_str("<tr>");
    for cell in cells {
        let _ = write!(out, "<td>{cell}</td>");
    }
    out.push_str("</tr>\n");
}

fn header_row(out: &mut String, cells: &[&str]) {
    out.push_str("<thead><tr>");
    for cell in cells {
        let _ = write!(out, "<th>{cell}</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
}

fn opt(value: Option<&str>) -> String {
    value.map(escape).unwrap_or_else(|| "-".to_string())
}

fn push_finding(out: &mut String, index: usize, finding: &Finding) {
    let severity = finding.severity.as_str();
    let _ = writeln!(
        out,
        "<h3>{index}. <span class=\"sev-{severity}\">[{severity} / {}]</span> {}</h3>",
        finding.confidence.as_str(),
        escape(&finding.title)
    );
    let mut source = format!(
        "{}:{}",
        finding.source.kind.as_str(),
        escape(&finding.source.name)
    );
    if let Some(version) = &finding.source.version {
        let _ = write!(source, " (version {})", escape(version));
    }
    if let Some(rule) = &finding.source.rule {
        let _ = write!(source, ", rule {}", escape(rule));
    }
    if let Some(namespace) = &finding.source.rule_namespace {
        let _ = write!(source, ", namespace {}", escape(namespace));
    }
    out.push_str("<ul>\n");
    let _ = writeln!(
        out,
        "<li><strong>Finding key:</strong> <code>{}</code></li>",
        escape(&finding.finding_key)
    );
    let _ = writeln!(
        out,
        "<li><strong>Category:</strong> {}</li>",
        finding.category.as_str()
    );
    let _ = writeln!(out, "<li><strong>Source:</strong> {source}</li>");
    if !finding.tags.is_empty() {
        let tags: Vec<String> = finding.tags.iter().map(|tag| escape(tag)).collect();
        let _ = writeln!(out, "<li><strong>Tags:</strong> {}</li>", tags.join(", "));
    }
    out.push_str("</ul>\n");
    let _ = writeln!(
        out,
        "<blockquote>{}</blockquote>",
        escape(&finding.description)
    );
    if !finding.evidence.is_empty() {
        out.push_str("<p><strong>Evidence:</strong></p>\n<pre>");
        for evidence in &finding.evidence {
            let offset = evidence
                .offset
                .map(|offset| format!(" @ offset {offset}"))
                .unwrap_or_default();
            let truncated = if evidence.truncated {
                " (truncated)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "[{}] {}: {}{offset}{truncated}",
                escape(&evidence.kind),
                escape(&evidence.label),
                escape(&evidence.value)
            );
        }
        out.push_str("</pre>\n");
    }
}

fn push_analysis(out: &mut String, analysis: &Analysis, heading: &str) {
    let _ = writeln!(
        out,
        "<section>\n<{heading}>NETHR analysis {}</{heading}>",
        escape(&analysis.analysis_id)
    );
    let _ = writeln!(
        out,
        "<p class=\"verdict\">Verdict: {}</p>\n<p>{}</p>",
        analysis.verdict.value.as_str(),
        escape(VERDICT_STATEMENT)
    );
    let _ = writeln!(
        out,
        "<p><strong>Coverage:</strong> {}</p>",
        if analysis.coverage.complete {
            "complete"
        } else {
            "incomplete"
        }
    );

    out.push_str("<h3>Sample</h3>\n<table>\n");
    header_row(out, &["Field", "Value"]);
    let sample = &analysis.sample;
    let rows = [
        ("File", escape(&sample.file_name)),
        ("Input path", escape(&sample.input_path)),
        ("Size (bytes)", sample.size_bytes.to_string()),
        ("Format", escape(&sample.format.id)),
        ("MIME", opt(sample.format.mime.as_deref())),
        ("Description", escape(&sample.format.description)),
        ("SHA-256", escape(&sample.hashes.sha256)),
        ("SHA-1", escape(&sample.hashes.sha1)),
        ("MD5", escape(&sample.hashes.md5)),
        ("Analysis ID", escape(&analysis.analysis_id)),
        ("Created at", escape(&analysis.created_at)),
        (
            "Tool",
            format!(
                "{} {}",
                escape(&analysis.tool.name),
                escape(&analysis.tool.version)
            ),
        ),
    ];
    for (field, value) in rows {
        row(out, &[field.to_string(), value]);
    }
    out.push_str("</tbody>\n</table>\n");

    out.push_str("<h3>Coverage</h3>\n");
    if analysis.coverage.limitations.is_empty() {
        out.push_str("<p>No limitations were recorded.</p>\n");
    } else {
        out.push_str("<ul>\n");
        for limitation in &analysis.coverage.limitations {
            let _ = writeln!(
                out,
                "<li><code>{}</code>: {}</li>",
                escape(&limitation.code),
                escape(&limitation.detail)
            );
        }
        out.push_str("</ul>\n");
    }
    if analysis.coverage.checks.is_empty() {
        out.push_str("<p>No checks were executed.</p>\n");
    } else {
        out.push_str("<table>\n");
        header_row(
            out,
            &[
                "Kind",
                "Name",
                "Status",
                "Version",
                "Duration (ms)",
                "Rules",
                "Findings",
                "Detail",
            ],
        );
        for check in &analysis.coverage.checks {
            row(
                out,
                &[
                    check.kind.as_str().to_string(),
                    escape(&check.name),
                    check.status.as_str().to_string(),
                    opt(check.version.as_deref()),
                    check.duration_ms.to_string(),
                    check
                        .rule_count
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    check.findings_count.to_string(),
                    opt(check.detail.as_deref()),
                ],
            );
        }
        out.push_str("</tbody>\n</table>\n");
    }

    out.push_str("<h3>Findings</h3>\n");
    if analysis.findings.is_empty() {
        out.push_str("<p>No findings.</p>\n");
    } else {
        for (index, finding) in analysis.findings.iter().enumerate() {
            push_finding(out, index + 1, finding);
        }
    }

    out.push_str("<h3>Indicators</h3>\n");
    if analysis.indicators.is_empty() {
        out.push_str("<p>No indicators.</p>\n");
    } else {
        out.push_str("<table>\n");
        header_row(out, &["Kind", "Value", "Offset"]);
        for indicator in &analysis.indicators {
            row(
                out,
                &[
                    escape(&indicator.kind),
                    format!("<code>{}</code>", escape(&indicator.value)),
                    indicator
                        .offset
                        .map(|offset| offset.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                ],
            );
        }
        out.push_str("</tbody>\n</table>\n");
    }

    if let Some(dynamic) = &analysis.dynamic {
        out.push_str("<h3>Dynamic analysis</h3>\n<p>Sandbox results are separate: they never change the static verdict.</p>\n<ul>\n");
        let items = [
            (
                "Backend",
                format!("{} ({})", dynamic.backend, dynamic.endpoint),
            ),
            ("Status", dynamic.status.clone()),
            ("Dynamic verdict", dynamic.verdict.as_str().to_string()),
            (
                "Task",
                dynamic
                    .task_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            (
                "Network",
                format!("{} (route {})", dynamic.network, dynamic.route),
            ),
            (
                "Malscore",
                dynamic
                    .malscore
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
        ];
        for (label, value) in items {
            let _ = writeln!(
                out,
                "<li><strong>{}:</strong> {}</li>",
                label,
                escape(&value)
            );
        }
        for limitation in &dynamic.limitations {
            let _ = writeln!(
                out,
                "<li><strong>{}:</strong> {}</li>",
                escape(&limitation.code),
                escape(&limitation.detail)
            );
        }
        out.push_str("</ul>\n");
        for (index, finding) in dynamic.findings.iter().enumerate() {
            push_finding(out, index + 1, finding);
        }
    }

    out.push_str("<h3>Reproducibility</h3>\n<ul>\n");
    let _ = writeln!(
        out,
        "<li><strong>Policy version:</strong> {}</li>",
        escape(&analysis.verdict.policy_version)
    );
    for check in &analysis.coverage.checks {
        if let Some(digest) = &check.ruleset_digest {
            let _ = writeln!(
                out,
                "<li><strong>Rule digest ({}):</strong> <code>{}</code> (rules: {})</li>",
                escape(&check.name),
                escape(digest),
                check.rule_count.unwrap_or(0)
            );
        }
    }
    out.push_str("</ul>\n</section>\n");
}

/// Renders one persisted analysis (`nethr report --format html`).
pub fn render_analysis_html(analysis: &Analysis) -> String {
    let mut body = String::new();
    push_analysis(&mut body, analysis, "h1");
    document(&format!("NETHR analysis {}", analysis.analysis_id), &body)
}

/// Renders a whole scan (`nethr scan --format html`).
pub fn render_scan_html(data: &ScanResultData) -> String {
    let mut body = String::from("<header><h1>NETHR scan</h1></header>\n");
    for item in &data.analyses {
        match item {
            ScanJsonItem::Analysis(analysis) => push_analysis(&mut body, analysis, "h2"),
            ScanJsonItem::Error { error } => {
                let _ = writeln!(
                    body,
                    "<section>\n<h2>Error</h2>\n<p><code>{}</code>: {}</p>\n</section>",
                    escape(&error.code),
                    escape(&error.message)
                );
            }
        }
    }
    let summary = &data.summary;
    body.push_str("<section>\n<h2>Scan summary</h2>\n<ul>\n");
    let _ = writeln!(body, "<li>Analyses: {}</li>", summary.count);
    let _ = writeln!(
        body,
        "<li>Verdict: {}</li>",
        summary.verdict.map(|v| v.as_str()).unwrap_or("none")
    );
    let _ = writeln!(
        body,
        "<li>Coverage complete: {}</li>",
        summary.coverage_complete
    );
    let _ = writeln!(body, "<li>Errors: {}</li>", summary.errors);
    let _ = writeln!(
        body,
        "</ul>\n<p>{}</p>\n</section>",
        escape(VERDICT_STATEMENT)
    );
    document("NETHR scan", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_covers_markup_quotes_and_controls() {
        assert_eq!(
            escape("<a href=\"x\" title='y'>&</a>"),
            "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;"
        );
        assert_eq!(escape("a\u{1b}[31mb\u{0}c\r"), "a [31mb c ");
        assert_eq!(escape("line1\nline2\tend"), "line1\nline2\tend");
    }

    #[test]
    fn javascript_scheme_is_neutralized_in_any_case() {
        assert_eq!(escape("JavaScript:alert(1)"), "JavaScript&#58;alert(1)");
        assert_eq!(
            escape("x javascript:a javascript:b"),
            "x javascript&#58;a javascript&#58;b"
        );
        assert_eq!(
            escape("https://example.invalid/"),
            "https://example.invalid/"
        );
    }

    #[test]
    fn non_ascii_text_survives_escaping() {
        assert_eq!(
            escape("café <ü> javascript:é"),
            "café &lt;ü&gt; javascript&#58;é"
        );
    }
}
