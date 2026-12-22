//! JSON envelopes and human/Markdown/HTML renderers.

pub mod html;

use serde::Serialize;
use serde_json::{Value, json};

use crate::domain::{
    Analysis, EngineStatusEntry, HashData, HistoryData, ScanJsonItem, ScanResultData,
    VERDICT_STATEMENT,
};
use crate::error::{self, NethrError, Result};
use crate::security::sanitize_inline;

fn internal_serialize(err: serde_json::Error) -> NethrError {
    NethrError::internal(format!("serialization failed: {err}"))
}

pub fn envelope_json<T: Serialize>(kind: &str, data: &T) -> Result<String> {
    let data = serde_json::to_value(data).map_err(internal_serialize)?;
    let doc = json!({
        "schema_version": error::SCHEMA_VERSION,
        "kind": kind,
        "data": data,
    });
    let mut text = serde_json::to_string_pretty(&doc).map_err(internal_serialize)?;
    text.push('\n');
    Ok(text)
}

// ---------- Terminal sanitization ----------

fn clean(value: &str) -> String {
    sanitize_inline(value)
}

// ---------- Text renderers ----------

fn push_analysis_text(out: &mut String, analysis: &Analysis) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "analysis_id: {}", clean(&analysis.analysis_id));
    let _ = writeln!(out, "created_at: {}", clean(&analysis.created_at));
    let _ = writeln!(
        out,
        "file: {} ({} bytes)",
        clean(&analysis.sample.file_name),
        analysis.sample.size_bytes
    );
    let mime = analysis
        .sample
        .format
        .mime
        .as_deref()
        .map(clean)
        .unwrap_or_else(|| "-".to_string());
    let _ = writeln!(
        out,
        "format: {} ({}) - {}",
        clean(&analysis.sample.format.id),
        mime,
        clean(&analysis.sample.format.description)
    );
    let _ = writeln!(out, "sha256: {}", analysis.sample.hashes.sha256);
    let _ = writeln!(
        out,
        "verdict: {} (policy {})",
        analysis.verdict.value.as_str(),
        clean(&analysis.verdict.policy_version)
    );
    let _ = writeln!(
        out,
        "coverage: {}",
        if analysis.coverage.complete {
            "complete"
        } else {
            "incomplete"
        }
    );
    let _ = writeln!(out, "findings: {}", analysis.findings.len());
    if !analysis.findings.is_empty() {
        let _ = writeln!(out, "finding list:");
        for finding in &analysis.findings {
            let _ = writeln!(
                out,
                "  - {}/{} {} [{}:{}] {}",
                finding.severity.as_str(),
                finding.confidence.as_str(),
                clean(&finding.finding_key),
                clean(finding.source.kind.as_str()),
                clean(&finding.source.name),
                clean(&finding.title)
            );
        }
    }
    if !analysis.coverage.limitations.is_empty() {
        let _ = writeln!(out, "limitations:");
        for limitation in &analysis.coverage.limitations {
            let _ = writeln!(
                out,
                "  - {}: {}",
                clean(&limitation.code),
                clean(&limitation.detail)
            );
        }
    }
    if let Some(dynamic) = &analysis.dynamic {
        let _ = writeln!(
            out,
            "dynamic ({}, separate from the static verdict): status={} verdict={} task_id={} network={} route={} malscore={}",
            clean(&dynamic.backend),
            clean(&dynamic.status),
            dynamic.verdict.as_str(),
            dynamic
                .task_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "none".to_string()),
            clean(&dynamic.network),
            clean(&dynamic.route),
            dynamic
                .malscore
                .map(|m| m.to_string())
                .unwrap_or_else(|| "none".to_string()),
        );
        for finding in &dynamic.findings {
            let _ = writeln!(
                out,
                "  - {}/{} {} {}",
                finding.severity.as_str(),
                finding.confidence.as_str(),
                clean(&finding.finding_key),
                clean(&finding.title)
            );
        }
        for limitation in &dynamic.limitations {
            let _ = writeln!(
                out,
                "  ! {}: {}",
                clean(&limitation.code),
                clean(&limitation.detail)
            );
        }
    }
}

pub fn render_analysis_text(analysis: &Analysis) -> String {
    let mut out = String::new();
    push_analysis_text(&mut out, analysis);
    out.push_str(&format!("statement: {}\n", VERDICT_STATEMENT));
    out
}

pub fn render_scan_text(data: &ScanResultData) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (index, item) in data.analyses.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        match item {
            ScanJsonItem::Analysis(analysis) => push_analysis_text(&mut out, analysis),
            ScanJsonItem::Error { error } => {
                let _ = writeln!(
                    out,
                    "error: {}: {}",
                    clean(&error.code),
                    clean(&error.message)
                );
            }
        }
    }
    if !data.analyses.is_empty() {
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "summary: count={} verdict={} coverage_complete={} errors={}",
        data.summary.count,
        data.summary.verdict.map(|v| v.as_str()).unwrap_or("none"),
        data.summary.coverage_complete,
        data.summary.errors
    );
    out
}

pub fn render_hash_text(data: &HashData) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if data.items.is_empty() {
        out.push_str("no files hashed\n");
        return out;
    }
    for item in &data.items {
        let _ = writeln!(
            out,
            "{} ({})",
            clean(&item.file_name),
            clean(&item.input_path)
        );
        if let Some(error) = &item.error {
            let _ = writeln!(
                out,
                "  error: {}: {}",
                clean(&error.code),
                clean(&error.message)
            );
        } else {
            if let Some(size) = item.size_bytes {
                let _ = writeln!(out, "  size_bytes: {size}");
            }
            for (algorithm, value) in &item.hashes {
                let _ = writeln!(out, "  {}: {}", clean(algorithm), clean(value));
            }
        }
    }
    out
}

pub fn render_history_text(data: &HistoryData) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if data.analyses.is_empty() {
        out.push_str("no analyses\n");
    } else {
        for item in &data.analyses {
            let _ = writeln!(
                out,
                "{} {} {} coverage={} {} {}",
                clean(&item.created_at),
                clean(&item.id),
                item.verdict.as_str(),
                if item.coverage_complete {
                    "complete"
                } else {
                    "incomplete"
                },
                clean(&item.sha256),
                clean(&item.file_name)
            );
        }
    }
    let _ = writeln!(
        out,
        "total: {} limit: {} offset: {}",
        data.total, data.limit, data.offset
    );
    out
}

fn push_engine_text(out: &mut String, engine: &EngineStatusEntry) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "{}", clean(&engine.name));
    let _ = writeln!(out, "  status: {}", engine.status.as_str());
    if let Some(version) = &engine.version {
        let _ = writeln!(out, "  version: {}", clean(version));
    }
    if let Some(detail) = &engine.detail {
        let _ = writeln!(out, "  detail: {}", clean(detail));
    }
    if let Some(digest) = &engine.ruleset_digest {
        let _ = writeln!(out, "  ruleset_digest: {}", clean(digest));
    }
    if let Some(count) = engine.rule_count {
        let _ = writeln!(out, "  rule_count: {count}");
    }
    let _ = writeln!(
        out,
        "  configuration: {}",
        clean(&engine.configuration.to_string())
    );
}

pub fn render_engines_text(engines: &[EngineStatusEntry]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (index, engine) in engines.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        push_engine_text(&mut out, engine);
    }
    let _ = writeln!(out, "engines: {}", engines.len());
    out
}

// ---------- JSON renderers ----------

pub fn render_scan_json(data: &ScanResultData) -> Result<String> {
    envelope_json("scan_result", data)
}
pub fn render_history_json(data: &HistoryData) -> Result<String> {
    envelope_json("analysis_list", data)
}
pub fn render_hash_json(data: &HashData) -> Result<String> {
    envelope_json("hash_result", data)
}
pub fn render_engines_json(engines: &[EngineStatusEntry]) -> Result<String> {
    let data = json!({ "engines": engines });
    envelope_json("engines_status", &data)
}
pub fn render_analysis_json(analysis: &Analysis) -> Result<String> {
    envelope_json("analysis", analysis)
}

// ---------- Markdown renderer ----------

fn markdown_inline(value: &str) -> String {
    let cleaned = sanitize_inline(value);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '&' | '|' | '#' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn markdown_multiline(value: &str) -> String {
    // Preserve line breaks and tabs; every other control character becomes a space.
    value
        .chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                c
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn longest_backtick_run(value: &str) -> usize {
    let mut max = 0usize;
    let mut current = 0usize;
    for ch in value.chars() {
        if ch == '`' {
            current += 1;
            if current > max {
                max = current;
            }
        } else {
            current = 0;
        }
    }
    max
}

fn code_block(content: &str) -> String {
    let fence_len = (longest_backtick_run(content) + 1).max(3);
    let fence = "`".repeat(fence_len);
    format!("{fence}text\n{content}\n{fence}\n")
}

fn push_finding_markdown(out: &mut String, index: usize, finding: &crate::domain::Finding) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "### {index}. [{} / {}] {}",
        finding.severity.as_str(),
        finding.confidence.as_str(),
        markdown_inline(&finding.title)
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "- **Finding key:** {}",
        markdown_inline(&finding.finding_key)
    );
    let _ = writeln!(out, "- **Category:** {}", finding.category.as_str());
    let mut source = format!("{}:{}", finding.source.kind.as_str(), finding.source.name);
    if let Some(version) = &finding.source.version {
        source.push_str(&format!(" (version {})", markdown_inline(version)));
    }
    if let Some(rule) = &finding.source.rule {
        source.push_str(&format!(", rule {}", markdown_inline(rule)));
    }
    if let Some(namespace) = &finding.source.rule_namespace {
        source.push_str(&format!(", namespace {}", markdown_inline(namespace)));
    }
    let _ = writeln!(out, "- **Source:** {}", source);
    if !finding.tags.is_empty() {
        let tags: Vec<String> = finding.tags.iter().map(|t| markdown_inline(t)).collect();
        let _ = writeln!(out, "- **Tags:** {}", tags.join(", "));
    }
    out.push('\n');
    for line in finding.description.lines() {
        let _ = writeln!(out, "> {}", markdown_inline(line));
    }
    if finding.description.is_empty() {
        out.push_str("> \n");
    }
    out.push('\n');
    if !finding.evidence.is_empty() {
        out.push_str("**Evidence:**\n\n");
        let mut block = String::new();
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
            let value = markdown_multiline(&evidence.value);
            block.push_str(&format!(
                "[{}] {}: {}{}{}\n",
                evidence.kind, evidence.label, value, offset, truncated
            ));
        }
        out.push_str(&code_block(&block));
        out.push('\n');
    }
}

/// Renders the stored analysis model as Markdown with all sample data escaped.
pub fn render_analysis_markdown(analysis: &Analysis) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# NETHR analysis {}\n",
        markdown_inline(&analysis.analysis_id)
    );
    let _ = writeln!(out, "**Verdict:** {}\n", analysis.verdict.value.as_str());
    let _ = writeln!(out, "> {}\n", VERDICT_STATEMENT);
    let _ = writeln!(
        out,
        "**Coverage:** {}\n",
        if analysis.coverage.complete {
            "complete"
        } else {
            "incomplete"
        }
    );

    out.push_str("## Sample\n\n");
    out.push_str("| Field | Value |\n|---|---|\n");
    let sample_rows: Vec<(&str, String)> = vec![
        ("File", markdown_inline(&analysis.sample.file_name)),
        ("Input path", markdown_inline(&analysis.sample.input_path)),
        ("Size (bytes)", analysis.sample.size_bytes.to_string()),
        ("Format", markdown_inline(&analysis.sample.format.id)),
        (
            "MIME",
            markdown_inline(analysis.sample.format.mime.as_deref().unwrap_or("-")),
        ),
        (
            "Description",
            markdown_inline(&analysis.sample.format.description),
        ),
        ("SHA-256", analysis.sample.hashes.sha256.clone()),
        ("SHA-1", analysis.sample.hashes.sha1.clone()),
        ("MD5", analysis.sample.hashes.md5.clone()),
        ("Analysis ID", markdown_inline(&analysis.analysis_id)),
        ("Created at", markdown_inline(&analysis.created_at)),
        (
            "Tool",
            format!(
                "{} {}",
                markdown_inline(&analysis.tool.name),
                markdown_inline(&analysis.tool.version)
            ),
        ),
    ];
    for (field, value) in sample_rows {
        let _ = writeln!(out, "| {field} | {value} |");
    }
    out.push('\n');

    out.push_str("## Coverage\n\n");
    if analysis.coverage.limitations.is_empty() {
        out.push_str("No limitations were recorded.\n\n");
    } else {
        out.push_str("### Limitations\n\n");
        for limitation in &analysis.coverage.limitations {
            let _ = writeln!(
                out,
                "- `{}`: {}",
                limitation.code.replace('`', ""),
                markdown_inline(&limitation.detail)
            );
        }
        out.push('\n');
    }
    out.push_str("### Checks executed\n\n");
    if analysis.coverage.checks.is_empty() {
        out.push_str("No checks were executed.\n\n");
    } else {
        out.push_str("| Kind | Name | Status | Version | Duration (ms) | Rules | Findings | Detail |\n|---|---|---|---|---|---|---|---|\n");
        for check in &analysis.coverage.checks {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                check.kind.as_str(),
                markdown_inline(&check.name),
                check.status.as_str(),
                check
                    .version
                    .as_deref()
                    .map(markdown_inline)
                    .unwrap_or_else(|| "-".to_string()),
                check.duration_ms,
                check
                    .rule_count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                check.findings_count,
                check
                    .detail
                    .as_deref()
                    .map(markdown_inline)
                    .unwrap_or_else(|| "-".to_string())
            );
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if analysis.findings.is_empty() {
        out.push_str("No findings.\n\n");
    } else {
        for (index, finding) in analysis.findings.iter().enumerate() {
            push_finding_markdown(&mut out, index + 1, finding);
        }
    }

    if let Some(dynamic) = &analysis.dynamic {
        out.push_str("## Dynamic analysis\n\n");
        out.push_str(
            "> Sandbox results are separate: they never change the static verdict above.\n\n",
        );
        let _ = writeln!(
            out,
            "- **Backend:** {} ({})\n- **Status:** {}\n- **Dynamic verdict:** {}\n- **Task:** {}\n- **Network:** {} (route {})\n- **Malscore:** {}\n",
            markdown_inline(&dynamic.backend),
            markdown_inline(&dynamic.endpoint),
            markdown_inline(&dynamic.status),
            dynamic.verdict.as_str(),
            dynamic
                .task_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_string()),
            markdown_inline(&dynamic.network),
            markdown_inline(&dynamic.route),
            dynamic
                .malscore
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".to_string()),
        );
        for limitation in &dynamic.limitations {
            let _ = writeln!(
                out,
                "- `{}`: {}",
                markdown_inline(&limitation.code),
                markdown_inline(&limitation.detail)
            );
        }
        if !dynamic.limitations.is_empty() {
            out.push('\n');
        }
        for (index, finding) in dynamic.findings.iter().enumerate() {
            push_finding_markdown(&mut out, index + 1, finding);
        }
    }

    out.push_str("## Indicators\n\n");
    if analysis.indicators.is_empty() {
        out.push_str("No indicators.\n\n");
    } else {
        out.push_str("| Kind | Value | Offset |\n|---|---|---|\n");
        for indicator in &analysis.indicators {
            let offset = indicator
                .offset
                .map(|offsets| offsets.to_string())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                markdown_inline(&indicator.kind),
                markdown_inline(&indicator.value),
                offset
            );
        }
        out.push('\n');
    }

    out.push_str("## Reproducibility\n\n");
    let _ = writeln!(
        out,
        "- **Policy version:** {}",
        analysis.verdict.policy_version
    );
    let _ = writeln!(
        out,
        "- **Tool:** {} {}",
        markdown_inline(&analysis.tool.name),
        markdown_inline(&analysis.tool.version)
    );
    for check in &analysis.coverage.checks {
        if let Some(digest) = &check.ruleset_digest {
            let _ = writeln!(
                out,
                "- **Rule digest ({}):** {} (rules: {})",
                markdown_inline(&check.name),
                markdown_inline(digest),
                check.rule_count.unwrap_or(0)
            );
        }
    }
    out
}

pub fn render_quarantine_entry_text(entry: &crate::quarantine::QuarantineEntry) -> String {
    let mut out = format!(
        "sha256: {}\nsize: {}\nadded_at: {}\nnote: {}\nlast_analysis_id: {}\norigins:\n",
        entry.sha256,
        entry.size,
        entry.added_at,
        entry
            .note
            .as_deref()
            .map(clean)
            .unwrap_or_else(|| "none".to_string()),
        entry.last_analysis_id.as_deref().unwrap_or("none"),
    );
    for origin in &entry.origins {
        out.push_str(&format!(
            "  - {} ({}{})\n",
            clean(&origin.path),
            origin.added_at,
            if origin.moved { ", moved" } else { "" }
        ));
    }
    out
}

pub fn render_quarantine_add_text(data: &crate::quarantine::AddOutcome) -> String {
    let mut out = render_quarantine_entry_text(&data.entry);
    out.push_str(&format!(
        "already_present: {}\noriginal_removed: {}\n",
        data.already_present, data.original_removed
    ));
    for warning in &data.warnings {
        out.push_str(&format!("warning: {}\n", clean(warning)));
    }
    out
}

pub fn render_quarantine_list_text(data: &crate::quarantine::ListOutcome) -> String {
    if data.items.is_empty() {
        return "quarantine is empty\n".to_string();
    }
    let mut out = String::new();
    for entry in &data.items {
        let origin = entry
            .origins
            .last()
            .map(|o| clean(&o.path))
            .unwrap_or_default();
        out.push_str(&format!(
            "{}  {:>12}  {}  {}\n",
            entry.sha256, entry.size, entry.added_at, origin
        ));
    }
    out
}

pub fn render_rules_update_json(data: &crate::rules::RulesUpdateData) -> Result<String> {
    envelope_json("rules_update", data)
}

pub fn render_rules_update_text(data: &crate::rules::RulesUpdateData) -> String {
    format!(
        "digest: {}\nrule_count: {}\nfiles: {}\nignored_files: {}\nsource: {}\ninstalled_at: {}\nprevious_digest: {}\nalready_installed: {}\n",
        data.digest,
        data.rule_count,
        data.files,
        data.ignored_files,
        clean(&data.source),
        data.installed_at,
        data.previous_digest.as_deref().unwrap_or("none"),
        data.already_installed
    )
}

/// `--version` document data.
pub fn version_data(commit: Option<&str>) -> Value {
    json!({
        "name": crate::domain::TOOL_NAME,
        "version": crate::domain::TOOL_VERSION,
        "schema_version": error::SCHEMA_VERSION,
        "commit": commit,
    })
}

pub fn render_version_json(commit: Option<&str>) -> Result<String> {
    let data = version_data(commit);
    envelope_json("version", &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_fence_is_longer_than_any_backtick_run() {
        let block = code_block("```js\nx\n```");
        assert!(block.starts_with("````text\n"));
        assert!(block.ends_with("\n````\n"));
    }

    #[test]
    fn markdown_inline_escapes_structure_characters() {
        let escaped = markdown_inline("a|b<c>&d\n\x1b[31m");
        assert!(escaped.contains("\\|"));
        assert!(escaped.contains("\\<"));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.chars().any(char::is_control));
    }
}
