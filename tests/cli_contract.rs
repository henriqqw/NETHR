mod common;

use common::*;
use serde_json::Value;

const HELLO_SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
const HELLO_SHA1: &str = "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed";
const HELLO_MD5: &str = "5eb63bbbe01eeed093cb22bb8f5acdc3";

fn setup_sample() -> (tempfile::TempDir, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    (temp, sample)
}

#[test]
fn version_json_and_text_contract() {
    let temp = tempfile::tempdir().unwrap();
    let out = nethr(temp.path(), &["--format", "json", "--version"]);
    assert!(out.status.success());
    let json = parse_stdout(&out);
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["kind"], "version");
    assert_eq!(json["data"]["name"], "nethr");
    assert_eq!(json["data"]["version"], env!("CARGO_PKG_VERSION"));

    let out = nethr(temp.path(), &["--version"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("nethr"));
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn usage_errors_are_json_when_requested() {
    let temp = tempfile::tempdir().unwrap();
    let out = nethr(temp.path(), &["--format", "json", "scan"]);
    assert_eq!(out.status.code(), Some(2));
    let json = parse_stdout(&out);
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_USAGE");
    assert!(json.get("data").is_none());
    assert!(stderr(&out).is_empty());

    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-such-flag", "x"],
    );
    assert_eq!(out.status.code(), Some(2));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_USAGE");
}

#[test]
fn scan_json_envelope_hashes_and_unknown_without_detection_checks() {
    let (temp, sample) = setup_sample();
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["kind"], "scan_result");
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["tool"]["name"], "nethr");
    assert_eq!(analysis["sample"]["file_name"], "sample.txt");
    assert_eq!(analysis["sample"]["size_bytes"], 11);
    assert_eq!(analysis["sample"]["format"]["id"], "text");
    assert_eq!(analysis["sample"]["hashes"]["sha256"], HELLO_SHA256);
    assert_eq!(analysis["sample"]["hashes"]["sha1"], HELLO_SHA1);
    assert_eq!(analysis["sample"]["hashes"]["md5"], HELLO_MD5);
    assert_eq!(analysis["verdict"]["value"], "unknown");
    assert_eq!(analysis["verdict"]["policy_version"], "1");
    assert_eq!(
        analysis["verdict"]["statement"],
        "Absence of detection is not proof of safety."
    );
    assert_eq!(analysis["verdict"]["reasons"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(analysis["coverage"]["checks"][0]["kind"], "analyzer");
    assert_eq!(analysis["coverage"]["checks"][0]["name"], "strings");
    assert_eq!(analysis["coverage"]["checks"][0]["status"], "ok");
    assert_eq!(json["data"]["summary"]["count"], 1);
    assert_eq!(json["data"]["summary"]["verdict"], "unknown");
    assert_eq!(json["data"]["summary"]["coverage_complete"], true);
    assert_eq!(json["data"]["summary"]["errors"], 0);
    assert!(stderr(&out).is_empty());
}

#[test]
fn scan_text_output_contract() {
    let (temp, sample) = setup_sample();
    let out = nethr(temp.path(), &["scan", "--no-store", &path_str(&sample)]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("verdict: unknown"), "text: {text}");
    assert!(text.contains("coverage: complete"));
    assert!(text.contains("findings: 0"));
    assert!(text.contains(HELLO_SHA256));
    assert!(text.contains("summary: count=1 verdict=unknown coverage_complete=true errors=0"));
}

#[test]
fn missing_path_single_is_operational_error() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("does-not-exist.bin");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            &path_str(&missing),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_NOT_FOUND");
    assert!(json.get("data").is_none());

    let out = nethr(temp.path(), &["scan", "--no-store", &path_str(&missing)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(stderr(&out).contains("E_NOT_FOUND"));
}

#[test]
fn directory_without_recursive_is_not_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("samples");
    std::fs::create_dir(&dir).unwrap();
    write_text(&dir, "a.txt", "a");
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&dir)],
    );
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_NOT_A_FILE");
}

#[test]
fn unknown_engine_and_invalid_format_are_usage_errors() {
    let (temp, sample) = setup_sample();
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashlist",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_ENGINE_UNKNOWN");

    let out = nethr(
        temp.path(),
        &["scan", "--no-store", "--format", "html", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).starts_with("<!DOCTYPE html>"));

    let out = nethr(temp.path(), &["report", "--format", "html", "some-id"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("E_NOT_FOUND"));

    let out = nethr(
        temp.path(),
        &["--format", "html", "hash", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("E_USAGE"));
    assert!(stderr(&out).contains("HTML output is available only for scan and report"));
}

#[test]
fn fail_on_exit_codes() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "nethr-failon-marker");
    write_rule(
        temp.path(),
        "failon.yar",
        r#"rule failon_rule {
            meta:
                description = "fail-on test"
                nethr_severity = "high"
            strings:
                $a = "nethr-failon-marker"
            condition:
                $a
        }"#,
    );
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--fail-on",
            "suspicious",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(3), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "scan_result");
    assert_eq!(
        json["data"]["analyses"][0]["verdict"]["value"],
        "suspicious"
    );

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--fail-on",
            "malicious",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0));

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--fail-on",
            "bogus",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");
}

#[test]
fn no_store_and_history_report_round_trip() {
    let (temp, sample) = setup_sample();
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(!temp.path().join("nethr.db").exists());

    let out = nethr(temp.path(), &["--format", "json", "history"]);
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["total"], 0);
    assert_eq!(json["data"]["analyses"].as_array().unwrap().len(), 0);

    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let id = json["data"]["analyses"][0]["analysis_id"]
        .as_str()
        .unwrap()
        .to_string();

    let out = nethr(temp.path(), &["--format", "json", "history"]);
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["total"], 1);
    assert_eq!(json["data"]["analyses"][0]["id"], id);
    assert_eq!(json["data"]["analyses"][0]["sha256"], HELLO_SHA256);
    assert_eq!(json["data"]["analyses"][0]["verdict"], "unknown");
    assert_eq!(json["data"]["analyses"][0]["coverage_complete"], true);

    let out = nethr(temp.path(), &["--format", "json", "report", &id]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let report = parse_stdout(&out);
    assert_eq!(report["kind"], "analysis");
    assert_eq!(report["data"]["analysis_id"], id);
    assert_eq!(report["data"]["sample"]["hashes"]["sha256"], HELLO_SHA256);

    let out = nethr(temp.path(), &["report", &id]);
    assert_eq!(out.status.code(), Some(0));
    let markdown = stdout(&out);
    assert!(markdown.contains("nethr"), "markdown: {markdown}");
    assert!(markdown.contains("Absence of detection is not proof of safety."));
    assert!(markdown.contains(HELLO_SHA256));

    let out = nethr(temp.path(), &["--format", "json", "report", "no-such-id"]);
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_NOT_FOUND");
    assert_eq!(json["error"]["details"]["analysis_id"], "no-such-id");
}

#[test]
fn hash_command_json_and_algorithms() {
    let (temp, sample) = setup_sample();
    let out = nethr(
        temp.path(),
        &["--format", "json", "hash", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "hash_result");
    let item = &json["data"]["items"][0];
    assert_eq!(item["size_bytes"], 11);
    assert_eq!(item["hashes"]["sha256"], HELLO_SHA256);
    assert_eq!(item["hashes"].as_object().unwrap().len(), 1);
    assert!(item.get("error").is_none());

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "hash",
            "--algorithms",
            "md5,sha1",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let hashes = json["data"]["items"][0]["hashes"].as_object().unwrap();
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes["md5"], HELLO_MD5);
    assert_eq!(hashes["sha1"], HELLO_SHA1);

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "hash",
            "--algorithms",
            "crc32",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");
}

#[test]
fn output_file_overwrite_and_atomic_behavior() {
    let (temp, sample) = setup_sample();
    let output = temp.path().join("out.json");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "-o",
            &path_str(&output),
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    let first = std::fs::read_to_string(&output).unwrap();
    let parsed: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(parsed["kind"], "scan_result");

    let sample2 = write_text(temp.path(), "sample2.txt", "changed content");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "-o",
            &path_str(&output),
            &path_str(&sample2),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");
    assert_eq!(std::fs::read_to_string(&output).unwrap(), first);

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--force",
            "-o",
            &path_str(&output),
            &path_str(&sample2),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let second: Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    assert_ne!(
        second["data"]["analyses"][0]["sample"]["hashes"]["sha256"],
        HELLO_SHA256
    );
    let leftovers: Vec<_> = std::fs::read_dir(temp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".nethr-tmp-")
        })
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn batch_embeds_errors_and_ignore_globs() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("samples");
    write_text(&dir, "a.txt", "alpha");
    write_text(&dir, "b.log", "beta");
    write_text(&dir.join("nested"), "c.txt", "gamma");
    let missing = temp.path().join("missing.bin");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--recursive",
            "--ignore-glob",
            "*.log",
            &path_str(&dir),
            &path_str(&missing),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let items = json["data"]["analyses"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let names: Vec<&str> = items
        .iter()
        .filter_map(|item| item.pointer("/sample/file_name").and_then(Value::as_str))
        .collect();
    assert!(names.contains(&"a.txt"));
    assert!(names.contains(&"c.txt"));
    assert!(!names.contains(&"b.log"));
    assert!(
        items
            .iter()
            .any(|item| item["error"]["code"] == "E_NOT_FOUND")
    );
    assert_eq!(json["data"]["summary"]["count"], 2);
    assert_eq!(json["data"]["summary"]["errors"], 1);
}

#[test]
fn max_files_and_max_file_bytes_policy_exit_codes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("many");
    write_text(&dir, "a.txt", "aaa");
    write_text(&dir, "b.txt", "bbb");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--recursive",
            "--max-files",
            "1",
            &path_str(&dir),
        ],
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_POLICY_MAX_FILES");

    let big = write_text(temp.path(), "big.txt", &"x".repeat(100));
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--max-file-bytes",
            "10",
            &path_str(&big),
        ],
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(
        parse_stdout(&out)["error"]["code"],
        "E_POLICY_MAX_FILE_BYTES"
    );

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--max-files",
            "0",
            &path_str(&big),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");
}

#[test]
fn history_filters_pagination_and_validation() {
    let temp = tempfile::tempdir().unwrap();
    let one = write_text(temp.path(), "one.txt", "first");
    let two = write_text(temp.path(), "two.txt", "second");
    for sample in [&one, &two] {
        let out = nethr(
            temp.path(),
            &["--format", "json", "scan", &path_str(sample)],
        );
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    }
    let out = nethr(
        temp.path(),
        &["--format", "json", "history", "--limit", "1"],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["total"], 2);
    assert_eq!(json["data"]["limit"], 1);
    assert_eq!(json["data"]["analyses"].as_array().unwrap().len(), 1);
    assert_eq!(json["data"]["analyses"][0]["file_name"], "two.txt");

    let out = nethr(
        temp.path(),
        &["--format", "json", "history", "--offset", "1"],
    );
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["analyses"].as_array().unwrap().len(), 1);
    assert_eq!(json["data"]["analyses"][0]["file_name"], "one.txt");

    let out = nethr(
        temp.path(),
        &["--format", "json", "history", "--verdict", "malicious"],
    );
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["total"], 0);

    let out = nethr(
        temp.path(),
        &["--format", "json", "history", "--limit", "201"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");

    let out = nethr(
        temp.path(),
        &["--format", "json", "history", "--verdict", "bad"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_USAGE");
}

#[test]
fn engines_status_contract_has_all_canonical_engines() {
    let temp = tempfile::tempdir().unwrap();
    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "engines_status");
    let engines = json["data"]["engines"].as_array().unwrap();
    let names: Vec<&str> = engines
        .iter()
        .map(|engine| engine["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["yara-x", "clamav", "hashdb", "virustotal"]);
    for engine in engines {
        assert!(engine["status"].is_string());
        assert!(engine["configuration"].is_object());
    }
    assert_eq!(engines[0]["status"], "degraded");
    assert_eq!(engines[1]["status"], "unavailable");
    assert_eq!(engines[2]["status"], "unavailable");
    assert_eq!(engines[3]["status"], "unavailable");
}

#[test]
fn determinism_of_analysis_content() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "det.txt", "deterministic content");
    write_rule(
        temp.path(),
        "det.yar",
        r#"rule det_rule {
            meta:
                description = "deterministic"
                nethr_severity = "medium"
            strings:
                $a = "deterministic"
            condition:
                $a
        }"#,
    );
    let first = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));
    let second = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(second.status.code(), Some(0), "stderr: {}", stderr(&second));
    let mut a = parse_stdout(&first);
    let mut b = parse_stdout(&second);
    assert_ne!(
        a["data"]["analyses"][0]["analysis_id"],
        b["data"]["analyses"][0]["analysis_id"]
    );
    normalize_deterministic(&mut a);
    normalize_deterministic(&mut b);
    assert_eq!(a, b);
}

#[test]
fn format_inference_and_malformed_pe_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let mut pe = vec![0u8; 512];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xffffu16.to_le_bytes());
    let path = write_bytes(temp.path(), "broken.exe", &pe);
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&path)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["sample"]["format"]["id"], "pe");
    assert!(
        analysis["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["finding_key"] == "pe:malformed_header")
    );
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["code"] == "FORMAT_MALFORMED")
    );
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
}

#[test]
fn config_error_is_reported_and_unknown_keys_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello");
    write_config(temp.path(), "unknown_key = 1\n");
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_CONFIG");

    let explicit = write_text(temp.path(), "bad.toml", "not = [valid");
    let out = nethr(
        temp.path(),
        &[
            "--config",
            &path_str(&explicit),
            "--format",
            "json",
            "scan",
            "--no-store",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_CONFIG");
}

#[test]
fn report_markdown_escapes_untrusted_names_and_content() {
    let temp = tempfile::tempdir().unwrap();
    let name = "evil`#&.txt";
    let sample = write_text(temp.path(), name, "```\n\x1b[31mred");
    write_rule(
        temp.path(),
        "md.yar",
        r#"rule markdown_rule {
            meta:
                description = "<script>alert(1)</script> | `x`\x1b[31m"
            strings:
                $a = "```"
            condition:
                $a
        }"#,
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let id = json["data"]["analyses"][0]["analysis_id"]
        .as_str()
        .unwrap()
        .to_string();
    let out = nethr(temp.path(), &["report", &id]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let markdown = stdout(&out);
    assert!(!markdown.contains("evil`#&"));
    assert!(!markdown.contains("<script>"));
    assert!(!markdown.contains('\u{1b}'));
    // Evidence code block must use a fence longer than any backtick run.
    assert!(markdown.contains("````text"), "markdown: {markdown}");
    let table_line = markdown
        .lines()
        .find(|line| line.contains("evil"))
        .unwrap_or("");
    assert!(
        table_line.contains("evil\\`\\#\\&"),
        "table line not escaped: {table_line}"
    );
    assert!(markdown.contains("\\<script\\>alert(1)\\</script\\>"));
    assert!(markdown.contains("\\`x\\`"));
}

#[test]
fn sql_special_characters_in_paths_are_stored_safely() {
    let temp = tempfile::tempdir().unwrap();
    let name = "a'b--;drop table #1.txt";
    let sample = write_text(temp.path(), name, "sql quoting test");
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let id = json["data"]["analyses"][0]["analysis_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(json["data"]["analyses"][0]["sample"]["file_name"], name);

    let out = nethr(temp.path(), &["--format", "json", "report", &id]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(parse_stdout(&out)["data"]["sample"]["file_name"], name);

    let out = nethr(temp.path(), &["--format", "json", "history"]);
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["total"], 1);
    assert_eq!(json["data"]["analyses"][0]["file_name"], name);
}

#[test]
fn text_errors_go_to_stderr_not_stdout() {
    let temp = tempfile::tempdir().unwrap();
    let out = nethr(temp.path(), &["engines", "status"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).is_empty());
    assert!(stderr(&out).is_empty());

    let out = nethr(temp.path(), &["report", "missing-id"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(stderr(&out).contains("nethr: error[E_NOT_FOUND]"));
}

fn assert_json_error(out: &std::process::Output, code: &str) {
    assert_eq!(parse_stdout(out)["error"]["code"], code);
}

#[test]
fn hash_batch_and_errors() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("files");
    write_text(&dir, "one.txt", "one");
    write_text(&dir, "two.txt", "two");
    let missing = temp.path().join("missing.txt");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "hash",
            "--recursive",
            &path_str(&dir),
            &path_str(&missing),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let items = json["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items
            .iter()
            .filter(|item| item.get("error").is_none())
            .count(),
        2
    );
    assert_eq!(
        items
            .iter()
            .filter(|item| item.get("error").is_some())
            .count(),
        1
    );
    assert!(
        items
            .iter()
            .any(|item| item["error"]["code"] == "E_NOT_FOUND")
    );

    let out = nethr(temp.path(), &["--format", "json", "hash", &path_str(&dir)]);
    assert_eq!(out.status.code(), Some(1));
    assert_json_error(&out, "E_NOT_A_FILE");

    let out = nethr(
        temp.path(),
        &["--format", "json", "hash", &path_str(&missing)],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_json_error(&out, "E_NOT_FOUND");
}
