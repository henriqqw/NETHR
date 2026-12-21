mod common;

use common::*;

fn has_limitation(analysis: &serde_json::Value, code: &str) -> bool {
    analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|limitation| limitation["code"] == code)
}

#[test]
fn windows_ads_and_device_paths_are_rejected_with_policy_error() {
    if !cfg!(windows) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let ads = format!("{}:hidden", path_str(&sample));
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &ads],
    );
    assert_eq!(out.status.code(), Some(4), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_POLICY_PATH");

    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", r"\\.\NUL"],
    );
    assert_eq!(out.status.code(), Some(4), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_POLICY_PATH");

    // In a batch the policy error is embedded, not fatal to other files.
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            &path_str(&sample),
            &ads,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["summary"]["count"], 1);
    assert_eq!(json["data"]["summary"]["errors"], 1);
    assert!(
        json["data"]["analyses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["error"]["code"] == "E_POLICY_PATH")
    );
}

#[test]
fn walk_depth_limit_is_recorded_and_marks_coverage_incomplete() {
    let temp = tempfile::tempdir().unwrap();
    write_config(temp.path(), "[limits]\nmax_walk_depth = 2\n");
    let root = temp.path().join("tree");
    write_text(&root, "a.txt", "root file");
    write_text(&root.join("sub"), "b.txt", "depth one");
    write_text(&root.join("sub").join("deep"), "c.txt", "depth two");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--recursive",
            &path_str(&root),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analyses = json["data"]["analyses"].as_array().unwrap();
    assert_eq!(analyses.len(), 2);
    for analysis in analyses {
        assert_eq!(analysis["verdict"]["value"], "inconclusive");
        assert_eq!(analysis["coverage"]["complete"], false);
        assert!(has_limitation(analysis, "WALK_DEPTH_LIMIT"));
    }
    assert_eq!(json["data"]["summary"]["count"], 2);
    assert_eq!(json["data"]["summary"]["coverage_complete"], false);
}

#[test]
fn analysis_byte_truncation_limits_analyzers_but_not_yara() {
    let temp = tempfile::tempdir().unwrap();
    write_config(temp.path(), "[limits]\nmax_analysis_bytes = 8\n");
    let sample = write_text(
        temp.path(),
        "sample.txt",
        &format!("{}tail-marker", "A".repeat(64)),
    );
    write_rule(
        temp.path(),
        "tail.yar",
        r#"rule tail_rule {
            meta:
                description = "tail"
                nethr_severity = "high"
            strings:
                $a = "tail-marker"
            condition:
                $a
        }"#,
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert!(has_limitation(analysis, "ANALYSIS_BYTES_TRUNCATED"));
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(analysis["verdict"]["value"], "suspicious");
    assert_eq!(analysis["findings"][0]["finding_key"], "yara:tail_rule");
    for string in analysis["metadata"]["strings"].as_array().unwrap() {
        let value = string["value"].as_str().unwrap();
        assert!(value.len() <= 8, "string not limited: {value}");
    }
}

#[test]
fn strings_indicator_and_findings_limits_record_limitations() {
    let temp = tempfile::tempdir().unwrap();

    // Strings count and per-string byte limits.
    write_config(
        temp.path(),
        "[strings]\nmax_count = 2\nmax_bytes_each = 4\nmin_length = 4\n",
    );
    let sample = write_text(
        temp.path(),
        "strings.txt",
        "alpha\nbravo\ncharlie\ndelta\nhttp://a.invalid/x\nhttp://b.invalid/y\n",
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert!(has_limitation(analysis, "STRINGS_TRUNCATED"));
    let strings = analysis["metadata"]["strings"].as_array().unwrap();
    assert!(strings.len() <= 2);
    for string in strings {
        assert!(string["value"].as_str().unwrap().len() <= 4);
    }

    // Indicator count limit.
    write_config(temp.path(), "[limits]\nmax_indicators = 1\n");
    let sample = write_text(
        temp.path(),
        "indicators.txt",
        "http://a.invalid/x and http://b.invalid/y",
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert!(has_limitation(analysis, "INDICATORS_TRUNCATED"));
    assert_eq!(analysis["indicators"].as_array().unwrap().len(), 1);

    // Findings count limit.
    write_config(temp.path(), "[limits]\nmax_findings_per_analysis = 1\n");
    let sample = write_text(temp.path(), "findings.txt", "nethr-findings-marker");
    for (name, rule, severity) in [
        ("r1.yar", "rule r1", "high"),
        ("r2.yar", "rule r2", "critical"),
        ("r3.yar", "rule r3", "medium"),
    ] {
        write_rule(
            temp.path(),
            name,
            &format!(
                r#"{rule} {{
                    meta:
                        nethr_severity = "{severity}"
                    strings:
                        $a = "nethr-findings-marker"
                    condition:
                        $a
                }}"#
            ),
        );
    }
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert!(has_limitation(analysis, "FINDINGS_TRUNCATED"));
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 1);
    assert_eq!(analysis["findings"][0]["finding_key"], "yara:r2");
    assert_eq!(analysis["verdict"]["value"], "malicious");
    assert_eq!(analysis["coverage"]["complete"], false);
}

#[test]
fn batch_file_policy_error_is_embedded() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("batch");
    write_text(&dir, "small.txt", "ok");
    write_text(&dir, "big.txt", &"x".repeat(100));
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--recursive",
            "--max-file-bytes",
            "10",
            &path_str(&dir),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["summary"]["count"], 1);
    assert_eq!(json["data"]["summary"]["errors"], 1);
    let error = json["data"]["analyses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item.get("error").is_some())
        .unwrap();
    assert_eq!(error["error"]["code"], "E_POLICY_MAX_FILE_BYTES");
}

#[test]
fn report_id_is_not_interpolated_into_sql() {
    let temp = tempfile::tempdir().unwrap();
    let out = nethr(temp.path(), &["--format", "json", "report", "' OR 1=1 --"]);
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_NOT_FOUND");
    assert_eq!(json["error"]["details"]["analysis_id"], "' OR 1=1 --");
}

#[test]
fn corrupt_database_is_storage_error() {
    let temp = tempfile::tempdir().unwrap();
    write_bytes(temp.path(), "nethr.db", b"this is not a sqlite database");
    let out = nethr(temp.path(), &["--format", "json", "history"]);
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_STORAGE");
}

#[test]
fn symlinks_are_skipped_during_recursive_walk() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("walk");
    let target = write_text(&dir, "target.txt", "target");
    let link = dir.join("link.txt");
    let linked = {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&target, &link).is_ok()
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&target, &link).is_ok()
        }
    };
    if !linked {
        // Creating symlinks may require privileges on Windows.
        return;
    }
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--recursive",
            &path_str(&dir),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analyses = json["data"]["analyses"].as_array().unwrap();
    assert_eq!(analyses.len(), 1);
    assert_eq!(analyses[0]["sample"]["file_name"], "target.txt");
}

#[test]
fn explicit_symlink_to_file_is_analyzed_as_regular_input() {
    let temp = tempfile::tempdir().unwrap();
    let target = write_text(temp.path(), "target.txt", "target content");
    let link = temp.path().join("link.txt");
    let linked = {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&target, &link).is_ok()
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&target, &link).is_ok()
        }
    };
    if !linked {
        return;
    }
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&link)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["data"]["analyses"][0]["sample"]["size_bytes"], 14);
}
