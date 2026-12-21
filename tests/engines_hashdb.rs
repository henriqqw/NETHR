mod common;

use common::*;

const HELLO_SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

fn toml_path(path: &std::path::Path) -> String {
    format!("'{}'", path_str(path).replace('\\', "/"))
}

fn hashdb_config(_home: &std::path::Path, enabled: bool, paths: &[String]) -> String {
    format!(
        "[engines.hashdb]\nenabled = {enabled}\npaths = [{}]\n",
        paths.join(", ")
    )
}

#[test]
fn hashdb_match_in_auto_and_explicit_selection() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let list = write_text(
        temp.path(),
        "hashes.txt",
        &format!("# comment\n{}\n", HELLO_SHA256.to_uppercase()),
    );
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&list)]),
    );

    let sample_s = path_str(&sample);
    for args in [
        vec!["--format", "json", "scan", "--no-store", &sample_s],
        vec![
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashdb",
            &sample_s,
        ],
    ] {
        let out = nethr(temp.path(), &args);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let json = parse_stdout(&out);
        let analysis = &json["data"]["analyses"][0];
        assert_eq!(analysis["verdict"]["value"], "malicious");
        let finding = &analysis["findings"][0];
        assert_eq!(
            finding["finding_key"],
            format!("hashdb:sha256:{HELLO_SHA256}")
        );
        assert_eq!(finding["severity"], "critical");
        assert_eq!(finding["confidence"], "high");
        assert_eq!(finding["category"], "signature");
        assert_eq!(finding["title"], "SHA-256 matched local hash database");
        assert_eq!(finding["source"]["type"], "hashdb");
        assert_eq!(finding["source"]["name"], "hashdb");
        assert_eq!(finding["source"]["version"], serde_json::Value::Null);
        assert_eq!(finding["source"]["rule"], serde_json::Value::Null);
        assert_eq!(finding["evidence"][0]["kind"], "hash");
        assert_eq!(finding["evidence"][0]["label"], "sha256");
        assert_eq!(finding["evidence"][0]["value"], HELLO_SHA256);
        assert_eq!(analysis["coverage"]["complete"], true);
        let check = analysis["coverage"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "hashdb")
            .unwrap();
        assert_eq!(check["status"], "ok");
        assert_eq!(check["rule_count"], 1);
        assert!(
            check["ruleset_digest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert_eq!(analysis["verdict"]["reasons"][0]["effect"], "malicious");
    }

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
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn hashdb_no_match_is_clean_with_complete_coverage() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "not listed");
    let list = write_text(temp.path(), "hashes.txt", &format!("{HELLO_SHA256}\n"));
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&list)]),
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn hashdb_disabled_or_no_paths_is_unavailable_not_usage_error() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_config(temp.path(), &hashdb_config(temp.path(), false, &[]));

    // Auto selection does not add an unavailable check.
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "unknown");
    assert_eq!(analysis["coverage"]["complete"], true);
    assert!(
        !analysis["coverage"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["name"] == "hashdb")
    );

    // Explicit selection records unavailable and incomplete coverage.
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashdb",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "hashdb")
        .unwrap();
    assert_eq!(check["status"], "unavailable");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_UNAVAILABLE")
    );

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let hashdb = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "hashdb")
        .unwrap();
    assert_eq!(hashdb["status"], "unavailable");
    assert_eq!(hashdb["detail"], "disabled by configuration");
    assert_eq!(hashdb["configuration"]["enabled"], false);
}

#[test]
fn hashdb_enabled_without_paths_is_unavailable() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_config(temp.path(), &hashdb_config(temp.path(), true, &[]));
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashdb",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "hashdb")
        .unwrap();
    assert_eq!(check["status"], "unavailable");
}

#[test]
fn hashdb_invalid_line_is_config_error_and_status_error() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let list = write_text(
        temp.path(),
        "hashes.txt",
        &format!("# comment\n{HELLO_SHA256}\nnot-a-sha256\n"),
    );
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&list)]),
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_CONFIG");
    assert_eq!(json["error"]["details"]["line"], 3);
    assert_eq!(
        json["error"]["details"]["path"],
        path_str(&list).replace('\\', "/")
    );
    assert!(json.get("data").is_none());

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let hashdb = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "hashdb")
        .unwrap();
    assert_eq!(hashdb["status"], "error");
    assert!(hashdb["detail"].as_str().unwrap().contains("line 3"));
}

#[test]
fn hashdb_unreadable_and_invalid_utf8_are_engine_errors() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let missing = temp.path().join("missing.txt");
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&missing)]),
    );
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashdb",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "hashdb")
        .unwrap();
    assert_eq!(check["status"], "error");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_ERROR")
    );

    let binary = write_bytes(temp.path(), "binary.txt", &[0xff, 0xfe, 0xfd]);
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&binary)]),
    );
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "hashdb",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "hashdb")
        .unwrap();
    assert_eq!(check["status"], "error");
}

#[test]
fn hashdb_file_limit_records_limitation_and_does_not_load_beyond_limit() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let mut paths = Vec::new();
    for i in 0..65 {
        let hex = format!("{i:064x}");
        let path = write_text(temp.path(), &format!("list-{i}.txt"), &format!("{hex}\n"));
        paths.push(toml_path(&path));
    }
    // The 65th file contains the sample hash and must not be loaded.
    let last = temp.path().join("list-64.txt");
    std::fs::write(&last, format!("{HELLO_SHA256}\n")).unwrap();
    write_config(temp.path(), &hashdb_config(temp.path(), true, &paths));
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["coverage"]["complete"], false);
    let limitation = analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|limitation| limitation["code"] == "HASHDB_LIMIT")
        .unwrap();
    assert!(
        limitation["detail"]
            .as_str()
            .unwrap()
            .contains("HASHDB_LIMIT")
    );
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "hashdb")
        .unwrap();
    assert_eq!(check["status"], "ok");
    assert_eq!(check["rule_count"], 64);
    assert_eq!(check["findings_count"], 0);
}

#[test]
fn hashdb_digest_is_stable_and_status_has_no_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let list = write_text(
        temp.path(),
        "hashes.txt",
        &format!("{HELLO_SHA256}\n{}\n", "a".repeat(64)),
    );
    write_config(
        temp.path(),
        &hashdb_config(temp.path(), true, &[toml_path(&list)]),
    );
    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0));
    let first = parse_stdout(&out);
    let hashdb = first["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "hashdb")
        .unwrap();
    assert_eq!(hashdb["status"], "ready");
    assert_eq!(hashdb["rule_count"], 2);
    assert!(
        hashdb["ruleset_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    let second = parse_stdout(&out);
    let hashdb2 = second["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "hashdb")
        .unwrap();
    assert_eq!(hashdb["ruleset_digest"], hashdb2["ruleset_digest"]);
}
