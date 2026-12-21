mod common;

use std::time::{Duration, Instant};

use common::*;

const HELLO_SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

fn yara_check(analysis: &serde_json::Value) -> &serde_json::Value {
    analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "yara-x")
        .expect("yara-x check must be present")
}

fn has_limitation(analysis: &serde_json::Value, code: &str) -> bool {
    analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|limitation| limitation["code"] == code)
}

/// EICAR test string, split so this source file never contains it verbatim
/// (antivirus software on a clone must not quarantine the test file).
const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR",
    "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

/// Set to `1` to make a host that blocks the EICAR file fail the EICAR test
/// instead of skipping it (CI on Linux sets it).
const REQUIRE_EICAR_ENV: &str = "NETHR_REQUIRE_EICAR";

/// Writes a single critical rule matching `needle`, scans `sample`, and checks
/// the YARA finding mapping end to end.
fn assert_critical_yara_match(
    temp: &std::path::Path,
    sample: &std::path::Path,
    rule: &str,
    tag: &str,
    string_id: &str,
    needle: &str,
) {
    let escaped = needle.replace('\\', "\\\\").replace('"', "\\\"");
    write_rule(
        temp,
        "critical.yar",
        &format!(
            r#"rule {rule} : {tag} {{
            meta:
                description = "Critical test rule"
                nethr_severity = "critical"
                nethr_confidence = "high"
            strings:
                ${string_id} = "{escaped}"
            condition:
                ${string_id}
        }}"#
        ),
    );
    let out = nethr(
        temp,
        &["--format", "json", "scan", "--no-store", &path_str(sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "malicious");
    assert_eq!(analysis["coverage"]["complete"], true);
    let finding = &analysis["findings"][0];
    assert_eq!(finding["finding_key"], format!("yara:{rule}"));
    assert_eq!(finding["category"], "signature");
    assert_eq!(finding["severity"], "critical");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(finding["title"], format!("YARA rule matched: {rule}"));
    assert_eq!(finding["description"], "Critical test rule");
    assert_eq!(finding["source"]["type"], "yara");
    assert_eq!(finding["source"]["name"], "yara-x");
    assert_eq!(finding["source"]["version"], "1.25.0");
    assert_eq!(finding["source"]["rule"], rule);
    assert_eq!(finding["source"]["rule_namespace"], "default");
    assert_eq!(finding["tags"][0], tag);
    assert_eq!(finding["evidence"][0]["kind"], "match");
    assert_eq!(
        finding["evidence"][0]["label"],
        format!("matched string ${string_id}")
    );
    assert_eq!(finding["evidence"][0]["value"], needle);
    assert_eq!(finding["evidence"][0]["offset"], 0);
    assert_eq!(finding["evidence"][0]["truncated"], false);
    let check = yara_check(analysis);
    assert_eq!(check["status"], "ok");
    assert_eq!(check["version"], "1.25.0");
    assert_eq!(check["rule_count"], 1);
    assert_eq!(check["findings_count"], 1);
    assert!(
        check["ruleset_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
}

#[test]
fn synthetic_critical_rule_maps_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let marker = "nethr-synthetic-marker";
    let sample = write_text(temp.path(), "synthetic.txt", marker);
    assert_critical_yara_match(
        temp.path(),
        &sample,
        "synthetic_test",
        "synthetic",
        "marker",
        marker,
    );
}

/// Called when the host refuses to write or read the EICAR file (for example
/// Windows Defender real-time protection). `reason` describes the failure.
fn on_eicar_blocked(reason: &str) {
    // Fail-safe: any non-empty value other than an explicit "0"/"false" turns
    // the requirement on, so a typo in CI cannot silently disable it.
    let required = std::env::var(REQUIRE_EICAR_ENV).is_ok_and(|value| {
        let value = value.trim();
        !value.is_empty() && value != "0" && !value.eq_ignore_ascii_case("false")
    });
    if required {
        panic!("{REQUIRE_EICAR_ENV} is set but the host blocks the EICAR test file: {reason}");
    }
    eprintln!(
        "SKIPPED: eicar_rule_matches_eicar_sample did not run the EICAR match \
         ({reason}); set {REQUIRE_EICAR_ENV}=1 to make this a failure"
    );
}

#[test]
fn eicar_rule_matches_eicar_sample() {
    let temp = tempfile::tempdir().unwrap();
    // Assembled at runtime; never stored in the repository.
    let eicar_path = temp.path().join("eicar.com");
    let blocked = match std::fs::write(&eicar_path, EICAR) {
        Err(err) => Some(format!("write failed: {err}")),
        Ok(()) => match std::fs::read(&eicar_path) {
            Err(err) => Some(format!("read failed: {err}")),
            Ok(bytes) if bytes != EICAR.as_bytes() => {
                Some("file content changed after write".to_string())
            }
            Ok(_) => None,
        },
    };
    if let Some(reason) = blocked {
        on_eicar_blocked(&reason);
        return;
    }
    assert_critical_yara_match(
        temp.path(),
        &eicar_path,
        "eicar_test",
        "eicar",
        "eicar",
        EICAR,
    );
}

#[test]
fn auto_without_rules_is_skipped_with_complete_coverage() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "unknown");
    assert_eq!(analysis["coverage"]["complete"], true);
    assert!(!has_limitation(analysis, "RULES_EMPTY"));
    let check = yara_check(analysis);
    assert_eq!(check["status"], "skipped");
    assert_eq!(check["rule_count"], 0);
    assert!(check["detail"].as_str().unwrap().contains("no rules"));

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let yara = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "yara-x")
        .unwrap();
    assert_eq!(yara["status"], "degraded");
    assert_eq!(yara["rule_count"], 0);
    assert_eq!(yara["ruleset_digest"], serde_json::Value::Null);
}

#[test]
fn invalid_rule_is_isolated_and_valid_rule_still_matches() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "nethr-valid-marker");
    write_rule(
        temp.path(),
        "invalid.yar",
        "rule broken { condition: this_identifier_does_not_exist }",
    );
    write_rule(
        temp.path(),
        "valid.yar",
        r#"rule valid_rule {
            meta:
                description = "valid rule"
                nethr_severity = "high"
            strings:
                $a = "nethr-valid-marker"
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
    assert_eq!(analysis["verdict"]["value"], "suspicious");
    assert_eq!(analysis["findings"][0]["finding_key"], "yara:valid_rule");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(has_limitation(analysis, "RULES_COMPILE_ERROR"));
    let check = yara_check(analysis);
    assert_eq!(check["status"], "ok");
    assert_eq!(check["rule_count"], 1);
    assert_eq!(check["findings_count"], 1);

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    let json = parse_stdout(&out);
    let yara = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "yara-x")
        .unwrap();
    assert_eq!(yara["status"], "degraded");
    assert_eq!(yara["rule_count"], 1);
    assert!(yara["detail"].as_str().unwrap().contains("compile errors"));
}

#[test]
fn only_invalid_rule_is_engine_error_and_inconclusive() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_rule(
        temp.path(),
        "invalid.yar",
        "rule broken { condition: this_identifier_does_not_exist }",
    );
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(has_limitation(analysis, "RULES_COMPILE_ERROR"));
    let check = yara_check(analysis);
    assert_eq!(check["status"], "error");
    assert_eq!(check["rule_count"], 0);
    assert_eq!(check["findings_count"], 0);

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    let json = parse_stdout(&out);
    let yara = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "yara-x")
        .unwrap();
    assert_eq!(yara["status"], "error");
    assert_eq!(yara["rule_count"], 0);
}

#[test]
fn rules_dir_override_replaces_default_and_missing_explicit_dir_is_error() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "marker-b");
    write_rule(
        temp.path(),
        "default.yar",
        r#"rule rule_a {
            strings:
                $a = "marker-a"
            condition:
                $a
        }"#,
    );
    let custom = temp.path().join("custom-rules");
    write_text(
        &custom,
        "custom.yar",
        r#"rule rule_b {
            strings:
                $b = "marker-b"
            condition:
                $b
        }"#,
    );
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--rules-dir",
            &path_str(&custom),
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    let keys: Vec<&str> = analysis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["finding_key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, vec!["yara:rule_b"]);
    assert_eq!(analysis["coverage"]["complete"], true);

    let missing = temp.path().join("missing-rules");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--rules-dir",
            &path_str(&missing),
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(has_limitation(analysis, "RULES_COMPILE_ERROR"));
    assert_eq!(yara_check(analysis)["status"], "error");
}

#[test]
fn explicit_yara_without_rules_records_rule_empty_limitation() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "yara",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(has_limitation(analysis, "RULES_EMPTY"));
    assert_eq!(yara_check(analysis)["status"], "skipped");
}

#[test]
fn yara_x_alias_and_disabled_engine_semantics() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_config(temp.path(), "[engines.yara]\nenabled = false\n");
    // Disabled in auto: no check and complete coverage.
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
            .any(|check| check["name"] == "yara-x")
    );

    // Explicit yara-x alias for a disabled engine: unavailable and incomplete.
    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "yara-x",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(yara_check(analysis)["status"], "unavailable");
    assert!(has_limitation(analysis, "ENGINE_UNAVAILABLE"));
}

#[test]
fn ruleset_digest_is_stable_across_runs_and_analysis_ids() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_rule(
        temp.path(),
        "digest.yar",
        r#"rule digest_rule {
            strings:
                $a = "nothing-matches"
            condition:
                $a
        }"#,
    );
    let out1 = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    let out2 = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out2.status.code(), Some(0));
    let json1 = parse_stdout(&out1);
    let json2 = parse_stdout(&out2);
    let analysis1 = &json1["data"]["analyses"][0];
    let analysis2 = &json2["data"]["analyses"][0];
    assert_ne!(analysis1["analysis_id"], analysis2["analysis_id"]);
    assert_eq!(
        yara_check(analysis1)["ruleset_digest"],
        yara_check(analysis2)["ruleset_digest"]
    );
    assert_eq!(analysis1["verdict"]["value"], "clean");
    assert_eq!(analysis1["coverage"]["complete"], true);

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    let json = parse_stdout(&out);
    let yara = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "yara-x")
        .unwrap();
    assert_eq!(
        yara["ruleset_digest"],
        yara_check(analysis1)["ruleset_digest"]
    );
}

#[test]
fn pathological_rule_hits_configured_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_config(temp.path(), "[limits]\nengine_timeout_seconds = 1\n");
    write_rule(
        temp.path(),
        "slow.yar",
        r#"rule slow_rule {
            condition:
                for any i in (0..1000000000) : (
                    uint8(i) == 0xCC
                )
        }"#,
    );
    let start = Instant::now();
    let out = nethr(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        elapsed >= Duration::from_millis(900),
        "elapsed: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(8), "elapsed: {elapsed:?}");
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(has_limitation(analysis, "ENGINE_TIMEOUT"));
    let check = yara_check(analysis);
    assert_eq!(check["status"], "timeout");
    assert_eq!(check["detail"], "scan timed out");
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["sample"]["hashes"]["sha256"], HELLO_SHA256);
}
