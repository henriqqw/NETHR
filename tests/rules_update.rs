//! `nethr rules update` (spec 003 §3.6, spec 004 §7). Remote sources use a
//! loopback fake HTTP server; no real network.

mod common;

use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zip::write::{SimpleFileOptions, ZipWriter};

fn rule(name: &str, marker: &str) -> String {
    format!("rule {name} {{ strings: $m = \"{marker}\" condition: $m }}\n")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn update(home: &Path, args: &[&str]) -> std::process::Output {
    let mut full = vec!["--format", "json", "rules", "update"];
    full.extend_from_slice(args);
    nethr(home, &full)
}

fn active_digest(home: &Path) -> Option<String> {
    let text = std::fs::read_to_string(home.join("rules").join("active.json")).ok()?;
    let json: Value = serde_json::from_str(&text).unwrap();
    Some(json["digest"].as_str().unwrap().to_string())
}

fn set_dirs(home: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(home.join("rules").join("sets"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

fn rules_src(root: &Path, name: &str, files: &[(&str, String)]) -> String {
    let dir = root.join(name);
    for (file, text) in files {
        write_text(&dir, file, text);
    }
    path_str(&dir)
}

fn scan_yara_check(home: &Path, sample: &Path) -> Value {
    let out = nethr(
        home,
        &["--format", "json", "scan", "--no-store", &path_str(sample)],
    );
    parse_stdout(&out)["data"]["analyses"][0].clone()
}

fn check<'a>(analysis: &'a Value, name: &str) -> &'a Value {
    analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == name)
        .unwrap()
}

#[test]
fn dir_update_installs_activates_and_scan_uses_the_set() {
    let temp = tempfile::tempdir().unwrap();
    let src = rules_src(
        temp.path(),
        "src",
        &[
            ("one.yar", rule("set_one", "nethr-rules-marker")),
            ("README.md", "not a rule".to_string()),
        ],
    );
    let out = update(temp.path(), &["--from", &src]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "rules_update");
    let data = &json["data"];
    let digest = data["digest"].as_str().unwrap().to_string();
    assert!(digest.starts_with("sha256:") && digest.len() == 71);
    assert_eq!(data["rule_count"], 1);
    assert_eq!(data["files"], 1);
    assert_eq!(data["ignored_files"], 1);
    assert_eq!(data["previous_digest"], Value::Null);
    assert_eq!(data["already_installed"], false);
    assert!(data["source"].as_str().unwrap().starts_with("dir:"));
    assert!(data["installed_at"].as_str().unwrap().ends_with('Z'));

    assert_eq!(active_digest(temp.path()).as_deref(), Some(digest.as_str()));
    let set = temp.path().join("rules/sets").join(&digest[7..]);
    assert!(set.join("one.yar").is_file());
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(set.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["digest"], digest);
    assert_eq!(manifest["rule_count"], 1);
    assert_eq!(manifest["files"][0]["path"], "one.yar");
    assert_eq!(
        manifest["files"][0]["sha256"],
        sha256_hex(rule("set_one", "nethr-rules-marker").as_bytes())
    );

    // A loose rule file in <home>/rules is ignored once a set is active.
    write_rule(
        temp.path(),
        "loose.yar",
        &rule("loose", "nethr-rules-marker"),
    );
    let sample = write_text(temp.path(), "sample.txt", "x nethr-rules-marker x");
    let analysis = scan_yara_check(temp.path(), &sample);
    let yara = check(&analysis, "yara-x");
    assert_eq!(yara["ruleset_digest"], digest);
    assert_eq!(yara["rule_count"], 1);
    assert_eq!(analysis["findings"][0]["finding_key"], "yara:set_one");
}

#[test]
fn invalid_candidate_keeps_the_previous_set() {
    let temp = tempfile::tempdir().unwrap();
    let good = rules_src(temp.path(), "good", &[("a.yar", rule("good_rule", "m1"))]);
    assert_eq!(
        update(temp.path(), &["--from", &good]).status.code(),
        Some(0)
    );
    let before = active_digest(temp.path()).unwrap();

    let bad = rules_src(
        temp.path(),
        "bad",
        &[
            ("ok.yar", rule("fine", "m2")),
            ("broken.yar", "rule broken { condition: nope }".to_string()),
        ],
    );
    let out = update(temp.path(), &["--from", &bad]);
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_RULES_INVALID");
    assert!(
        !json["error"]["details"]["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(active_digest(temp.path()).unwrap(), before);
    assert_eq!(
        set_dirs(temp.path()).len(),
        1,
        "no staging or partial set left"
    );

    let empty = rules_src(temp.path(), "empty", &[("notes.txt", "x".to_string())]);
    let out = update(temp.path(), &["--from", &empty]);
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_RULES_INVALID");
}

#[test]
fn previous_digest_reuse_and_retention() {
    let temp = tempfile::tempdir().unwrap();
    let mut digests = Vec::new();
    for index in 0..5 {
        let src = rules_src(
            temp.path(),
            &format!("src{index}"),
            &[(
                "r.yar",
                rule(&format!("r{index}"), &format!("marker{index}")),
            )],
        );
        let out = update(temp.path(), &["--from", &src]);
        let data = parse_stdout(&out)["data"].clone();
        if let Some(previous) = digests.last() {
            assert_eq!(&data["previous_digest"], previous);
        }
        digests.push(data["digest"].clone());
        thread::sleep(Duration::from_millis(20));
    }
    // Active set plus the two most recent others.
    let kept = set_dirs(temp.path());
    assert_eq!(kept.len(), 3, "{kept:?}");
    for digest in &digests[2..] {
        assert!(kept.contains(&digest.as_str().unwrap()[7..].to_string()));
    }

    // Re-installing a kept set only moves the pointer.
    let again = rules_src(temp.path(), "again", &[("r.yar", rule("r3", "marker3"))]);
    let data = parse_stdout(&update(temp.path(), &["--from", &again]))["data"].clone();
    assert_eq!(data["digest"], digests[3]);
    assert_eq!(data["already_installed"], true);
    assert_eq!(data["previous_digest"], digests[4]);
    assert_eq!(
        active_digest(temp.path()).unwrap(),
        digests[3].as_str().unwrap()
    );
}

#[test]
fn source_and_checksum_validation_happen_before_any_network() {
    let temp = tempfile::tempdir().unwrap();
    let dir = rules_src(temp.path(), "src", &[("a.yar", rule("a", "m"))]);
    let sha = "a".repeat(64);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["--from", "https://example.invalid/r.yar"],
            "E_RULES_CHECKSUM",
        ),
        (
            vec!["--from", "https://example.invalid/r.yar", "--sha256", "xyz"],
            "E_RULES_CHECKSUM",
        ),
        (
            vec!["--from", "http://example.invalid/r.yar", "--sha256", &sha],
            "E_USAGE",
        ),
        (
            vec!["--from", "ftp://127.0.0.1/r.yar", "--sha256", &sha],
            "E_USAGE",
        ),
        (
            vec![
                "--from",
                "https://user:pw@example.invalid/r.yar",
                "--sha256",
                &sha,
            ],
            "E_USAGE",
        ),
        (vec!["--from", &dir, "--sha256", &sha], "E_USAGE"),
        (vec!["--from", "does-not-exist-dir"], "E_NOT_FOUND"),
    ];
    for (args, code) in cases {
        let out = update(temp.path(), &args);
        let json = parse_stdout(&out);
        assert_eq!(json["error"]["code"], code, "{args:?}");
    }
    assert!(active_digest(temp.path()).is_none());
}

struct Served {
    url: String,
    handle: JoinHandle<String>,
}

/// Serves one HTTP response on loopback and returns the request text.
fn serve(status: u16, body: Vec<u8>, path: &str) -> Served {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buf = [0u8; 2048];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let header = format!(
            "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
        String::from_utf8_lossy(&request).to_string()
    });
    Served {
        url: format!("http://{addr}{path}"),
        handle,
    }
}

#[test]
fn url_single_file_with_checksum() {
    let temp = tempfile::tempdir().unwrap();
    let body = rule("remote_rule", "nethr-remote-marker").into_bytes();
    let served = serve(200, body.clone(), "/feeds/my_rules.yar");
    let out = update(
        temp.path(),
        &[
            "--from",
            &served.url,
            "--sha256",
            &sha256_hex(&body).to_uppercase(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let request = served.handle.join().unwrap();
    assert!(request.starts_with("GET /feeds/my_rules.yar HTTP/1.1"));
    assert!(request.to_ascii_lowercase().contains("user-agent: nethr/"));
    let data = parse_stdout(&out)["data"].clone();
    assert_eq!(data["source"], format!("url:{}", served.url));
    let digest = data["digest"].as_str().unwrap();
    assert!(
        temp.path()
            .join("rules/sets")
            .join(&digest[7..])
            .join("my_rules.yar")
            .is_file()
    );
}

#[test]
fn url_checksum_mismatch_installs_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let served = serve(200, rule("x", "y").into_bytes(), "/r.yar");
    let out = update(
        temp.path(),
        &["--from", &served.url, "--sha256", &"0".repeat(64)],
    );
    served.handle.join().unwrap();
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_RULES_CHECKSUM");
    assert!(active_digest(temp.path()).is_none());
}

#[test]
fn url_http_error_and_oversized_body() {
    let temp = tempfile::tempdir().unwrap();
    let served = serve(404, b"missing".to_vec(), "/r.yar");
    let out = update(
        temp.path(),
        &["--from", &served.url, "--sha256", &"0".repeat(64)],
    );
    served.handle.join().unwrap();
    let json = parse_stdout(&out);
    assert_eq!(json["error"]["code"], "E_IO");
    assert!(
        json["error"]["details"]["reason"]
            .as_str()
            .unwrap()
            .contains("404")
    );

    write_config(temp.path(), "[rules]\nmax_total_bytes = 64\n");
    let body = rule("too_big", &"z".repeat(200)).into_bytes();
    let served = serve(200, body.clone(), "/big.yar");
    let out = update(
        temp.path(),
        &["--from", &served.url, "--sha256", &sha256_hex(&body)],
    );
    let _ = served.handle.join();
    assert_eq!(parse_stdout(&out)["error"]["code"], "E_RULES_INVALID");
    assert!(active_digest(temp.path()).is_none());
}

fn zip_bundle(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn url_zip_bundle_installs_rule_files_only() {
    let temp = tempfile::tempdir().unwrap();
    let a = rule("zip_a", "ma");
    let b = rule("zip_b", "mb");
    let body = zip_bundle(&[
        ("a.yar", a.as_bytes()),
        ("b.yara", b.as_bytes()),
        ("LICENSE", b"MIT"),
    ]);
    let served = serve(200, body.clone(), "/bundle.zip");
    let out = update(
        temp.path(),
        &["--from", &served.url, "--sha256", &sha256_hex(&body)],
    );
    served.handle.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let data = parse_stdout(&out)["data"].clone();
    assert_eq!(data["rule_count"], 2);
    assert_eq!(data["files"], 2);
    assert_eq!(data["ignored_files"], 1);
}

#[test]
fn unsafe_zip_bundles_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let ok = rule("z", "m");
    for name in [
        "../evil.yar",
        "sub/evil.yar",
        "/abs.yar",
        "C:evil.yar",
        "sp ace.yar",
    ] {
        let body = zip_bundle(&[(name, ok.as_bytes())]);
        let served = serve(200, body.clone(), "/b.zip");
        let out = update(
            temp.path(),
            &["--from", &served.url, "--sha256", &sha256_hex(&body)],
        );
        served.handle.join().unwrap();
        let json = parse_stdout(&out);
        assert_eq!(json["error"]["code"], "E_RULES_INVALID", "{name}");
    }
    // ZipWriter refuses duplicate names, so write two names and patch one.
    let mut body = zip_bundle(&[("dup1.yar", ok.as_bytes()), ("dup2.yar", ok.as_bytes())]);
    for start in (0..body.len() - 8).rev() {
        if &body[start..start + 8] == b"dup2.yar" {
            body[start..start + 8].copy_from_slice(b"dup1.yar");
        }
    }
    let served = serve(200, body.clone(), "/b.zip");
    let out = update(
        temp.path(),
        &["--from", &served.url, "--sha256", &sha256_hex(&body)],
    );
    let _ = served.handle.join();
    assert_ne!(out.status.code(), Some(0));
    assert!(active_digest(temp.path()).is_none());
}

#[test]
fn broken_active_pointer_is_a_yara_error() {
    let temp = tempfile::tempdir().unwrap();
    write_text(&temp.path().join("rules"), "active.json", "{ not json");
    let sample = write_text(temp.path(), "s.txt", "hello");
    let analysis = scan_yara_check(temp.path(), &sample);
    assert_eq!(check(&analysis, "yara-x")["status"], "error");
    let codes: Vec<&str> = analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"RULES_COMPILE_ERROR"), "{codes:?}");
}

#[test]
fn text_output_and_alternate_rules_dir() {
    let temp = tempfile::tempdir().unwrap();
    let src = rules_src(temp.path(), "src", &[("a.yar", rule("text_rule", "m"))]);
    let alt = temp.path().join("alt");
    let out = nethr(
        temp.path(),
        &[
            "rules",
            "update",
            "--from",
            &src,
            "--rules-dir",
            &path_str(&alt),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("digest: sha256:"));
    assert!(text.contains("rule_count: 1"));
    assert!(alt.join("active.json").is_file());
    assert!(!temp.path().join("rules").join("active.json").exists());
}
