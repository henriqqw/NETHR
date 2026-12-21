mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;

const HELLO_SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
const TEST_ENV: &str = "NETHR_TEST_VT_KEY";
const TEST_KEY: &str = "test-secret-key-do-not-print";

struct FakeServer {
    base_url: String,
    handle: JoinHandle<Vec<u8>>,
}

impl FakeServer {
    fn finish(self) -> String {
        String::from_utf8_lossy(&self.handle.join().unwrap()).to_string()
    }
}

fn spawn_server(status: u16, body: String, delay: Duration) -> FakeServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
        request
    });
    FakeServer {
        base_url: format!("http://{addr}/api/v3"),
        handle,
    }
}

fn vt_config(base_url: &str, timeout_seconds: u64) -> String {
    format!(
        "[engines.virustotal]\nenabled = true\napi_key_env = \"{TEST_ENV}\"\ntimeout_seconds = {timeout_seconds}\napi_base_url = \"{base_url}\"\n"
    )
}

fn stats_body(malicious: u64, suspicious: u64) -> String {
    serde_json::json!({
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": 50,
                    "harmless": 10,
                    "timeout": 0
                }
            }
        }
    })
    .to_string()
}

fn scan_vt(
    home: &std::path::Path,
    sample: &std::path::Path,
    explicit: bool,
) -> std::process::Output {
    let sample_s = path_str(sample);
    let mut args = vec!["--format", "json", "scan", "--no-store"];
    if explicit {
        args.extend(["--engines", "virustotal"]);
    }
    args.push(&sample_s);
    nethr_env(home, &args, &[(TEST_ENV, TEST_KEY)], &[])
}

fn vt_check(analysis: &Value) -> &Value {
    analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "virustotal")
        .expect("virustotal check must be present")
}

fn has_limitation(analysis: &Value, code: &str) -> bool {
    analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|limitation| limitation["code"] == code)
}

fn assert_request_is_hash_only(request: &str, sha256: &str) {
    let lower = request.to_ascii_lowercase();
    assert!(request.starts_with(&format!("GET /api/v3/files/{sha256} HTTP/1.1")));
    assert!(lower.contains(&format!("x-apikey: {TEST_KEY}")));
    assert!(!request.starts_with("POST"));
    assert!(!request.starts_with("PUT"));
    assert!(!lower.contains("upload"));
}

#[test]
fn malicious_stats_yield_critical_finding_and_request_contract() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let server = spawn_server(200, stats_body(5, 1), Duration::ZERO);
    write_config(temp.path(), &vt_config(&server.base_url, 5));
    let out = scan_vt(temp.path(), &sample, false);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains(TEST_KEY));
    assert!(!stderr(&out).contains(TEST_KEY));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "malicious");
    assert_eq!(analysis["coverage"]["complete"], true);
    let finding = &analysis["findings"][0];
    assert_eq!(
        finding["finding_key"],
        format!("virustotal:sha256:{HELLO_SHA256}")
    );
    assert_eq!(finding["severity"], "critical");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(finding["category"], "signature");
    assert_eq!(finding["title"], "VirusTotal reports malicious detections");
    assert_eq!(finding["source"]["type"], "virustotal");
    assert_eq!(finding["source"]["name"], "virustotal");
    assert_eq!(finding["source"]["version"], Value::Null);
    assert_eq!(finding["source"]["rule"], Value::Null);
    assert_eq!(finding["tags"].as_array().unwrap().len(), 0);
    assert_eq!(finding["evidence"].as_array().unwrap().len(), 1);
    let evidence = &finding["evidence"][0];
    assert_eq!(evidence["kind"], "analysis_stats");
    assert_eq!(evidence["label"], "last_analysis_stats");
    assert_eq!(evidence["offset"], Value::Null);
    assert_eq!(evidence["truncated"], false);
    let stats: Value = serde_json::from_str(evidence["value"].as_str().unwrap()).unwrap();
    assert_eq!(stats["malicious"], 5);
    assert_eq!(stats["suspicious"], 1);
    assert_eq!(stats["undetected"], 50);
    assert_eq!(stats["harmless"], 10);
    assert_eq!(stats["timeout"], 0);
    let check = vt_check(analysis);
    assert_eq!(check["status"], "ok");
    assert_eq!(check["findings_count"], 1);
    let request = server.finish();
    assert_request_is_hash_only(&request, HELLO_SHA256);
}

#[test]
fn suspicious_and_clean_stats_verdicts() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let server = spawn_server(200, stats_body(0, 2), Duration::ZERO);
    write_config(temp.path(), &vt_config(&server.base_url, 5));
    let out = scan_vt(temp.path(), &sample, true);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "suspicious");
    let finding = &analysis["findings"][0];
    assert_eq!(finding["severity"], "medium");
    assert_eq!(finding["confidence"], "medium");
    assert_eq!(finding["title"], "VirusTotal reports suspicious detections");
    assert_eq!(analysis["verdict"]["reasons"][0]["effect"], "suspicious");
    server.finish();

    let server = spawn_server(200, stats_body(0, 0), Duration::ZERO);
    write_config(temp.path(), &vt_config(&server.base_url, 5));
    let out = scan_vt(temp.path(), &sample, true);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(vt_check(analysis)["status"], "ok");
    assert_eq!(vt_check(analysis)["findings_count"], 0);
    server.finish();
}

#[test]
fn not_found_is_completed_check_without_finding() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let server = spawn_server(404, "{}".to_string(), Duration::ZERO);
    write_config(temp.path(), &vt_config(&server.base_url, 5));
    let out = scan_vt(temp.path(), &sample, true);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    assert_eq!(analysis["coverage"]["complete"], true);
    let check = vt_check(analysis);
    assert_eq!(check["status"], "ok");
    assert_eq!(check["detail"], "no record for SHA-256");
    server.finish();
}

#[test]
fn error_statuses_map_to_engine_errors_without_leaking_key() {
    for (status, expected_detail) in [(401, "401"), (403, "403"), (429, "429"), (500, "500")] {
        let temp = tempfile::tempdir().unwrap();
        let sample = write_text(temp.path(), "sample.txt", "hello world");
        let server = spawn_server(
            status,
            "{\"error\":\"secret-body\"}".to_string(),
            Duration::ZERO,
        );
        write_config(temp.path(), &vt_config(&server.base_url, 5));
        let out = scan_vt(temp.path(), &sample, true);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let stdout_text = stdout(&out);
        assert!(!stdout_text.contains(TEST_KEY));
        assert!(!stderr(&out).contains(TEST_KEY));
        let json = parse_stdout(&out);
        let analysis = &json["data"]["analyses"][0];
        assert_eq!(analysis["verdict"]["value"], "inconclusive");
        assert_eq!(analysis["coverage"]["complete"], false);
        assert!(has_limitation(analysis, "ENGINE_ERROR"));
        let check = vt_check(analysis);
        assert_eq!(check["status"], "error");
        assert!(check["detail"].as_str().unwrap().contains(expected_detail));
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("virustotal")
        );
        server.finish();
    }
}

#[test]
fn malformed_or_incomplete_stats_are_engine_errors() {
    let bodies = [
        "{not json".to_string(),
        "{}".to_string(),
        "{\"data\":{\"attributes\":{}}}".to_string(),
        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":\"5\",\"suspicious\":0,\"undetected\":0,\"harmless\":0,\"timeout\":0}}}}".to_string(),
        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":-1,\"suspicious\":0,\"undetected\":0,\"harmless\":0,\"timeout\":0}}}}".to_string(),
        "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":1,\"suspicious\":0,\"undetected\":0,\"harmless\":0}}}}".to_string(),
    ];
    for body in bodies {
        let temp = tempfile::tempdir().unwrap();
        let sample = write_text(temp.path(), "sample.txt", "hello world");
        let server = spawn_server(200, body, Duration::ZERO);
        write_config(temp.path(), &vt_config(&server.base_url, 5));
        let out = scan_vt(temp.path(), &sample, true);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let json = parse_stdout(&out);
        let analysis = &json["data"]["analyses"][0];
        assert_eq!(analysis["verdict"]["value"], "inconclusive");
        assert!(has_limitation(analysis, "ENGINE_ERROR"));
        assert_eq!(vt_check(analysis)["status"], "error");
        server.finish();
    }
}

#[test]
fn response_body_over_256_kib_is_engine_error() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let body = format!("{}{}", stats_body(1, 0), " ".repeat(300 * 1024));
    assert!(body.len() > 256 * 1024);
    let server = spawn_server(200, body, Duration::ZERO);
    write_config(temp.path(), &vt_config(&server.base_url, 5));
    let out = scan_vt(temp.path(), &sample, true);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert!(has_limitation(analysis, "ENGINE_ERROR"));
    let check = vt_check(analysis);
    assert_eq!(check["status"], "error");
    assert!(check["detail"].as_str().unwrap().contains("256 KiB"));
    server.finish();
}

#[test]
fn timeout_maps_to_engine_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    let server = spawn_server(200, stats_body(1, 0), Duration::from_secs(3));
    write_config(temp.path(), &vt_config(&server.base_url, 1));
    let start = Instant::now();
    let out = scan_vt(temp.path(), &sample, true);
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        elapsed >= Duration::from_millis(900),
        "elapsed: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(5), "elapsed: {elapsed:?}");
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert!(has_limitation(analysis, "ENGINE_TIMEOUT"));
    let check = vt_check(analysis);
    assert_eq!(check["status"], "timeout");
    assert_eq!(check["detail"], "lookup timed out");
    server.finish();
}

#[test]
fn disabled_or_missing_key_behavior_in_auto_and_explicit() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "hello world");
    write_config(temp.path(), "[engines.virustotal]\nenabled = false\n");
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
            .any(|check| check["name"] == "virustotal")
    );

    let out = nethr(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "virustotal",
            &path_str(&sample),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(vt_check(analysis)["status"], "unavailable");
    assert!(has_limitation(analysis, "ENGINE_UNAVAILABLE"));

    // Enabled with no API key in the environment: auto skips; explicit is unavailable.
    write_config(temp.path(), &vt_config("http://127.0.0.1:9/api/v3", 5));
    let out = nethr_env(
        temp.path(),
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
        &[],
        &[TEST_ENV],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "unknown");
    assert_eq!(analysis["coverage"]["complete"], true);
    let check = vt_check(analysis);
    assert_eq!(check["status"], "unavailable");
    assert!(check["detail"].as_str().unwrap().contains(TEST_ENV));
    assert!(!has_limitation(analysis, "ENGINE_UNAVAILABLE"));

    let out = nethr_env(
        temp.path(),
        &[
            "--format",
            "json",
            "scan",
            "--no-store",
            "--engines",
            "virustotal",
            &path_str(&sample),
        ],
        &[],
        &[TEST_ENV],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = vt_check(analysis);
    assert_eq!(check["status"], "unavailable");
    assert!(check["detail"].as_str().unwrap().contains(TEST_ENV));
    assert!(!stdout(&out).contains(TEST_KEY));

    let out = nethr_env(
        temp.path(),
        &["--format", "json", "engines", "status"],
        &[],
        &[TEST_ENV],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = parse_stdout(&out);
    let vt = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "virustotal")
        .unwrap();
    assert_eq!(vt["status"], "unavailable");
    assert!(vt["detail"].as_str().unwrap().contains(TEST_ENV));
    assert_eq!(vt["configuration"]["api_key_present"], false);
}

#[test]
fn engines_status_never_contacts_virustotal() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}/api/v3");
    write_config(temp.path(), &vt_config(&base_url, 5));
    let out = nethr_env(
        temp.path(),
        &["--format", "json", "engines", "status"],
        &[(TEST_ENV, TEST_KEY)],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains(TEST_KEY));
    let json: Value = serde_json::from_str(&text).unwrap();
    let vt = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "virustotal")
        .unwrap();
    assert_eq!(vt["status"], "ready");
    assert_eq!(vt["configuration"]["api_key_present"], true);
    assert_eq!(vt["configuration"]["api_key_env"], TEST_ENV);
    assert!(
        vt["detail"]
            .as_str()
            .unwrap()
            .contains("no network request")
    );
    match listener.accept() {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("engines status unexpectedly made a network connection: {other:?}"),
    }
}

#[test]
fn api_base_url_requires_https_except_loopback() {
    let temp = tempfile::tempdir().unwrap();
    for url in [
        "http://example.com/api/v3",
        "ftp://example.com/api/v3",
        "not-a-url",
        "https://",
    ] {
        write_config(
            temp.path(),
            &format!("[engines.virustotal]\nenabled = true\napi_base_url = \"{url}\"\n"),
        );
        let out = nethr_env(
            temp.path(),
            &["--format", "json", "engines", "status"],
            &[(TEST_ENV, TEST_KEY)],
            &[],
        );
        assert_eq!(out.status.code(), Some(1), "url: {url}");
        let json = parse_stdout(&out);
        assert_eq!(json["kind"], "error");
        assert_eq!(json["error"]["code"], "E_CONFIG");
    }

    write_config(
        temp.path(),
        "[engines.virustotal]\nenabled = false\napi_base_url = \"https://www.virustotal.com/api/v3\"\n",
    );
    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    write_config(
        temp.path(),
        "[engines.virustotal]\nenabled = true\napi_base_url = \"http://localhost:9/api/v3\"\n",
    );
    let out = nethr_env(
        temp.path(),
        &["--format", "json", "engines", "status"],
        &[(TEST_ENV, TEST_KEY)],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
}
