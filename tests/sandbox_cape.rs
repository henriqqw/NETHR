//! CAPE sandbox client (spec 008 §3) against a loopback fake CAPE API.
//! No real sandbox is contacted and no sample is executed anywhere: the
//! fake server only records requests and returns scripted JSON.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use common::*;
use serde_json::{Value, json};

const KEY_ENV: &str = "NETHR_TEST_CAPE_KEY";
const KEY: &str = "cape-test-token-do-not-print";

#[derive(Clone, Debug)]
struct Request {
    method: String,
    path: String,
    head: String,
    body: Vec<u8>,
}

type Handler = dyn Fn(&Request, usize) -> (u16, String) + Send + Sync;

struct FakeCape {
    endpoint: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl FakeCape {
    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while data.len() < header_end + length {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    Some(Request {
        method: first.next().unwrap_or("").to_string(),
        path: first.next().unwrap_or("").to_string(),
        head,
        body: data[header_end..].to_vec(),
    })
}

fn spawn_cape(handler: Box<Handler>) -> FakeCape {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Some(request) = read_request(&mut stream) else {
                continue;
            };
            let index = {
                let mut log = log.lock().unwrap();
                log.push(request.clone());
                log.len() - 1
            };
            let (status, body) = handler(&request, index);
            let header = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
        }
    });
    FakeCape {
        endpoint: format!("http://{addr}"),
        requests,
    }
}

fn status_count(requests: &Arc<Mutex<Vec<Request>>>) -> usize {
    requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with("/apiv2/tasks/status/"))
        .count()
}

/// Scripted CAPE: task 7; the status sequence is returned in order (the
/// last value repeats); then `report`.
fn scripted(statuses: &'static [&'static str], report: String) -> FakeCape {
    let seen: Arc<Mutex<Vec<Request>>> = Arc::new(Mutex::new(Vec::new()));
    spawn_cape(Box::new(move |request, _| {
        seen.lock().unwrap().push(request.clone());
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/apiv2/tasks/create/file/") => (
                200,
                json!({"error": [], "data": {"task_ids": [7], "message": "Task ID 7 has been submitted"}, "errors": []}).to_string(),
            ),
            ("GET", "/apiv2/tasks/status/7/") => {
                let n = status_count(&seen) - 1;
                let status = statuses[n.min(statuses.len() - 1)];
                (200, json!({"error": false, "data": status, "has_errors": false}).to_string())
            }
            ("POST", "/apiv2/tasks/status/7/") => (200, json!({"error": false, "data": "stopped"}).to_string()),
            ("GET", "/apiv2/tasks/get/report/7/json/") => (200, report.clone()),
            _ => (404, json!({"error": true, "error_value": "not found"}).to_string()),
        }
    }))
}

fn sandbox_config(endpoint: &str, extra: &str) -> String {
    format!(
        "[sandbox]\nenabled = true\nendpoint = \"{endpoint}\"\napi_key_env = \"{KEY_ENV}\"\npoll_interval_ms = 50\ntimeout_seconds = 60\ngrace_seconds = 30\n{extra}"
    )
}

fn submit(home: &std::path::Path, args: &[&str], with_key: bool) -> std::process::Output {
    let mut full = vec!["--format", "json", "sandbox", "submit", "--engines", "none"];
    full.extend_from_slice(args);
    if with_key {
        nethr_env(home, &full, &[(KEY_ENV, KEY)], &[])
    } else {
        nethr_env(home, &full, &[], &[KEY_ENV])
    }
}

fn ok_analysis(out: &std::process::Output) -> Value {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(out),
        stderr(out)
    );
    parse_stdout(out)["data"]["analyses"][0].clone()
}

fn error_of(out: &std::process::Output, exit: i32) -> Value {
    assert_eq!(
        out.status.code(),
        Some(exit),
        "stdout: {} stderr: {}",
        stdout(out),
        stderr(out)
    );
    parse_stdout(out)["error"].clone()
}

fn report_body() -> String {
    json!({
        "info": {"id": 7},
        "malscore": 7.5,
        "signatures": [
            {"name": "injection_rwx", "description": "Creates RWX memory \u{1b}[31m", "severity": 3, "confidence": 90, "families": []},
            {"name": "antivm_generic", "description": "Checks for a VM", "severity": 1, "confidence": 30}
        ]
    })
    .to_string()
}

#[test]
fn completed_run_imports_signatures_and_keeps_static_verdict() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cape = scripted(
        &["pending", "running", "completed", "reported"],
        report_body(),
    );
    write_config(home, &sandbox_config(&cape.endpoint, ""));
    let sample = write_bytes(home, "Invoice (Q4) final.docm", b"inert sample bytes");
    let out = submit(home, &[&path_str(&sample), "--confirm"], true);
    let analysis = ok_analysis(&out);
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!combined.contains(KEY), "API key leaked");

    let dynamic = &analysis["dynamic"];
    assert_eq!(dynamic["backend"], "cape");
    assert_eq!(dynamic["task_id"], 7);
    assert_eq!(dynamic["status"], "completed");
    assert_eq!(dynamic["network"], "none");
    assert_eq!(dynamic["route"], "drop");
    assert_eq!(dynamic["malscore"], 7.5);
    assert_eq!(dynamic["verdict"], "suspicious");
    let findings = dynamic["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["finding_key"], "sandbox:injection_rwx");
    assert_eq!(findings[0]["severity"], "high");
    assert_eq!(findings[0]["source"]["type"], "sandbox");
    assert!(
        !findings[0]["evidence"][0]["value"]
            .as_str()
            .unwrap()
            .contains('\u{1b}')
    );
    // Static results are untouched by sandbox output.
    assert!(
        analysis["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["source"]["type"] != "sandbox")
    );
    assert_ne!(analysis["verdict"]["value"], "suspicious");

    let requests = cape.requests();
    let create = requests
        .iter()
        .find(|r| r.path == "/apiv2/tasks/create/file/")
        .unwrap();
    assert_eq!(create.method, "POST");
    let auth = format!("authorization: Token {KEY}");
    assert!(
        create
            .head
            .to_ascii_lowercase()
            .contains(&auth.to_ascii_lowercase())
    );
    let body = String::from_utf8_lossy(&create.body);
    assert!(body.contains("name=\"route\"\r\n\r\ndrop\r\n"), "{body}");
    assert!(body.contains("name=\"timeout\"\r\n\r\n60\r\n"));
    assert!(
        body.contains("filename=\"Invoice__Q4__final.docm\""),
        "{body}"
    );
    assert!(body.contains("inert sample bytes"));
    assert!(
        !requests
            .iter()
            .any(|r| r.method == "POST" && r.path == "/apiv2/tasks/status/7/")
    );

    // Stored: report shows the dynamic block later.
    let id = analysis["analysis_id"].as_str().unwrap();
    let report = nethr(home, &["--format", "json", "report", id]);
    assert_eq!(report.status.code(), Some(0), "{}", stderr(&report));
    assert_eq!(parse_stdout(&report)["data"]["dynamic"]["task_id"], 7);
    let text_run = nethr_env(
        home,
        &[
            "sandbox",
            "submit",
            "--engines",
            "none",
            "--no-store",
            "--confirm",
            &path_str(&sample),
        ],
        &[],
        &[KEY_ENV],
    );
    assert_eq!(text_run.status.code(), Some(0), "{}", stderr(&text_run));
    let text = stdout(&text_run);
    assert!(
        text.contains("dynamic (cape, separate from the static verdict): status=completed"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'));
    for (format, marker, key) in [
        ("markdown", "## Dynamic analysis", "sandbox:injection\\_rwx"),
        ("html", "<h3>Dynamic analysis</h3>", "sandbox:injection_rwx"),
    ] {
        let rendered = nethr(home, &["--format", format, "report", id]);
        assert_eq!(rendered.status.code(), Some(0), "{}", stderr(&rendered));
        let text = stdout(&rendered);
        assert!(text.contains(marker), "{format}: {text}");
        assert!(text.contains(key), "{format}: {text}");
        assert!(!text.contains('\u{1b}'), "{format} leaks ESC");
    }
}

#[test]
fn nothing_is_sent_without_confirm_or_when_refused() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cape = scripted(&["reported"], report_body());
    let sample = write_bytes(home, "s.bin", b"abc");
    let s = path_str(&sample);

    write_config(home, &sandbox_config(&cape.endpoint, ""));
    let err = error_of(&submit(home, &[&s], true), 2);
    assert_eq!(err["code"], "E_USAGE");
    assert_eq!(err["details"]["reason"], "confirm_required");

    let err = error_of(
        &submit(home, &[&s, "--confirm", "--network", "internet"], true),
        2,
    );
    assert_eq!(err["details"]["reason"], "allow_network_required");
    let err = error_of(
        &submit(home, &[&s, "--confirm", "--network", "tor"], true),
        2,
    );
    assert_eq!(err["code"], "E_USAGE");
    let err = error_of(&submit(home, &[&s, "--confirm", "--timeout", "0"], true), 2);
    assert_eq!(err["code"], "E_USAGE");

    write_config(
        home,
        &sandbox_config(&cape.endpoint, "max_sample_bytes = 2\n"),
    );
    let err = error_of(&submit(home, &[&s, "--confirm"], true), 4);
    assert_eq!(err["code"], "E_POLICY_MAX_FILE_BYTES");

    write_config(
        home,
        &format!("[sandbox]\nendpoint = \"{}\"\n", cape.endpoint),
    );
    let err = error_of(&submit(home, &[&s, "--confirm"], true), 1);
    assert_eq!(err["code"], "E_CONFIG");
    assert_eq!(err["details"]["reason"], "sandbox_disabled");

    write_config(
        home,
        "[sandbox]\nenabled = true\nendpoint = \"http://cape.example.invalid:8000\"\n",
    );
    let err = error_of(&submit(home, &[&s, "--confirm"], true), 1);
    assert_eq!(err["code"], "E_CONFIG");

    assert!(cape.requests().is_empty(), "a request reached the backend");
}

#[test]
fn internet_needs_allow_network_and_maps_route() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cape = scripted(&["reported"], report_body());
    write_config(
        home,
        &sandbox_config(&cape.endpoint, "network = \"internet\"\n"),
    );
    let sample = write_bytes(home, "s.bin", b"abc");
    let err = error_of(&submit(home, &[&path_str(&sample), "--confirm"], false), 2);
    assert_eq!(err["details"]["reason"], "allow_network_required");
    assert!(cape.requests().is_empty());

    let out = submit(
        home,
        &[
            &path_str(&sample),
            "--confirm",
            "--allow-network",
            "--no-store",
        ],
        false,
    );
    let analysis = ok_analysis(&out);
    assert_eq!(analysis["dynamic"]["route"], "internet");
    let requests = cape.requests();
    let body = String::from_utf8_lossy(&requests[0].body);
    assert!(body.contains("name=\"route\"\r\n\r\ninternet\r\n"));
    assert!(
        !requests[0]
            .head
            .to_ascii_lowercase()
            .contains("authorization"),
        "no key set, no header"
    );

    let simulated = submit(
        home,
        &[
            &path_str(&sample),
            "--confirm",
            "--network",
            "simulated",
            "--no-store",
        ],
        false,
    );
    assert_eq!(ok_analysis(&simulated)["dynamic"]["route"], "inetsim");
}

#[test]
fn timeout_sends_stop_and_reports_limitation() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cape = scripted(&["running"], report_body());
    // timeout 1 s + grace 0 s keeps the test short.
    write_config(
        home,
        &sandbox_config(&cape.endpoint, "").replace("grace_seconds = 30", "grace_seconds = 0"),
    );
    let sample = write_bytes(home, "s.bin", b"abc");
    let out = submit(
        home,
        &[
            &path_str(&sample),
            "--confirm",
            "--timeout",
            "1",
            "--no-store",
        ],
        true,
    );
    let dynamic = ok_analysis(&out)["dynamic"].clone();
    assert_eq!(dynamic["status"], "timeout");
    assert_eq!(dynamic["verdict"], "unknown");
    let limitation = &dynamic["limitations"][0];
    assert_eq!(limitation["code"], "SANDBOX_TIMEOUT");
    assert!(
        limitation["detail"]
            .as_str()
            .unwrap()
            .contains("stop request sent")
    );
    let stop = cape
        .requests()
        .into_iter()
        .find(|r| r.method == "POST" && r.path == "/apiv2/tasks/status/7/")
        .expect("stop request");
    assert_eq!(String::from_utf8_lossy(&stop.body), "status=stop");
}

fn dynamic_for(cape: &FakeCape, extra: &str) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    write_config(home, &sandbox_config(&cape.endpoint, extra));
    let sample = write_bytes(home, "s.bin", b"abc");
    ok_analysis(&submit(
        home,
        &[&path_str(&sample), "--confirm", "--no-store"],
        true,
    ))["dynamic"]
        .clone()
}

fn first_code(dynamic: &Value) -> String {
    dynamic["limitations"][0]["code"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[test]
fn backend_failures_are_recorded_not_raised() {
    // Backend down.
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let down = FakeCape {
        endpoint: format!("http://127.0.0.1:{port}"),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let dynamic = dynamic_for(&down, "");
    assert_eq!(dynamic["status"], "error");
    assert_eq!(first_code(&dynamic), "SANDBOX_ERROR");
    assert!(dynamic["task_id"].is_null());

    // Failed task.
    let failed = scripted(&["running", "failed_analysis"], report_body());
    let dynamic = dynamic_for(&failed, "");
    assert_eq!(dynamic["status"], "error");
    assert!(
        dynamic["limitations"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("failed_analysis")
    );

    // Oversized report.
    let big = scripted(&["reported"], report_body());
    let dynamic = dynamic_for(&big, "max_report_bytes = 64\n");
    assert_eq!(dynamic["status"], "completed");
    assert_eq!(first_code(&dynamic), "SANDBOX_REPORT_LIMIT");
    assert!(dynamic["findings"].as_array().unwrap().is_empty());

    // Malformed report.
    let malformed = scripted(&["reported"], "<html>oops</html>".to_string());
    let dynamic = dynamic_for(&malformed, "");
    assert_eq!(dynamic["status"], "error");
    assert_eq!(first_code(&dynamic), "SANDBOX_ERROR");

    // Submission refused by CAPE.
    let refused = spawn_cape(Box::new(|_, _| {
        (
            200,
            json!({"error": true, "error_value": "File Create API is Disabled"}).to_string(),
        )
    }));
    let dynamic = dynamic_for(&refused, "");
    assert_eq!(dynamic["status"], "error");
    assert!(
        dynamic["limitations"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("File Create API is Disabled")
    );

    // HTTP error status.
    let http_error = spawn_cape(Box::new(|_, _| (500, "{}".to_string())));
    let dynamic = dynamic_for(&http_error, "");
    assert!(
        dynamic["limitations"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("HTTP 500")
    );
}

#[test]
fn quarantined_object_can_be_submitted() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let cape = scripted(&["reported"], report_body());
    write_config(home, &sandbox_config(&cape.endpoint, ""));
    let sample = write_bytes(home, "hello.txt", b"hello world");
    let added = nethr(
        home,
        &["--format", "json", "quarantine", "add", &path_str(&sample)],
    );
    assert_eq!(added.status.code(), Some(0), "{}", stderr(&added));
    let digest = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    let analysis = ok_analysis(&submit(home, &["--quarantined", digest, "--confirm"], true));
    assert_eq!(analysis["dynamic"]["status"], "completed");
    let shown = nethr(home, &["--format", "json", "quarantine", "show", digest]);
    assert_eq!(
        parse_stdout(&shown)["data"]["entry"]["last_analysis_id"],
        analysis["analysis_id"]
    );
    // The upload name is the object name (the digest), never the origin path.
    let body = String::from_utf8_lossy(&cape.requests()[0].body).to_string();
    assert!(body.contains(&format!("filename=\"{digest}\"")));
}
