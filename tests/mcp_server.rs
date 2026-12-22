//! `nethr mcp serve` over stdio (spec 006). A minimal line-delimited JSON-RPC
//! client drives the real binary; every stdout line must be a JSON-RPC
//! message.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(60);

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
}

impl Server {
    fn start(home: &Path, args: &[&str]) -> Server {
        // --verbose: logs must go to stderr and never corrupt the protocol.
        let mut full = vec![
            "--verbose".to_string(),
            "--home".to_string(),
            path_str(home),
        ];
        full.extend(["mcp", "serve"].iter().map(|s| s.to_string()));
        full.extend(args.iter().map(|s| s.to_string()));
        let mut child = Command::new(bin())
            .args(&full)
            .env_remove("NETHR_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        thread::spawn(move || for _ in BufReader::new(stderr).lines() {});
        let (tx, rx) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        let mut server = Server {
            child,
            stdin,
            lines: rx,
            next_id: 1,
        };
        let init = server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "nethr-test", "version": "0" }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "nethr", "{init}");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        server.notify("notifications/initialized", json!({}));
        server
    }

    fn send(&mut self, message: Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn send_request(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// Reads messages until the response with `id`; every line must be JSON-RPC.
    fn wait(&mut self, id: u64) -> Value {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match self.lines.recv_timeout(left) {
                Ok(line) => line,
                Err(RecvTimeoutError::Timeout) => panic!("no response for id {id}"),
                Err(RecvTimeoutError::Disconnected) => panic!("server closed stdout"),
            };
            let message: Value = serde_json::from_str(&line)
                .unwrap_or_else(|_| panic!("non-JSON line on stdout: {line}"));
            assert_eq!(message["jsonrpc"], "2.0", "{line}");
            if message["id"] == json!(id) {
                return message;
            }
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params);
        self.wait(id)
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let response = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        assert!(response["error"].is_null(), "protocol error: {response}");
        response["result"].clone()
    }

    fn tool_names(&mut self) -> Vec<String> {
        let response = self.request("tools/list", json!({}));
        response["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// Closes stdin and waits for the process to exit.
    fn shutdown(mut self) -> (Option<i32>, Duration) {
        drop(self.stdin.take());
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status.code(), start.elapsed());
            }
            if start.elapsed() > Duration::from_secs(20) {
                let _ = self.child.kill();
                panic!("server did not exit after EOF");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Checks the result invariants of spec 006 §4 and returns `structuredContent`.
fn ok_doc(result: &Value, kind: &str) -> Value {
    assert_ne!(result["isError"], true, "unexpected tool error: {result}");
    let doc = result["structuredContent"].clone();
    assert_eq!(doc["schema_version"], 1, "{result}");
    assert_eq!(doc["kind"], kind, "{result}");
    if kind != "report_content" {
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), doc);
    }
    doc
}

fn error_code(result: &Value) -> String {
    assert_eq!(result["isError"], true, "expected a tool error: {result}");
    let doc = &result["structuredContent"];
    assert_eq!(doc["kind"], "error", "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), doc);
    doc["error"]["code"].as_str().unwrap().to_string()
}

fn untrusted(result: &Value) -> bool {
    result["_meta"]["nethr.untrusted_content"] == true
}

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    root: PathBuf,
    outside: PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let root = temp.path().join("root");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    write_rule(
        &home,
        "two.yar",
        "rule mcp_one { strings: $a = \"nethr-mcp-marker\" condition: $a }\n\
         rule mcp_two { strings: $a = \"nethr-mcp-marker\" condition: $a }\n",
    );
    write_text(&root, "sample.txt", "x nethr-mcp-marker x");
    write_text(&root, "plain.txt", "nothing here");
    write_text(&outside, "secret.txt", "outside the root");
    Fixture {
        _temp: temp,
        home,
        root,
        outside,
    }
}

const READ_TOOLS: [&str; 6] = [
    "nethr_engines_status",
    "nethr_get_analysis",
    "nethr_hash",
    "nethr_list_analyses",
    "nethr_report",
    "nethr_scan",
];

#[test]
fn startup_requires_existing_roots() {
    let temp = tempfile::tempdir().unwrap();
    for args in [
        vec!["mcp", "serve"],
        vec!["mcp", "serve", "--allow-root", "does-not-exist-root"],
        vec!["--format", "json", "mcp", "serve", "--allow-root", "."],
        vec!["mcp", "serve", "--transport", "http", "--allow-root", "."],
    ] {
        let out = nethr(temp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stdout(&out).is_empty(), "stdout must stay protocol-only");
        assert!(stderr(&out).contains("E_USAGE"), "{}", stderr(&out));
    }
}

#[test]
fn tools_list_schemas_and_mutation_gate() {
    let fx = fixture();
    let root = path_str(&fx.root);
    let mut server = Server::start(&fx.home, &["--allow-root", &root]);
    let response = server.request("tools/list", json!({}));
    let tools = response["result"]["tools"].as_array().unwrap().clone();
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, READ_TOOLS);
    for tool in &tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        let description = tool["description"].as_str().unwrap();
        assert!(description.to_lowercase().contains("untrusted"), "{tool}");
    }
    let scan = tools.iter().find(|t| t["name"] == "nethr_scan").unwrap();
    for property in ["paths", "recursive", "engines", "include_findings"] {
        assert!(
            scan["inputSchema"]["properties"][property].is_object(),
            "{property}"
        );
    }
    let result = server.call(
        "nethr_rules_update",
        json!({ "source": "dir", "path": root }),
    );
    assert_eq!(error_code(&result), "E_POLICY_MUTATION_DISABLED");
    drop(server);

    let mut server = Server::start(&fx.home, &["--allow-root", &root, "--allow-mutations"]);
    assert!(
        server
            .tool_names()
            .contains(&"nethr_rules_update".to_string())
    );
}

#[test]
fn scan_get_analysis_pagination_and_meta() {
    let fx = fixture();
    let mut server = Server::start(&fx.home, &["--allow-root", &path_str(&fx.root)]);
    let sample = fx.root.join("sample.txt");
    let result = server.call("nethr_scan", json!({ "paths": [path_str(&sample)] }));
    assert!(untrusted(&result));
    let doc = ok_doc(&result, "scan_result");
    let item = &doc["data"]["analyses"][0];
    assert_eq!(item["findings_total"], 2, "{doc}");
    assert_eq!(item["verdict"], "suspicious");
    assert!(item["findings"].is_null(), "summary only by default");
    assert!(item["sha256"].as_str().unwrap().len() == 64);
    assert!(Path::new(item["input_path"].as_str().unwrap()).is_absolute());
    let id = item["analysis_id"].as_str().unwrap().to_string();

    let page = server.call(
        "nethr_get_analysis",
        json!({ "analysis_id": id, "finding_limit": 1 }),
    );
    assert!(untrusted(&page));
    let data = ok_doc(&page, "analysis")["data"].clone();
    assert_eq!(data["verdict"]["value"], "suspicious");
    assert_eq!(data["findings_total"], 2);
    assert_eq!(data["findings_offset"], 0);
    assert_eq!(data["findings_limit"], 1);
    assert_eq!(data["findings_truncated"], true);
    assert_eq!(data["findings"].as_array().unwrap().len(), 1);
    assert!(
        !data["findings"][0]["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let last = server.call(
        "nethr_get_analysis",
        json!({ "analysis_id": id, "finding_offset": 1, "include_evidence": false }),
    );
    let data = ok_doc(&last, "analysis")["data"].clone();
    assert_eq!(data["findings_truncated"], false);
    assert_eq!(data["findings"].as_array().unwrap().len(), 1);
    assert!(
        data["findings"][0]["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let full = server.call(
        "nethr_scan",
        json!({ "paths": ["plain.txt", "sample.txt"], "include_findings": true, "engines": ["yara"] }),
    );
    let doc = ok_doc(&full, "scan_result");
    assert_eq!(doc["data"]["summary"]["count"], 2);
    assert_eq!(doc["data"]["summary"]["verdict"], "suspicious");
    assert!(doc["data"]["analyses"][1]["findings"].is_array());

    for (args, code) in [
        (json!({ "analysis_id": "missing" }), "E_NOT_FOUND"),
        (json!({ "analysis_id": id, "finding_limit": 0 }), "E_USAGE"),
        (
            json!({ "analysis_id": id, "finding_limit": 201 }),
            "E_USAGE",
        ),
        (json!({}), "E_USAGE"),
    ] {
        let result = server.call("nethr_get_analysis", args);
        assert_eq!(error_code(&result), code);
    }
    let result = server.call("nethr_scan", json!({ "paths": [] }));
    assert_eq!(error_code(&result), "E_USAGE");
    let result = server.call(
        "nethr_scan",
        json!({ "paths": ["sample.txt"], "engines": "bogus" }),
    );
    assert_eq!(error_code(&result), "E_ENGINE_UNKNOWN");
}

#[test]
fn path_policy() {
    let fx = fixture();
    let mut server = Server::start(&fx.home, &["--allow-root", &path_str(&fx.root)]);
    let secret = path_str(&fx.outside.join("secret.txt"));
    let dotdot = format!(
        "..{}outside{}secret.txt",
        std::path::MAIN_SEPARATOR,
        std::path::MAIN_SEPARATOR
    );
    let inside_dotdot = path_str(&fx.root.join("..").join("root").join("sample.txt"));
    let mut cases: Vec<(String, &str)> = vec![
        (secret, "E_POLICY_PATH"),
        (dotdot, "E_POLICY_PATH"),
        (inside_dotdot, "E_POLICY_PATH"),
        (path_str(&fx.outside.join("missing.txt")), "E_POLICY_PATH"),
        (path_str(&fx.root.join("missing.txt")), "E_NOT_FOUND"),
        ("missing.txt".to_string(), "E_NOT_FOUND"),
    ];
    if cfg!(windows) {
        cases.push((
            format!("{}:stream", path_str(&fx.root.join("sample.txt"))),
            "E_POLICY_PATH",
        ));
        cases.push((r"\\.\PhysicalDrive0".to_string(), "E_POLICY_PATH"));
        cases.push((
            r"\\?\GLOBALROOT\Device\HarddiskVolume1".to_string(),
            "E_POLICY_PATH",
        ));
    }
    for (path, code) in &cases {
        for tool in ["nethr_scan", "nethr_hash"] {
            let result = server.call(tool, json!({ "paths": [path] }));
            assert_eq!(&error_code(&result), code, "{tool} {path}");
            let text = result["content"][0]["text"].as_str().unwrap();
            assert!(!text.contains("outside the root"));
        }
    }

    // Symlink that escapes the root (skipped where symlinks cannot be created).
    let link = fx.root.join("escape.txt");
    if make_symlink(&fx.outside.join("secret.txt"), &link) {
        let result = server.call("nethr_scan", json!({ "paths": [path_str(&link)] }));
        assert_eq!(error_code(&result), "E_POLICY_PATH");
        let walked = server.call("nethr_hash", json!({ "paths": ["."], "recursive": true }));
        let doc = ok_doc(&walked, "hash_result");
        let names: Vec<&str> = doc["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["file_name"].as_str().unwrap_or(""))
            .collect();
        assert!(!names.contains(&"escape.txt"), "{names:?}");
    } else {
        // Unix always allows it; Windows needs Developer Mode or privileges.
        #[cfg(unix)]
        panic!("symlink creation must work on Unix");
        #[cfg(not(unix))]
        eprintln!("SKIPPED: symlink escape case (cannot create symlinks here)");
    }

    // Two roots: relative paths are ambiguous.
    drop(server);
    let mut server = Server::start(
        &fx.home,
        &[
            "--allow-root",
            &path_str(&fx.root),
            "--allow-root",
            &path_str(&fx.outside),
        ],
    );
    let result = server.call("nethr_hash", json!({ "paths": ["sample.txt"] }));
    assert_eq!(error_code(&result), "E_POLICY_PATH");
    let result = server.call(
        "nethr_hash",
        json!({ "paths": [path_str(&fx.outside.join("secret.txt"))] }),
    );
    ok_doc(&result, "hash_result");
}

fn make_symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}

#[test]
fn hash_history_report_and_status() {
    let fx = fixture();
    let mut server = Server::start(&fx.home, &["--allow-root", &path_str(&fx.root)]);
    let result = server.call(
        "nethr_hash",
        json!({ "paths": ["."], "recursive": true, "algorithms": ["sha256", "md5"] }),
    );
    let doc = ok_doc(&result, "hash_result");
    let items = doc["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[0]["hashes"]["md5"].is_string());
    let result = server.call(
        "nethr_hash",
        json!({ "paths": ["sample.txt"], "algorithms": ["crc32"] }),
    );
    assert_eq!(error_code(&result), "E_USAGE");

    let scan = server.call("nethr_scan", json!({ "paths": ["sample.txt"] }));
    let id = ok_doc(&scan, "scan_result")["data"]["analyses"][0]["analysis_id"]
        .as_str()
        .unwrap()
        .to_string();

    let list = server.call("nethr_list_analyses", json!({ "verdict": "suspicious" }));
    let doc = ok_doc(&list, "analysis_list");
    assert_eq!(doc["data"]["total"], 1);
    assert_eq!(doc["data"]["analyses"][0]["id"], id);
    let list = server.call("nethr_list_analyses", json!({ "verdict": "clean" }));
    assert_eq!(ok_doc(&list, "analysis_list")["data"]["total"], 0);
    for args in [
        json!({ "verdict": "evil" }),
        json!({ "limit": 0 }),
        json!({ "limit": 201 }),
    ] {
        let result = server.call("nethr_list_analyses", args);
        assert_eq!(error_code(&result), "E_USAGE");
    }

    let markdown = server.call("nethr_report", json!({ "analysis_id": id }));
    assert!(untrusted(&markdown));
    let doc = ok_doc(&markdown, "report_content");
    assert_eq!(doc["data"]["format"], "markdown");
    assert_eq!(doc["data"]["mime_type"], "text/markdown");
    let text = markdown["content"][0]["text"].as_str().unwrap();
    assert!(text.contains(&id));
    assert_eq!(doc["data"]["bytes"], text.len());

    let html = server.call(
        "nethr_report",
        json!({ "analysis_id": id, "format": "html" }),
    );
    let doc = ok_doc(&html, "report_content");
    assert_eq!(doc["data"]["mime_type"], "text/html");
    assert!(
        html["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("<!DOCTYPE html>")
    );

    let paged = server.call(
        "nethr_report",
        json!({ "analysis_id": id, "format": "json", "finding_limit": 1 }),
    );
    let data = ok_doc(&paged, "analysis")["data"].clone();
    assert_eq!(data["findings_total"], 2);
    assert_eq!(data["findings"].as_array().unwrap().len(), 1);

    let result = server.call(
        "nethr_report",
        json!({ "analysis_id": id, "format": "pdf" }),
    );
    assert_eq!(error_code(&result), "E_USAGE");

    let status = server.call("nethr_engines_status", json!({}));
    let doc = ok_doc(&status, "engines_status");
    assert!(!untrusted(&status));
    let yara = doc["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "yara-x")
        .unwrap()
        .clone();
    assert_eq!(yara["rule_count"], 2);

    let unknown = server.request(
        "tools/call",
        json!({ "name": "nethr_nope", "arguments": {} }),
    );
    let is_protocol_error = unknown["error"].is_object();
    let is_tool_error = unknown["result"]["isError"] == true;
    assert!(is_protocol_error || is_tool_error, "{unknown}");
}

#[test]
fn rules_update_with_mutations() {
    let fx = fixture();
    let rules = fx.root.join("rules-src");
    write_text(
        &rules,
        "new.yar",
        "rule mcp_new { strings: $a = \"nethr-mcp-new\" condition: $a }\n",
    );
    write_text(&fx.outside, "out.yar", "rule out { condition: true }\n");
    let mut server = Server::start(
        &fx.home,
        &["--allow-root", &path_str(&fx.root), "--allow-mutations"],
    );
    let result = server.call(
        "nethr_rules_update",
        json!({ "source": "dir", "path": "rules-src" }),
    );
    assert!(!untrusted(&result));
    let doc = ok_doc(&result, "rules_update");
    assert_eq!(doc["data"]["rule_count"], 1);
    assert!(fx.home.join("rules").join("active.json").is_file());

    write_text(&fx.root, "new.txt", "nethr-mcp-new");
    let scan = server.call(
        "nethr_scan",
        json!({ "paths": ["new.txt"], "include_findings": true }),
    );
    let doc = ok_doc(&scan, "scan_result");
    assert_eq!(
        doc["data"]["analyses"][0]["findings"][0]["finding_key"],
        "yara:mcp_new"
    );

    for (args, code) in [
        (
            json!({ "source": "dir", "path": path_str(&fx.outside) }),
            "E_POLICY_PATH",
        ),
        (json!({ "source": "dir" }), "E_USAGE"),
        (
            json!({ "source": "url", "url": "https://example.invalid/r.yar" }),
            "E_RULES_CHECKSUM",
        ),
        (
            json!({ "source": "url", "url": "http://example.invalid/r.yar", "sha256": "0".repeat(64) }),
            "E_USAGE",
        ),
        (json!({ "source": "ftp", "path": "x" }), "E_USAGE"),
    ] {
        let result = server.call("nethr_rules_update", args.clone());
        assert_eq!(error_code(&result), code, "{args}");
    }
}

#[test]
fn concurrent_calls_and_eof_shutdown() {
    let fx = fixture();
    for index in 0..20 {
        write_text(
            &fx.root,
            &format!("bulk{index}.txt"),
            "x nethr-mcp-marker x",
        );
    }
    let mut server = Server::start(&fx.home, &["--allow-root", &path_str(&fx.root)]);
    let first = server.send_request(
        "tools/call",
        json!({ "name": "nethr_scan", "arguments": { "paths": ["."], "recursive": true } }),
    );
    let second = server.send_request(
        "tools/call",
        json!({ "name": "nethr_scan", "arguments": { "paths": ["."], "recursive": true } }),
    );
    let status = server.send_request(
        "tools/call",
        json!({ "name": "nethr_engines_status", "arguments": {} }),
    );
    let status_response = server.wait(status);
    ok_doc(&status_response["result"], "engines_status");
    for id in [first, second] {
        let response = server.wait(id);
        let doc = ok_doc(&response["result"], "scan_result");
        assert_eq!(doc["data"]["summary"]["count"], 22);
        assert_eq!(doc["data"]["summary"]["errors"], 0);
    }
    let list = server.call("nethr_list_analyses", json!({ "limit": 200 }));
    assert_eq!(ok_doc(&list, "analysis_list")["data"]["total"], 44);

    let (code, elapsed) = server.shutdown();
    assert_eq!(code, Some(0));
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
}
