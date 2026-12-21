mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::*;

#[cfg(unix)]
fn toml_path(path: &Path) -> String {
    format!("'{}'", path_str(path).replace('\\', "/"))
}

fn start_server<F>(handler: F) -> (u16, JoinHandle<()>)
where
    F: FnOnce(TcpListener) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || handler(listener));
    (port, handle)
}

fn read_command<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut command = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).unwrap();
        if byte[0] == 0 {
            break;
        }
        command.push(byte[0]);
    }
    command
}

fn read_instream<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut data = Vec::new();
    loop {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length).unwrap();
        let count = u32::from_be_bytes(length) as usize;
        if count == 0 {
            break;
        }
        let mut chunk = vec![0u8; count];
        stream.read_exact(&mut chunk).unwrap();
        data.extend_from_slice(&chunk);
    }
    data
}

fn handle_probe(stream: &mut TcpStream, with_version: bool) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_eq!(read_command(stream), b"zPING");
    stream.write_all(b"PONG\0").unwrap();
    if with_version {
        assert_eq!(read_command(stream), b"zVERSION");
        stream.write_all(b"ClamAV 1.4.0/27000\0").unwrap();
    }
}

fn clamd_config(port: u16, timeout_seconds: u64) -> String {
    format!(
        "[engines.clamav]\nenabled = true\nmode = \"clamd\"\nclamd_endpoint = \"tcp://127.0.0.1:{port}\"\ntimeout_seconds = {timeout_seconds}\n"
    )
}

fn scan_with_clamav(home: &Path, sample: &Path, engines: &[&str]) -> std::process::Output {
    let mut args = vec!["--format", "json", "scan", "--no-store"];
    if !engines.is_empty() {
        args.push("--engines");
        args.push(engines[0]);
    }
    let sample = path_str(sample);
    args.push(&sample);
    nethr(home, &args)
}

#[test]
fn clamd_instream_clean_is_a_completed_detection_check() {
    let temp = tempfile::tempdir().unwrap();
    let sample_bytes = b"\x00\x01\x02clamd stream bytes\xff".to_vec();
    let sample = write_bytes(temp.path(), "sample.bin", &sample_bytes);
    let expected = sample_bytes.clone();
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let received = read_instream(&mut scan);
        assert_eq!(received, expected);
        scan.write_all(b"stream: OK\0").unwrap();
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(analysis["findings"].as_array().unwrap().len(), 0);
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "ok");
    assert_eq!(check["version"], "ClamAV 1.4.0/27000");
    assert_eq!(check["findings_count"], 0);
    server.join().unwrap();
}

#[test]
fn clamd_found_maps_to_critical_finding_and_malicious_verdict() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "synthetic detection sample");
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let _ = read_instream(&mut scan);
        scan.write_all(b"stream: Test.Signature FOUND\0").unwrap();
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "malicious");
    assert_eq!(analysis["verdict"]["reasons"][0]["effect"], "malicious");
    assert_eq!(analysis["coverage"]["complete"], true);
    let finding = &analysis["findings"][0];
    assert_eq!(finding["finding_key"], "clamav:Test.Signature");
    assert_eq!(finding["category"], "signature");
    assert_eq!(finding["severity"], "critical");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(finding["title"], "ClamAV detected a signature");
    assert_eq!(finding["source"]["type"], "clamav");
    assert_eq!(finding["source"]["name"], "clamav");
    assert_eq!(finding["source"]["version"], "ClamAV 1.4.0/27000");
    assert_eq!(finding["source"]["rule"], "Test.Signature");
    assert_eq!(finding["evidence"][0]["kind"], "signature");
    assert_eq!(finding["evidence"][0]["label"], "clamav");
    assert_eq!(finding["evidence"][0]["value"], "Test.Signature");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "ok");
    assert_eq!(check["findings_count"], 1);
    server.join().unwrap();
}

#[test]
fn clamd_error_response_is_engine_error_and_inconclusive() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "synthetic error sample");
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let _ = read_instream(&mut scan);
        scan.write_all(b"stream: ERROR\0").unwrap();
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    let limitation = analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|limitation| limitation["code"] == "ENGINE_ERROR")
        .unwrap();
    assert!(
        limitation["detail"]
            .as_str()
            .unwrap()
            .contains("unexpected clamd response")
    );
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "error");
    server.join().unwrap();
}

#[test]
fn clamd_eof_is_engine_error() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "synthetic eof sample");
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let _ = read_instream(&mut scan);
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "error");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_ERROR")
    );
    server.join().unwrap();
}

#[test]
fn clamd_scan_timeout_is_engine_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "synthetic timeout sample");
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let _ = read_instream(&mut scan);
        thread::sleep(Duration::from_secs(3));
    });
    write_config(temp.path(), &clamd_config(port, 1));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "timeout");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_TIMEOUT")
    );
    server.join().unwrap();
}

#[test]
fn engines_status_without_check_clamav_uses_quick_ping() {
    let temp = tempfile::tempdir().unwrap();
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, false);
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let clamav = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "clamav")
        .unwrap();
    assert_eq!(clamav["status"], "ready");
    assert_eq!(clamav["version"], serde_json::Value::Null);
    assert!(clamav["detail"].as_str().unwrap().contains("PING"));
    server.join().unwrap();
}

#[test]
fn engines_status_probes_clamd_and_reports_version() {
    let temp = tempfile::tempdir().unwrap();
    let (port, server) = start_server(move |listener| {
        let (mut probe, _) = listener.accept().unwrap();
        handle_probe(&mut probe, true);
    });
    write_config(temp.path(), &clamd_config(port, 5));

    let out = nethr(
        temp.path(),
        &["--format", "json", "engines", "status", "--check-clamav"],
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let clamav = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "clamav")
        .unwrap();
    assert_eq!(clamav["status"], "ready");
    assert_eq!(clamav["version"], "ClamAV 1.4.0/27000");
    assert_eq!(
        clamav["configuration"]["clamd_endpoint"],
        format!("tcp://127.0.0.1:{port}")
    );
    server.join().unwrap();
}

#[test]
fn disabled_and_unavailable_clamav_selection_semantics() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "synthetic unavailable sample");
    write_config(
        temp.path(),
        "[engines.clamav]\nenabled = false\nmode = \"clamscan\"\n",
    );
    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_UNAVAILABLE")
    );

    write_config(
        temp.path(),
        "[engines.clamav]\nenabled = true\nmode = \"clamscan\"\nclamscan_path = \"nethr-missing-clamscan\"\n",
    );
    let out = scan_with_clamav(temp.path(), &sample, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "unknown");
    assert_eq!(analysis["coverage"]["complete"], true);
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "unavailable");

    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let clamav = json["data"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["name"] == "clamav")
        .unwrap();
    assert_eq!(clamav["status"], "unavailable");
}

#[test]
fn invalid_clamd_endpoint_is_a_config_error() {
    let temp = tempfile::tempdir().unwrap();
    write_config(
        temp.path(),
        "[engines.clamav]\nenabled = true\nmode = \"clamd\"\nclamd_endpoint = \"http://127.0.0.1:3310\"\n",
    );
    let out = nethr(temp.path(), &["--format", "json", "engines", "status"]);
    assert_eq!(out.status.code(), Some(1));
    let json = parse_stdout(&out);
    assert_eq!(json["kind"], "error");
    assert_eq!(json["error"]["code"], "E_CONFIG");
    assert_eq!(json["error"]["details"]["value"], "http://127.0.0.1:3310");
    assert!(
        json["error"]["details"]["reason"]
            .as_str()
            .unwrap()
            .contains("tcp:// or unix://")
    );
}

#[cfg(unix)]
fn write_fake_clamscan(dir: &Path, name: &str, script: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

#[cfg(unix)]
fn clamscan_config(program: &Path, timeout_seconds: u64) -> String {
    format!(
        "[engines.clamav]\nenabled = true\nmode = \"clamscan\"\nclamscan_path = {}\ntimeout_seconds = {timeout_seconds}\n",
        toml_path(program)
    )
}

#[cfg(unix)]
#[test]
fn clamd_unix_socket_scan_is_supported() {
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.txt", "unix socket sample");
    let socket = temp.path().join("clamd.sock");
    let server_socket = socket.clone();
    let server = thread::spawn(move || {
        let listener = UnixListener::bind(&server_socket).unwrap();
        let (mut probe, _) = listener.accept().unwrap();
        probe
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(read_command(&mut probe), b"zPING");
        probe.write_all(b"PONG\0").unwrap();
        assert_eq!(read_command(&mut probe), b"zVERSION");
        probe.write_all(b"ClamAV 1.4.0/27000\0").unwrap();
        let (mut scan, _) = listener.accept().unwrap();
        assert_eq!(read_command(&mut scan), b"zINSTREAM");
        let _ = read_instream(&mut scan);
        scan.write_all(b"stream: OK\0").unwrap();
    });
    write_config(
        temp.path(),
        &format!(
            "[engines.clamav]\nenabled = true\nmode = \"clamd\"\nclamd_endpoint = \"unix://{}\"\ntimeout_seconds = 5\n",
            path_str(&socket)
        ),
    );

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "ok");
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn clamscan_clean_uses_stdin_and_fixed_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let sample_bytes = b"clamscan stdin payload\x00\xff";
    let sample = write_bytes(temp.path(), "-sample.bin", sample_bytes);
    let captured = temp.path().join("captured-stdin.bin");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"ClamAV 1.4.0/27000\"\n  exit 0\nfi\nif [ \"$1\" != \"--no-summary\" ] || [ \"$2\" != \"-\" ] || [ \"$#\" -ne 2 ]; then\n  echo \"unexpected arguments\" >&2\n  exit 2\nfi\ncat > '{}'\necho \"stdin: OK\"\nexit 0\n",
        path_str(&captured)
    );
    let program = write_fake_clamscan(temp.path(), "fake-clamscan", &script);
    write_config(temp.path(), &clamscan_config(&program, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "clean");
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(
        std::fs::read(&captured).unwrap(),
        sample_bytes.to_vec(),
        "clamscan must receive the sample on stdin"
    );
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "ok");
    assert_eq!(check["version"], "ClamAV 1.4.0/27000");
}

#[cfg(unix)]
#[test]
fn clamscan_found_and_error_exit_codes() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.bin", "synthetic clamscan sample");
    let found_script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"ClamAV 1.4.1/27001\"\n  exit 0\nfi\ncat > /dev/null\necho \"stdin: Fake.Clamscan.Signature FOUND\"\nexit 1\n";
    let found_program = write_fake_clamscan(temp.path(), "fake-found", found_script);
    write_config(temp.path(), &clamscan_config(&found_program, 5));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "malicious");
    let finding = &analysis["findings"][0];
    assert_eq!(finding["finding_key"], "clamav:Fake.Clamscan.Signature");
    assert_eq!(finding["source"]["version"], "ClamAV 1.4.1/27001");
    assert_eq!(finding["source"]["rule"], "Fake.Clamscan.Signature");

    let error_script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"ClamAV 1.4.1/27001\"\n  exit 0\nfi\ncat > /dev/null\necho \"database error\" >&2\nexit 2\n";
    let error_program = write_fake_clamscan(temp.path(), "fake-error", error_script);
    write_config(temp.path(), &clamscan_config(&error_program, 5));
    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "error");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_ERROR")
    );
}

#[cfg(unix)]
#[test]
fn clamscan_timeout_kills_child_and_reports_engine_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let sample = write_text(temp.path(), "sample.bin", "synthetic timeout");
    let script = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"ClamAV 1.4.1/27001\"\n  exit 0\nfi\ncat > /dev/null\nwhile :; do :; done\n";
    let program = write_fake_clamscan(temp.path(), "fake-hang", script);
    write_config(temp.path(), &clamscan_config(&program, 1));

    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(check["status"], "timeout");
    assert!(
        analysis["coverage"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation["code"] == "ENGINE_TIMEOUT")
    );
}

/// EICAR test string, split so this source file never contains it verbatim.
/// Set `NETHR_TEST_CLAMAV=1` to require a real local ClamAV installation.
#[test]
fn optional_real_clamav_detects_eicar() {
    if std::env::var("NETHR_TEST_CLAMAV").ok().as_deref() != Some("1") {
        eprintln!(
            "SKIPPED: optional_real_clamav_detects_eicar requires NETHR_TEST_CLAMAV=1 and a local ClamAV"
        );
        return;
    }
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR",
        "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    let temp = tempfile::tempdir().unwrap();
    let sample = temp.path().join("eicar.com");
    std::fs::write(&sample, eicar).expect("failed to write EICAR sample");
    write_config(
        temp.path(),
        "[engines.clamav]\nenabled = true\nmode = \"auto\"\ntimeout_seconds = 120\n",
    );
    let out = scan_with_clamav(temp.path(), &sample, &["clamav"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let json = parse_stdout(&out);
    let analysis = &json["data"]["analyses"][0];
    let check = analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "clamav")
        .unwrap();
    assert_eq!(
        check["status"], "ok",
        "ClamAV must be available when NETHR_TEST_CLAMAV=1: {check:?}"
    );
    assert_eq!(analysis["verdict"]["value"], "malicious");
    let finding = &analysis["findings"][0];
    assert_eq!(finding["source"]["type"], "clamav");
    assert_eq!(finding["severity"], "critical");
    assert_eq!(finding["category"], "signature");
}
